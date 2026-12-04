//! Linux daemon startup, privilege handling, and process-level session supervision.

#![warn(missing_docs)]

mod config;
mod control;
mod credentials;
mod dns;
mod jsonp;
mod lifecycle;
mod management;
mod metrics;
#[cfg(feature = "moon-endpoints")]
mod moon_endpoints;
mod peer_cache;
mod policy;
mod privileges;
mod reload;
mod routes;
mod session;
mod sso;
mod tap;
mod vault;
mod web;
mod wire;

use std::error::Error;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Parser;
use rusttier::{DirectoryStateStore, StateKey, StateStore};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;

const DEFAULT_STATE_DIR: &str = "/var/lib/rusttier-one";

#[derive(Parser)]
#[command(
    name = "rusttier-one",
    version,
    about,
    after_help = "Run rusttier-one -q <args> for rusttier-cli or rusttier-one -i <args> for rusttier-idtool."
)]
struct Options {
    /// Print the linked ZeroTier One version.
    #[arg(short = 'v')]
    upstream_version: bool,
    /// State directory for this RustTier node. Defaults to /var/lib/rusttier-one.
    #[arg(short = 'D', long, conflicts_with = "home")]
    state_dir: Option<PathBuf>,
    /// State directory supplied as a positional argument.
    #[arg(value_name = "STATE_DIR")]
    home: Option<PathBuf>,
    /// UDP transport and loopback HTTP port. Use 0 to select a port automatically.
    #[arg(short, long)]
    port: Option<u16>,
    /// Local IPv4 or IPv6 address. An unspecified address enables discovery of underlay interfaces.
    #[arg(long)]
    bind: Option<IpAddr>,
    /// Run the node without creating Linux TAP interfaces.
    #[arg(long)]
    headless: bool,
    /// Start as a non-root Linux account, keeping network capabilities held by the launcher.
    #[arg(long, value_name = "ACCOUNT")]
    user: Option<String>,
    /// Keep the launcher's user and group, as with ZeroTier One's -U.
    #[arg(short = 'U', long, conflicts_with = "user")]
    keep_user: bool,
    /// Start a background daemon and return when it is ready.
    #[arg(short = 'd', long)]
    daemonize: bool,
    /// Register a new identity in a state directory whose previous use is ambiguous.
    #[arg(long)]
    initialize_identity: bool,
    #[arg(long, hide = true, conflicts_with = "daemonize")]
    background_child: bool,
}

/// Dispatch the process command line to the daemon, management CLI, or identity tool.
///
/// This entry point may close inherited descriptors and change the process credentials
/// when starting a daemon. Call it only from a standalone executable.
pub fn run_from_env() -> ExitCode {
    lifecycle::close_inherited_descriptors();
    let mut args = std::env::args_os();
    let program = args.next();
    let mut args = args.peekable();
    match args.peek().and_then(|arg| arg.to_str()) {
        Some("-q") => {
            let forwarded = std::iter::once("rusttier-cli".into()).chain(args.skip(1));
            return rusttier_cli::run_from(forwarded);
        }
        Some("-i") => {
            let forwarded = std::iter::once("rusttier-idtool".into()).chain(args.skip(1));
            return rusttier_idtool::run_from(forwarded);
        }
        _ => {}
    }
    match start(Options::parse_from(program.into_iter().chain(args))) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("rusttier-one: {error}");
            ExitCode::FAILURE
        }
    }
}

fn start(options: Options) -> Result<(), Box<dyn Error>> {
    if options.upstream_version {
        let (major, minor, revision) = rusttier::core_version();
        println!("{major}.{minor}.{revision}");
        return Ok(());
    }
    let home = options
        .state_dir
        .as_deref()
        .or(options.home.as_deref())
        .unwrap_or(Path::new(DEFAULT_STATE_DIR));
    lifecycle::ignore_diagnostic_signals()?;
    if options.daemonize {
        return Ok(lifecycle::detach(&options, home)?);
    }
    let mut startup = lifecycle::Startup::new(options.background_child);
    let result = (|| -> Result<(), Box<dyn Error>> {
        privileges::configure(home, options.user.as_deref(), options.keep_user)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let result = runtime.block_on(run(&options, home, &mut startup));
        runtime.shutdown_background();
        result
    })();
    if let Err(error) = &result {
        startup.failed(error.as_ref());
    }
    result
}

async fn run(
    options: &Options,
    home: &Path,
    startup: &mut lifecycle::Startup,
) -> Result<(), Box<dyn Error>> {
    if !options.headless {
        tap::open_tun()?;
    }
    let (mut store, newly_opened) = DirectoryStateStore::open_with_initialization_status(home)
        .map_err(|error| {
            format!(
                "could not acquire state directory {}: {error}",
                home.display()
            )
        })?;
    let peer_writes = peer_cache::PeerWrites::start(store.try_clone()?)?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut quit = signal(SignalKind::quit())?;
    let (stop, shutdown) = watch::channel(false);
    let (drained, mut wait_for_drain) = watch::channel(false);
    // Keep the directory lock across session restarts. An identity collision
    // replaces the key and restarts the node without admitting another daemon.
    let daemon = async {
        let mut initialize = newly_opened || options.initialize_identity;
        let mut startup_stop = shutdown.clone();
        while !*shutdown.borrow() {
            drained.send_replace(false);
            let discovery = lifecycle::RuntimeFiles::claim(home)?;
            if initialize {
                if store
                    .load_prefix(StateKey::IdentitySecret, 1)?
                    .is_none_or(|key| key.is_empty())
                {
                    vault::allow_initial_identity(home)?;
                }
                initialize = false;
            }
            startup.attach_log(home)?;
            let config = config::LocalConfig::load(home, None)
                .map_err(|error| format!("could not read local.conf: {error}"))?;
            let vault = vault::Vault::configure(config.0.settings.vault.as_ref())?;
            let identity = match &vault {
                Some(vault) => tokio::select! {
                    biased;
                    _ = startup_stop.wait_for(|stop| *stop) => {
                        return Err(lifecycle::startup_cancelled().into());
                    }
                    result = vault.prepare(home, &mut store) => result?,
                },
                None => {
                    vault::require_local_identity(home, &mut store)?;
                    None
                }
            };
            let session_store = vault::SessionStore {
                disk: store.try_clone()?,
                identity: identity.clone(),
                peer_writes: peer_writes.clone(),
            };
            match session::run(
                options,
                home,
                session_store,
                config,
                discovery,
                startup,
                (shutdown.clone(), &drained),
            )
            .await
            {
                Err(error) if lifecycle::is_identity_collision(error.as_ref()) => {
                    match (vault, identity) {
                        (Some(vault), Some(identity)) => {
                            vault.replace_colliding_identity(home, &identity).await?
                        }
                        (Some(_), None) => {
                            return Err(io::Error::other(
                                "cannot rotate an identity while Vault is unavailable",
                            )
                            .into());
                        }
                        (None, _) => lifecycle::backup_colliding_identity(home, &mut store)?,
                    }
                    eprintln!("rusttier-one saved the colliding identity and retired it");
                }
                result => return result,
            }
        }
        Ok(())
    };
    tokio::pin!(daemon);
    tokio::select! {
        biased;
        _ = async {
            tokio::select! {
                _ = interrupt.recv() => {},
                _ = terminate.recv() => {},
                _ = quit.recv() => {},
            }
        } => {
            stop.send_replace(true);
            // Accepted management writes keep the core alive until they finish.
            // Bound the remaining asynchronous teardown once all are drained.
            tokio::select! {
                result = &mut daemon => return result,
                _ = wait_for_drain.wait_for(|done| *done) => {}
            }
            match tokio::time::timeout(lifecycle::SHUTDOWN_TIMEOUT, daemon).await {
                Ok(result) => result,
                Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "shutdown timed out").into()),
            }
        }
        result = &mut daemon => result,
    }
}
