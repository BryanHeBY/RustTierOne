//! Daemon startup and process-level session supervision on desktop platforms.

#![warn(missing_docs)]

mod config;
mod control;
mod credentials;
#[cfg(all(target_os = "linux", feature = "linux-split-dns"))]
mod dns;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod du_runtime;
mod jsonp;
mod lifecycle;
mod management;
mod metrics;
mod migration;
#[cfg(feature = "moon-endpoints")]
mod moon_endpoints;
#[cfg(feature = "moon-endpoints")]
mod moon_preferences;
#[cfg(feature = "moon-endpoints")]
mod moon_probe;
mod peer_cache;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod per_app;
mod policy;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod port_forward;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod privileges;
mod reload;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod routes;
mod session;
mod sso;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod subnet_forward;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod tap;
#[cfg(target_os = "macos")]
#[path = "tap/macos.rs"]
mod tap;
#[cfg(windows)]
#[path = "tap/windows.rs"]
mod tap;
mod vault;
#[cfg(target_os = "linux")]
mod web;
mod wire;

use std::error::Error;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Parser;
use rusttier::{DirectoryStateStore, StateKey, StateStore};
#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;

#[cfg(windows)]
#[derive(Clone, Copy, clap::ValueEnum)]
enum WindowsAdapter {
    Wintun,
    Tap,
}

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
    /// State directory for this RustTier node.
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
    /// Run the node without creating virtual network interfaces.
    #[arg(long)]
    headless: bool,
    /// Expose the API through a protected Unix socket for local desktop management.
    #[cfg(unix)]
    #[arg(long, value_name = "ABSOLUTE_PATH")]
    management_socket: Option<PathBuf>,
    /// Group ID that owns the management socket directory and socket file.
    #[cfg(unix)]
    #[arg(long, value_name = "GID", requires = "management_socket")]
    management_socket_group: Option<u32>,
    /// Restrict management socket connections to the listed peer UIDs (repeatable).
    #[cfg(unix)]
    #[arg(
        long = "management-allow-peer-uid",
        value_name = "UID",
        requires = "management_socket"
    )]
    management_allow_peer_uids: Vec<u32>,
    /// Require management socket peers to match this Linux SELinux context.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[arg(long, value_name = "CONTEXT", requires = "management_socket")]
    management_allow_peer_selinux_context: Option<String>,
    /// Install managed ZeroTier routes into a custom Linux routing table (1-252).
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[arg(long, value_name = "TABLE")]
    route_table: Option<u8>,
    /// Install IPv4/IPv6 policy rules targeting --route-table at this priority (1-32765).
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[arg(long, value_name = "PRIORITY")]
    route_rule_priority: Option<u32>,
    /// Start as a non-root Linux account, keeping network capabilities held by the launcher.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[arg(long, value_name = "ACCOUNT")]
    user: Option<String>,
    /// Keep the launcher's user and group, as with ZeroTier One's -U.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[arg(short = 'U', long, conflicts_with = "user")]
    keep_user: bool,
    /// Run under root DroidUnit supervision (foreground, explicit readiness, dirty generation marker).
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[arg(long, requires_all = ["du_ready_socket", "keep_user", "management_socket"], conflicts_with_all = ["daemonize", "background_child", "initialize_identity"])]
    du_managed: bool,
    /// Private root-only socket published only after DU-managed node startup.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[arg(long, requires = "du_managed")]
    du_ready_socket: Option<PathBuf>,
    /// Start a background daemon and return when it is ready.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[arg(short = 'd', long)]
    daemonize: bool,
    /// Register a new identity in a state directory whose previous use is ambiguous.
    #[arg(long)]
    initialize_identity: bool,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[arg(long, hide = true, conflicts_with = "daemonize")]
    background_child: bool,
    /// Start the node via Windows Service Control Manager.
    #[cfg(windows)]
    #[arg(long)]
    service: bool,
    /// Windows virtual adapter. TAP requires a signed TAP-Windows6 driver.
    #[cfg(windows)]
    #[arg(long, value_enum, default_value = "wintun")]
    adapter: WindowsAdapter,
    /// Use this Wintun DLL. By default the daemon loads wintun.dll beside the executable.
    #[cfg(windows)]
    #[arg(long)]
    wintun_dll: Option<PathBuf>,
}

impl Options {
    fn state_directory(&self) -> PathBuf {
        self.state_dir
            .clone()
            .or_else(|| self.home.clone())
            .unwrap_or_else(rusttier_cli::default_state_dir)
    }
}

/// Dispatch the process command line to the daemon, management CLI, or identity tool.
///
/// This entry point may close inherited descriptors and change the process credentials
/// when starting a daemon. Call it only from a standalone executable.
pub fn run_from_env() -> ExitCode {
    #[cfg(any(target_os = "linux", target_os = "android"))]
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
        Some("migrate") => return migration::run_from(args),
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
    let home = options.state_directory();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    return start_linux(&options, &home);
    #[cfg(target_os = "macos")]
    return run_unix(&options, &home, &mut lifecycle::Startup);
    #[cfg(windows)]
    if options.service {
        Ok(lifecycle::start_service()?)
    } else {
        lifecycle::run_console(&options, &home)
    }
}

fn process_runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn start_linux(options: &Options, home: &Path) -> Result<(), Box<dyn Error>> {
    lifecycle::ignore_diagnostic_signals()?;
    if options.du_managed {
        if unsafe { libc::geteuid() } != 0 || unsafe { libc::getegid() } != 0 {
            return Err(io::Error::other("DU mode requires root:root").into());
        }
        unsafe {
            libc::umask(0o077);
        }
    }
    if options.daemonize {
        return Ok(lifecycle::detach(options, home)?);
    }
    let mut startup = lifecycle::Startup::new(options.background_child);
    let result = (|| -> Result<(), Box<dyn Error>> {
        privileges::configure(home, options.user.as_deref(), options.keep_user)?;
        run_unix(options, home, &mut startup)
    })();
    if let Err(error) = &result {
        startup.failed(error.as_ref());
    }
    result
}

#[cfg(unix)]
fn run_unix(
    options: &Options,
    home: &Path,
    startup: &mut lifecycle::Startup,
) -> Result<(), Box<dyn Error>> {
    let runtime = process_runtime()?;
    let result = runtime.block_on(async {
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut terminate = signal(SignalKind::terminate())?;
        let mut quit = signal(SignalKind::quit())?;
        let stop = async {
            tokio::select! {
                _ = interrupt.recv() => {},
                _ = terminate.recv() => {},
                _ = quit.recv() => {},
            }
        };
        run(options, home, startup, stop).await
    });
    runtime.shutdown_background();
    result
}

async fn run(
    options: &Options,
    home: &Path,
    startup: &mut lifecycle::Startup,
    stop_signal: impl Future<Output = ()>,
) -> Result<(), Box<dyn Error>> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if !options.headless {
        tap::open_tun()?;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let du_fresh = if options.du_managed {
        du_runtime::FreshPermit::classify(home)?
    } else {
        None
    };
    let (mut store, newly_opened) = DirectoryStateStore::open_with_initialization_status(home)
        .map_err(|error| {
            format!(
                "could not acquire state directory {}: {error}",
                home.display()
            )
        })?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let du_generation = if options.du_managed {
        let generation = du_runtime::Generation::acquire(home)?;
        if let Some(permit) = du_fresh {
            permit.consume(newly_opened)?;
            vault::initialize_du_identity(&mut store).await?;
        } else {
            vault::validate_du_identity(&mut store)?;
        }
        Some(generation)
    } else {
        None
    };
    migration::check_ready(home)?;
    let peer_writes = peer_cache::PeerWrites::start(store.try_clone()?)?;
    let (stop, shutdown) = watch::channel(false);
    let (drained, mut wait_for_drain) = watch::channel(false);
    // Keep the directory lock across session restarts. An identity collision
    // replaces the key and restarts the node without admitting another daemon.
    let daemon = async {
        let mut initialize = newly_opened || options.initialize_identity;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if options.du_managed {
            initialize = false;
        }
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
            #[cfg(any(target_os = "linux", target_os = "android"))]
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
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    if options.du_managed {
                        return Err(io::Error::other(
                            "DU node identity collision; automatic rotation refused",
                        )
                        .into());
                    }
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
    let result = tokio::select! {
        biased;
        _ = stop_signal => {
            stop.send_replace(true);
            // Accepted management writes keep the core alive until they finish.
            // Bound the remaining asynchronous teardown once all are drained.
            tokio::select! {
                result = &mut daemon => result,
                _ = wait_for_drain.wait_for(|done| *done) => {
                    match tokio::time::timeout(lifecycle::SHUTDOWN_TIMEOUT, daemon).await {
                        Ok(result) => result,
                        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "shutdown timed out").into()),
                    }
                }
            }
        }
        result = &mut daemon => result,
    };
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if result.is_ok()
        && let Some(generation) = du_generation
    {
        generation.complete()?;
    }
    result
}
