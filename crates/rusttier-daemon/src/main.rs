mod config;
mod control;
mod dns;
mod jsonp;
mod lifecycle;
mod management;
mod metrics;
mod policy;
mod privileges;
mod reload;
mod routes;
mod sso;
mod tap;
mod vault;
mod web;
mod wire;

use std::error::Error;
use std::fs;
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use rusttier::{DirectoryStateStore, Error as NodeError, NodeRuntime, RuntimeError};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Mutex, oneshot, watch};

const TOKEN_FILE: &str = "authtoken.secret";
const METRICS_TOKEN_FILE: &str = "metricstoken.secret";
const DEFAULT_STATE_DIR: &str = "/var/lib/rusttier-one";
const AUTOMATIC_PORT_ATTEMPTS: usize = 256;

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
    #[arg(long, hide = true, conflicts_with = "daemonize")]
    background_child: bool,
}

fn main() -> ExitCode {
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
    let mut store = DirectoryStateStore::open(home).map_err(|error| {
        format!(
            "could not acquire state directory {}: {error}",
            home.display()
        )
    })?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut quit = signal(SignalKind::quit())?;
    let (stop, shutdown) = watch::channel(false);
    let daemon = async {
        while !*shutdown.borrow() {
            let discovery = lifecycle::RuntimeFiles::claim(home)?;
            startup.attach_log(home)?;
            let config = config::LocalConfig::load(home, None)
                .map_err(|error| format!("could not read local.conf: {error}"))?;
            let vault = vault::Vault::configure(config.0.settings.vault.as_ref())?;
            let identity = match &vault {
                Some(vault) => vault.prepare(&mut store).await?,
                None => None,
            };
            let session_store = vault::SessionStore {
                disk: store.try_clone()?,
                identity: identity.clone(),
            };
            match run_session(
                options,
                home,
                session_store,
                config,
                discovery,
                startup,
                shutdown.clone(),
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
        result = &mut daemon => result,
        _ = async {
            tokio::select! {
                _ = interrupt.recv() => {},
                _ = terminate.recv() => {},
                _ = quit.recv() => {},
            }
        } => {
            stop.send_replace(true);
            match tokio::time::timeout(lifecycle::SHUTDOWN_TIMEOUT, daemon).await {
                Ok(result) => result,
                Err(_) => {
                    eprintln!("rusttier-one shutdown timed out");
                    Ok(())
                }
            }
        }
    }
}

struct BoundService {
    interfaces: wire::Interfaces,
    transport: wire::LinuxTransport,
    transport_status: wire::TransportStatus,
    http: management::Listeners,
}

fn bind_service(
    underlay: wire::Underlay,
    requested_port: u16,
    transport_options: wire::TransportOptions,
    management: &management::Access,
) -> io::Result<BoundService> {
    let mut attempts = if requested_port == 0 {
        AUTOMATIC_PORT_ATTEMPTS
    } else {
        1
    };
    loop {
        let result = (|| {
            // Keep the TCP listeners open while reserving the same port for UDP.
            let http =
                management::Listeners::bind(requested_port, management).map_err(|error| {
                    io::Error::new(
                        error.kind(),
                        format!("could not bind management TCP port {requested_port}: {error}"),
                    )
                })?;
            let port = http.port();
            let auxiliary = [
                transport_options.ports.secondary,
                transport_options.ports.mapped,
            ];
            if requested_port == 0 && auxiliary.contains(&Some(port)) {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!(
                        "automatic primary port {port} conflicts with a configured auxiliary port"
                    ),
                ));
            }
            let (interfaces, transport, transport_status) =
                wire::Interfaces::bind(underlay.clone(), port, transport_options)?;
            Ok(BoundService {
                interfaces,
                transport,
                transport_status,
                http,
            })
        })();
        attempts -= 1;
        match result {
            Err(error) if attempts > 0 && error.kind() == io::ErrorKind::AddrInUse => continue,
            result => return result,
        }
    }
}

async fn run_session(
    options: &Options,
    home: &Path,
    store: vault::SessionStore,
    (local_config, source_config): (
        config::LocalConfig,
        serde_json::Map<String, serde_json::Value>,
    ),
    discovery: lifecycle::RuntimeFiles<'_>,
    startup: &mut lifecycle::Startup,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), Box<dyn Error>> {
    let policies = policy::NetworkPolicies::open(home)?;
    let live = reload::LiveSettings::parse(&local_config, home, options.bind)?;
    let source = Arc::new(Mutex::new(source_config));
    let settings = &local_config.settings;
    let web_app = if settings.enable_web_server {
        web::router(home)
            .inspect_err(|error| {
                eprintln!("rusttier-one could not open the app directory: {error}")
            })
            .unwrap_or_default()
    } else {
        axum::Router::new()
    };
    let tap_workers = (!options.headless)
        .then(|| tap::TapWorkers::start(settings.tap()))
        .transpose()?;
    let management = management::Access::new(live.management_sources);
    let bonding_enabled = live.bonding.is_enabled();
    let taps = if options.headless {
        tap::TapStates::default()
    } else {
        tap::TapStates::new(home)
    };
    let BoundService {
        interfaces,
        transport,
        transport_status,
        http,
    } = bind_service(
        wire::Underlay::new(live.underlay, taps.clone()),
        options.port.or(settings.primary_port).unwrap_or(9993),
        live.transport.with_bonding(bonding_enabled),
        &management,
    )?;
    let port = http.port();
    let token = load_or_create_token(&home.join(TOKEN_FILE))?;
    let metrics_token = load_or_create_token(&home.join(METRICS_TOKEN_FILE))?;
    let peer_cache = store.disk.try_clone()?;
    lifecycle::prune_old_peers(&peer_cache).await;
    let runtime = NodeRuntime::start(store, transport, live.options)
        .await
        .map_err(|error| match error {
            RuntimeError::Node(NodeError::InvalidIdentity) => io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{error} in {}", home.join("identity.secret").display()),
            )
            .into(),
            error => Box::<dyn Error>::from(error),
        })?;
    #[cfg(feature = "trace")]
    let trace_task = tokio::spawn(log_native_trace(runtime.handle().events()));
    runtime
        .handle()
        .configure_local(live.options, live.paths.clone())
        .await?;
    if bonding_enabled {
        runtime
            .handle()
            .configure_bonding(live.bonding.clone())
            .await?;
    }
    let node = runtime.handle();
    let identity = node.id();
    let metrics_path = home.join("metrics.prom");
    let (metrics_enabled, metrics_options) = watch::channel(live.metrics);
    let (stop_metrics, metrics_task) = metrics::start(
        metrics_path.clone(),
        metrics_options,
        transport_status.traffic.clone(),
    );
    let reload = reload::Reload {
        home: home.to_owned(),
        bind: options.bind,
        source: source.clone(),
        node: runtime.handle(),
        transport: transport_status.clone(),
        options: live.options,
        paths: live.paths,
        metrics: metrics_enabled,
        bonding: live.bonding,
        management: management.clone(),
    };
    let sso = sso::Sso::new(runtime.handle(), port, home)
        .inspect_err(|error| eprintln!("rusttier-one could not initialize OIDC: {error}"))
        .ok();
    let app = control::router(
        runtime.handle(),
        &token,
        taps.clone(),
        policies.clone(),
        transport_status,
        control::LocalManagement {
            home_dir: home.to_owned(),
            config: source,
            bind_override: options.bind,
            sso,
        },
    )
    .merge(metrics::router(metrics_path, &token, &metrics_token))
    .merge(web_app);
    discovery.publish(port)?;
    let (stop_wire, wire_shutdown) = oneshot::channel();
    let (stop_reload, reload_shutdown) = oneshot::channel();
    let (stop_cache, cache_shutdown) = oneshot::channel();
    let reload_task = tokio::spawn(reload.run(reload_shutdown));
    let wire_task = tokio::spawn(interfaces.run(runtime.handle(), identity, wire_shutdown));
    let cache_task = tokio::spawn(lifecycle::maintain_peer_cache(peer_cache, cache_shutdown));
    let tap_task = tap_workers.as_ref().map(|workers| {
        workers
            .handle()
            .spawn(tap::run(runtime.handle(), taps, policies, workers.queues))
    });

    let app = management::restrict(app, management);
    let server = management::serve(http, app, async move {
        tokio::select! {
            _ = shutdown.wait_for(|stop| *stop) => {},
            _ = node.wait_for_stop() => {},
        }
    });
    startup.ready();
    server.await;
    let _ = stop_cache.send(());
    let _ = stop_reload.send(());
    let _ = reload_task.await;
    let _ = stop_metrics.send(());
    let _ = metrics_task.await;
    if let Some(task) = tap_task {
        task.abort();
        let _ = task.await;
    }
    let tap_shutdown = match tap_workers {
        Some(workers) => workers.shutdown().await,
        None => Ok(()),
    };
    let _ = stop_wire.send(());
    let _ = wire_task.await;
    let _ = cache_task.await;
    let node_shutdown = runtime.shutdown().await;
    #[cfg(feature = "trace")]
    let _ = trace_task.await;
    let discovery_cleanup = discovery.remove();
    tap_shutdown?;
    discovery_cleanup?;
    node_shutdown?;
    Ok(())
}

#[cfg(feature = "trace")]
async fn log_native_trace(mut events: tokio::sync::broadcast::Receiver<rusttier::RuntimeEvent>) {
    use tokio::sync::broadcast::error::RecvError;

    loop {
        match events.recv().await {
            Ok(rusttier::RuntimeEvent::Trace(message)) => eprintln!("{message}"),
            Ok(_) | Err(RecvError::Lagged(_)) => {}
            Err(RecvError::Closed) => break,
        }
    }
}

fn load_or_create_token(path: &Path) -> io::Result<String> {
    const MAX_FILE_BYTES: usize = 4096;
    match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => {
            let metadata = file.metadata()?;
            if !metadata.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("{} must be a private regular file", path.display()),
                ));
            }
            if metadata.permissions().mode() & 0o077 != 0 {
                file.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            let mut contents = String::new();
            file.take((MAX_FILE_BYTES + 1) as u64)
                .read_to_string(&mut contents)?;
            let token = contents.trim_matches([' ', '\t', '\r', '\n', '\0']);
            if contents.len() > MAX_FILE_BYTES
                || !(24..=128).contains(&token.len())
                || !token.bytes().all(|byte| byte.is_ascii_graphic())
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid token in {}", path.display()),
                ));
            }
            Ok(token.to_owned())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut random = [0u8; 32];
            getrandom::fill(&mut random).map_err(|error| io::Error::other(error.to_string()))?;
            let token: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
            write_private(path, token.as_bytes())?;
            Ok(token)
        }
        Err(error) => Err(error),
    }
}

fn write_private(path: &Path, value: &[u8]) -> io::Result<()> {
    stage_private(path, value)?.persist(path)?;
    fs::File::open(path.parent().unwrap())?.sync_all()
}

fn stage_private(path: &Path, value: &[u8]) -> io::Result<tempfile::NamedTempFile> {
    let parent = path.parent().unwrap();
    let mut staging = tempfile::NamedTempFile::new_in(parent)?;
    staging.write_all(value)?;
    staging.as_file().sync_all()?;
    Ok(staging)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_padded_token_without_accepting_a_truncated_file() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join(TOKEN_FILE);
        let token = "a".repeat(128);
        let padded = format!(" \0\t{token}\r\n\0");
        write_private(&path, padded.as_bytes()).unwrap();
        assert_eq!(load_or_create_token(&path).unwrap(), token);
        assert_eq!(fs::read(&path).unwrap(), padded.as_bytes());

        let oversized = format!("{padded}{}another-token", " ".repeat(4096));
        write_private(&path, oversized.as_bytes()).unwrap();
        assert_eq!(
            load_or_create_token(&path).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
