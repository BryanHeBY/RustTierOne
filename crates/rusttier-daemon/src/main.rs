mod config;
mod control;
mod dns;
mod management;
mod metrics;
mod policy;
mod routes;
mod sso;
mod tap;
mod wire;

use std::error::Error;
use std::fs;
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use clap::Parser;
use rusttier::{DirectoryStateStore, NodeRuntime};
use tokio::signal::unix::{SignalKind, signal};

const TOKEN_FILE: &str = "authtoken.secret";
const METRICS_TOKEN_FILE: &str = "metricstoken.secret";
const PORT_FILE: &str = "zerotier-one.port";

#[derive(Parser)]
#[command(version, about)]
struct Options {
    /// State directory for this RustTier node.
    #[arg(short = 'D', long, default_value = "/var/lib/rusttier-one")]
    state_dir: PathBuf,
    /// UDP transport and loopback HTTP port. Use 0 to select a port automatically.
    #[arg(short, long)]
    port: Option<u16>,
    /// Local IPv4 or IPv6 address. An unspecified address enables discovery of underlay interfaces.
    #[arg(long)]
    bind: Option<IpAddr>,
    /// Run the node without creating Linux TAP interfaces.
    #[arg(long)]
    headless: bool,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let options = Options::parse();
    if !options.headless {
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")
            .map_err(|error| format!("could not open /dev/net/tun: {error}"))?;
    }
    let store = DirectoryStateStore::open(&options.state_dir)?;
    let policies = policy::NetworkPolicies::open(&options.state_dir)?;
    let (local_config, source_config) = config::LocalConfig::load(&options.state_dir)
        .map_err(|error| format!("could not read local.conf: {error}"))?;
    let underlay = local_config.underlay(options.bind)?;
    let physical_paths = local_config.physical_paths(&options.state_dir)?;
    let settings = &local_config.settings;
    let tap_workers = (!options.headless)
        .then(|| tap::TapWorkers::start(settings.tap()))
        .transpose()?;
    let management_sources = settings.management_sources()?;
    let bonding = settings.bonding()?;
    let mut relay = settings.relay()?;
    if bonding.is_enabled() {
        relay.allowed = false;
        relay.forced = false;
    }
    let port_path = options.state_dir.join(PORT_FILE);
    match fs::remove_file(&port_path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }

    let taps = if options.headless {
        tap::TapStates::default()
    } else {
        tap::TapStates::open(&options.state_dir)?
    };
    let (interfaces, transport, transport_status) = wire::Interfaces::bind(
        underlay,
        options.port.or(settings.primary_port).unwrap_or(9993),
        taps.clone(),
        relay,
        settings.ports(),
    )?;
    let port = interfaces.port();
    let http = management::Listeners::bind(port, &management_sources)
        .map_err(|error| format!("could not bind management TCP port {port}: {error}"))?;
    let token = load_or_create_token(&options.state_dir.join(TOKEN_FILE))?;
    let metrics_token = load_or_create_token(&options.state_dir.join(METRICS_TOKEN_FILE))?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;

    let runtime = NodeRuntime::start(store, transport, settings.node()).await?;
    for (prefix, config) in physical_paths {
        runtime
            .handle()
            .set_physical_path(prefix, Some(config))
            .await?;
    }
    if bonding.is_enabled() {
        runtime.handle().configure_bonding(bonding).await?;
    }
    let identity = runtime.handle().status().await?.id;
    let metrics_path = options.state_dir.join("metrics.prom");
    let metrics_task = metrics::start(
        metrics_path.clone(),
        settings.enable_metrics,
        transport_status.traffic.clone(),
    );
    let sso = sso::Sso::new(runtime.handle(), port)
        .inspect_err(|error| eprintln!("rusttierd could not initialize OIDC: {error}"))
        .ok();
    let app = control::router(
        runtime.handle(),
        &token,
        taps.clone(),
        policies.clone(),
        transport_status,
        control::LocalManagement {
            home_dir: options.state_dir.clone(),
            config: source_config,
            sso,
        },
    )
    .merge(metrics::router(metrics_path, &token, &metrics_token));
    write_private(&port_path, port.to_string().as_bytes())?;
    let (stop_wire, wire_shutdown) = tokio::sync::oneshot::channel();
    let wire_task = tokio::spawn(interfaces.run(runtime.handle(), identity, wire_shutdown));
    let tap_task = tap_workers.as_ref().map(|workers| {
        workers
            .handle()
            .spawn(tap::run(runtime.handle(), taps, policies, workers.queues))
    });

    let app = management::restrict(app, management_sources);
    let server = axum::serve(
        http,
        app.into_make_service_with_connect_info::<management::Peer>(),
    )
    .with_graceful_shutdown(async move {
        tokio::select! {
            _ = interrupt.recv() => {},
            _ = terminate.recv() => {},
        }
    });
    let server_result = server.await;
    if let Some((stop, task)) = metrics_task {
        let _ = stop.send(());
        let _ = task.await;
    }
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
    let port_cleanup = fs::remove_file(&port_path);
    let node_shutdown = runtime.shutdown().await;
    server_result?;
    tap_shutdown?;
    port_cleanup?;
    node_shutdown?;
    Ok(())
}

fn load_or_create_token(path: &Path) -> io::Result<String> {
    match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => {
            let metadata = file.metadata()?;
            if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("{} must be a private regular file", path.display()),
                ));
            }
            let mut token = String::new();
            file.take(129).read_to_string(&mut token)?;
            if token.len() < 24 || token.len() > 128 || !token.bytes().all(|b| b.is_ascii_graphic())
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid token in {}", path.display()),
                ));
            }
            Ok(token)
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
