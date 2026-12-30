//! Start and stop a node session with its transport, adapters, and management tasks.

use std::error::Error;
use std::io;
use std::path::Path;
use std::sync::Arc;

use rusttier::{Error as NodeError, NodeRuntime, RuntimeError};
use tokio::sync::{Mutex, oneshot, watch};

use crate::credentials::{METRICS_TOKEN_FILE, TOKEN_FILE, load_or_create_token};
use crate::{
    Options, config, control, lifecycle, management, metrics, policy, reload, sso, tap, vault, wire,
};

const AUTOMATIC_PORT_ATTEMPTS: usize = 256;
const DEFAULT_PRIMARY_PORT: u16 = 9993;

// Preserve which operation produced an OS error even through address diagnostics.
#[derive(Debug)]
pub(super) struct SocketBindError(io::Error);

impl std::fmt::Display for SocketBindError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl Error for SocketBindError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.0)
    }
}

pub(super) fn mark_socket_bind_error(error: io::Error) -> io::Error {
    io::Error::new(error.kind(), SocketBindError(error))
}

#[derive(Debug)]
struct PortErrorContext {
    context: String,
    cause: io::Error,
}

impl std::fmt::Display for PortErrorContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.context, self.cause)
    }
}

impl Error for PortErrorContext {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.cause)
    }
}

pub(super) fn port_error_context(context: String, cause: io::Error) -> io::Error {
    io::Error::new(cause.kind(), PortErrorContext { context, cause })
}

pub(super) fn is_port_conflict(error: &io::Error) -> bool {
    is_port_conflict_on(error, cfg!(windows))
}

fn is_port_conflict_on(mut error: &io::Error, windows: bool) -> bool {
    if error.kind() == io::ErrorKind::AddrInUse {
        return true;
    }
    if !windows {
        return false;
    }
    // An exclusive socket or UDP port exclusion can produce WSAEACCES.
    // Only treat it as a conflict when the failing operation was bind().
    while let Some(cause) = error.get_ref() {
        if let Some(bind) = cause.downcast_ref::<SocketBindError>() {
            const WSAEACCES: i32 = 10013;
            return bind.0.raw_os_error() == Some(WSAEACCES);
        }
        let Some(context) = cause.downcast_ref::<PortErrorContext>() else {
            break;
        };
        error = &context.cause;
    }
    false
}

struct BoundService {
    interfaces: wire::Interfaces,
    transport: wire::DatagramTransport,
    transport_status: wire::TransportStatus,
    http: management::Listeners,
}

fn bind_service(
    underlay: wire::Underlay,
    configured_port: Option<u16>,
    transport_options: wire::TransportOptions,
    management: &management::Access,
) -> io::Result<BoundService> {
    bind_with_port_retry(configured_port, is_port_conflict, |requested_port| {
        // Keep the TCP listeners open while reserving the same port for UDP.
        let http = management::Listeners::bind(requested_port, management).map_err(|error| {
            port_error_context(
                format!("could not bind management TCP port {requested_port}"),
                error,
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
                format!("automatic primary port {port} conflicts with a configured auxiliary port"),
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
    })
}

fn bind_with_port_retry<T>(
    configured_port: Option<u16>,
    is_conflict: impl Fn(&io::Error) -> bool,
    mut bind: impl FnMut(u16) -> io::Result<T>,
) -> io::Result<T> {
    let mut requested_port = configured_port.unwrap_or(DEFAULT_PRIMARY_PORT);
    let mut attempts = AUTOMATIC_PORT_ATTEMPTS;
    loop {
        match bind(requested_port) {
            Err(error)
                if configured_port.is_none()
                    && requested_port == DEFAULT_PRIMARY_PORT
                    && is_conflict(&error) =>
            {
                eprintln!("rusttier-one is selecting another primary port after: {error}");
                requested_port = 0;
            }
            Err(error) if requested_port == 0 && attempts > 1 && is_conflict(&error) => {
                attempts -= 1;
            }
            result => return result,
        }
    }
}

pub(super) async fn run(
    options: &Options,
    home: &Path,
    store: vault::SessionStore,
    (local_config, source_config): (
        config::LocalConfig,
        serde_json::Map<String, serde_json::Value>,
    ),
    discovery: lifecycle::RuntimeFiles<'_>,
    startup: &mut lifecycle::Startup,
    (mut shutdown, drained): (watch::Receiver<bool>, &watch::Sender<bool>),
) -> Result<(), Box<dyn Error>> {
    let policies = policy::NetworkPolicies::open(home)?;
    let live = reload::LiveSettings::parse(&local_config, home, options.bind)?;
    let source = Arc::new(Mutex::new(source_config));
    let settings = &local_config.settings;
    #[cfg(target_os = "linux")]
    let web_app = if settings.enable_web_server {
        crate::web::router(home)
            .inspect_err(|error| {
                eprintln!("rusttier-one could not open the app directory: {error}")
            })
            .unwrap_or_default()
    } else {
        axum::Router::new()
    };
    #[cfg(not(target_os = "linux"))]
    if settings.enable_web_server {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "enableWebServer requires the Linux web host",
        )
        .into());
    }
    #[cfg(windows)]
    let windows_adapter = if options.headless {
        None
    } else if matches!(options.adapter, crate::WindowsAdapter::Tap) {
        if options.wintun_dll.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--wintun-dll requires the Wintun adapter",
            )
            .into());
        }
        Some(tap::Backend::Tap)
    } else {
        let dll = match &options.wintun_dll {
            Some(path) => path.clone(),
            None => std::env::current_exe()?.with_file_name("wintun.dll"),
        };
        let dll = dll.canonicalize().map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("could not find Wintun DLL {}: {error}", dll.display()),
            )
        })?;
        if !dll.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Wintun DLL path is not a file",
            )
            .into());
        }
        Some(tap::Backend::Wintun(dll))
    };
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let tap_workers = (!options.headless)
        .then(|| tap::TapWorkers::start(settings.tap()))
        .transpose()?;
    let management = management::Access::new(live.management_sources);
    let bonding_enabled = live.bonding.is_enabled();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let route_table = match options.route_table {
        Some(number) => crate::routes::ManagedTable::custom(number).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "--route-table must be between 1 and 252",
            )
        })?,
        None => settings.managed_route_table,
    };
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let route_rule_priority = match options.route_rule_priority {
        Some(number) => Some(
            crate::routes::ManagedRulePriority::new(number).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "--route-rule-priority must be between 1 and 32765",
                )
            })?,
        ),
        None => settings.managed_route_rule_priority,
    };
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if route_rule_priority.is_some() && route_table.is_main() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "route rule priority requires a custom route table (1-252)",
        )
        .into());
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let taps = if options.headless {
        tap::TapStates::default()
    } else {
        tap::TapStates::new(home, settings.managed_route_protocol, route_table)
    };
    #[cfg(any(windows, target_os = "macos"))]
    let taps = tap::TapStates::default();
    let underlay = wire::Underlay::new(live.underlay, taps.clone());
    let configured_port = options.port.or(settings.primary_port);
    #[cfg(windows)]
    let use_fixed_default = !options.service;
    #[cfg(not(windows))]
    let use_fixed_default = true;
    let BoundService {
        interfaces,
        transport,
        transport_status,
        http,
    } = bind_service(
        underlay.clone(),
        configured_port.or(use_fixed_default.then_some(DEFAULT_PRIMARY_PORT)),
        live.transport.with_bonding(bonding_enabled),
        &management,
    )?;
    #[cfg(unix)]
    let http = {
        let mut http = http;
        if let Some(socket) = &options.management_socket {
            let policy = management::LocalSocketPolicy {
                #[cfg(any(target_os = "linux", target_os = "android"))]
                du_strict: options.du_managed,
                #[cfg(not(any(target_os = "linux", target_os = "android")))]
                du_strict: false,
                socket_group: options.management_socket_group,
                allowed_peer_uids: options.management_allow_peer_uids.clone(),
                #[cfg(any(target_os = "linux", target_os = "android"))]
                allowed_peer_selinux_context: options.management_allow_peer_selinux_context.clone(),
            };
            http.add_local(socket, policy)?;
        }
        http
    };
    let port = http.port();
    let token = load_or_create_token(&home.join(TOKEN_FILE))?;
    let metrics_token = load_or_create_token(&home.join(METRICS_TOKEN_FILE))?;
    let peer_cache = store.disk.try_clone()?;
    let peer_writes = store.peer_writes.clone();
    lifecycle::prune_old_peers(&peer_cache).await;
    #[cfg(feature = "moon-endpoints")]
    let (transport, moon_streams) = rusttier::MoonTcpTransport::new(transport);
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
    if *shutdown.borrow() {
        runtime.shutdown().await?;
        peer_writes.drain_after_shutdown().await;
        return Err(lifecycle::startup_cancelled().into());
    }
    let node = runtime.handle();
    #[cfg(feature = "peer-display-names")]
    node.configure_peer_display_names(live.peer_display_names)
        .await?;
    let identity = node.id();
    let metrics_path = home.join("metrics.prom");
    let (metrics_enabled, metrics_options) = watch::channel(live.metrics);
    let (stop_metrics, metrics_task) = metrics::start(
        metrics_path.clone(),
        metrics_options,
        transport_status.traffic.clone(),
        metrics::QueueMetrics {
            runtime: node.queue_stats(),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            tap: taps.write_drops.clone(),
        },
    );
    #[cfg(feature = "moon-endpoints")]
    let (moon_endpoints, moon_changes) = watch::channel(live.moon_endpoints);
    #[cfg(feature = "moon-endpoints")]
    let moon_preferences = crate::moon_preferences::Preferences::open(home);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let policy_rules = if !options.headless
        && !route_table.is_main()
        && let Some(priority) = route_rule_priority
    {
        Some(
            crate::per_app::PolicyRuleController::install(
                route_table,
                priority,
                live.per_app_routing.clone(),
                taps.return_route_sources(),
                crate::per_app::PackageCatalogPaths::default(),
            )
            .await?,
        )
    } else {
        None
    };
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let port_forward =
        (!options.headless).then(|| crate::port_forward::PortForwardController::new(taps.clone()));
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(controller) = &port_forward
        && let Err(error) = controller.apply(live.port_forwarding.clone()).await
    {
        eprintln!("rusttier-one could not initialize port forwarding: {error}");
    }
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
        #[cfg(feature = "moon-endpoints")]
        moon_endpoints,
        #[cfg(any(target_os = "linux", target_os = "android"))]
        policy_rules: policy_rules.clone(),
        #[cfg(any(target_os = "linux", target_os = "android"))]
        port_forward: port_forward.clone(),
    };
    let sso = sso::Sso::new(runtime.handle(), port, home)
        .inspect_err(|error| eprintln!("rusttier-one could not initialize OIDC: {error}"))
        .ok();
    let mutations = control::Mutations::default();
    let app = control::router(
        runtime.handle(),
        &token,
        taps.clone(),
        policies.clone(),
        transport_status.clone(),
        control::LocalManagement {
            home_dir: home.to_owned(),
            config: source,
            bind_override: options.bind,
            sso,
            mutations: mutations.clone(),
            #[cfg(feature = "moon-endpoints")]
            moon_probe: Some(crate::moon_probe::MoonProbe::new(
                moon_changes.clone(),
                moon_preferences.clone(),
                moon_streams.clone(),
                underlay.clone(),
                #[cfg(feature = "peer-speed-test")]
                transport_status,
            )),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            policy_rules: policy_rules.clone(),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            port_forward: port_forward.clone(),
        },
    )
    .merge(metrics::router(metrics_path, &token, &metrics_token));
    #[cfg(target_os = "linux")]
    let app = app.merge(web_app);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let subnet_forward = crate::subnet_forward::SubnetForwardController::new(policy_rules.clone());
    // Publish discovery only after the node has accepted its initial configuration.
    if let Err(error) = discovery.publish(port) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            if let Some(controller) = port_forward {
                controller.remove().await;
            }
            // Startup already failed. Attempt all cleanup, preserving the startup error.
            let _ = subnet_forward.remove_checked().await;
            if let Some(rules) = policy_rules {
                let _ = rules.remove_checked().await;
            }
        }
        return Err(error.into());
    }
    let (stop_wire, wire_shutdown) = oneshot::channel();
    let (stop_reload, reload_shutdown) = oneshot::channel();
    let (stop_cache, cache_shutdown) = oneshot::channel();
    let reload_task = tokio::spawn(reload.run(reload_shutdown));
    #[cfg(feature = "moon-endpoints")]
    let moon_task = tokio::spawn(crate::moon_endpoints::run(
        runtime.handle(),
        moon_changes,
        moon_preferences.subscribe(),
        moon_streams,
        underlay,
    ));
    let wire_task = tokio::spawn(interfaces.run(
        runtime.handle(),
        identity,
        home.join("upnp-mappings.json"),
        wire_shutdown,
    ));
    let cache_task = tokio::spawn(lifecycle::maintain_peer_cache(peer_cache, cache_shutdown));
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let policy_source_task = policy_rules
        .as_ref()
        .map(|controller| controller.spawn_source_sync(taps.subscribe_source_addresses()));
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let port_forward_task = port_forward
        .as_ref()
        .map(|controller| controller.spawn_sync(taps.subscribe_listen_endpoints()));
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let subnet_forward_task =
        subnet_forward.spawn_sync(taps.clone(), taps.subscribe_local_gateway_routes());
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let tap_task = tap_workers.as_ref().map(|workers| {
        workers
            .handle()
            .spawn(tap::run(runtime.handle(), taps, policies, workers.queues))
    });
    #[cfg(target_os = "macos")]
    let tap_task =
        (!options.headless).then(|| tokio::spawn(tap::run(runtime.handle(), taps, policies)));
    #[cfg(windows)]
    let dns_owner = {
        let owner = rusttier_windows::DnsOwner::for_state(home)?;
        if let Err(error) = owner.withdraw_previous_rules() {
            eprintln!("rusttier-one could not retire stale Windows DNS rules: {error}");
        }
        owner
    };
    #[cfg(windows)]
    let (stop_adapters, tap_task) = match windows_adapter {
        Some(backend) => {
            let (stop, stopped) = oneshot::channel();
            (
                Some(stop),
                Some(tokio::spawn(tap::run(
                    runtime.handle(),
                    taps,
                    policies,
                    backend,
                    dns_owner,
                    stopped,
                ))),
            )
        }
        None => (None, None),
    };

    let app = management::restrict(app, management);
    // Give the signal receiver a poll before handing readiness to the launcher.
    tokio::task::yield_now().await;
    let cancelled = *shutdown.borrow();
    // Management UDS bind happens early; only this late provider represents
    // initialized node/config/runtime. No early ready on a failed startup.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let (du_ready, readiness_error) = if !cancelled {
        match options
            .du_ready_socket
            .as_deref()
            .map(crate::du_runtime::ReadySocket::bind)
            .transpose()
        {
            Ok(ready) => (ready, None),
            Err(error) => (None, Some(error)),
        }
    } else {
        (None, None)
    };
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let readiness_failed = readiness_error.is_some();
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let readiness_failed = false;
    let server = management::serve(
        http,
        app,
        async move {
            if !readiness_failed {
                tokio::select! {
                    _ = shutdown.wait_for(|stop| *stop) => {},
                    _ = node.wait_for_stop() => {},
                }
            }
            #[cfg(any(target_os = "linux", target_os = "android"))]
            drop(du_ready);
        },
        mutations.close_and_wait(),
    );
    if !cancelled && !readiness_failed {
        startup.ready();
    }
    server.await;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let endpoint_cleanup = if options.du_managed {
        // Drops attempt exact-inode unlink. A changed/remaining pathname must
        // prevent a clean-stop claim even though network teardown proceeds.
        [
            options.management_socket.as_deref(),
            options.du_ready_socket.as_deref(),
        ]
        .into_iter()
        .flatten()
        .try_for_each(|path| match std::fs::symlink_metadata(path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
            Ok(_) => Err(io::Error::other(
                "DU socket endpoint remained after shutdown",
            )),
        })
    } else {
        Ok(())
    };
    drained.send_replace(true);
    let _ = stop_cache.send(());
    let _ = stop_reload.send(());
    let _ = reload_task.await;
    #[cfg(feature = "moon-endpoints")]
    {
        moon_task.abort();
        let _ = moon_task.await;
    }
    let _ = stop_metrics.send(());
    let _ = metrics_task.await;
    #[cfg(unix)]
    if let Some(task) = tap_task {
        task.abort();
        let _ = task.await;
    }
    // Release TAPs while the node still owns its frame ports, then stop the
    // underlay and let the node finish persisting its state.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let tap_shutdown = match tap_workers {
        Some(workers) => workers.shutdown().await,
        None => Ok(()),
    };
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let policy_cleanup = {
        if let Some(task) = port_forward_task {
            task.abort();
            let _ = task.await;
        }
        if let Some(controller) = port_forward {
            controller.remove().await;
        }
        subnet_forward_task.abort();
        let _ = subnet_forward_task.await;
        if let Some(task) = policy_source_task {
            task.abort();
            let _ = task.await;
        }
        let subnet_cleanup = subnet_forward.remove_checked().await;
        let rule_cleanup = match policy_rules {
            Some(rules) => rules.remove_checked().await,
            None => Ok(()),
        };
        // Both cleanups run even when one fails. Do not report a clean daemon
        // stop when owned kernel state remains uncertain.
        subnet_cleanup.and(rule_cleanup)
    };
    #[cfg(windows)]
    if let (Some(stop), Some(task)) = (stop_adapters, tap_task) {
        let _ = stop.send(());
        let _ = task.await;
    }
    let _ = stop_wire.send(());
    let _ = wire_task.await;
    let _ = cache_task.await;
    let node_shutdown = runtime.shutdown().await;
    peer_writes.drain_after_shutdown().await;
    #[cfg(feature = "trace")]
    let _ = trace_task.await;
    let discovery_cleanup = discovery.remove();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    tap_shutdown?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    policy_cleanup?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    endpoint_cleanup?;
    discovery_cleanup?;
    node_shutdown?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(error) = readiness_error {
        return Err(error.into());
    }
    if cancelled {
        Err(lifecycle::startup_cancelled().into())
    } else {
        Ok(())
    }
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

#[cfg(test)]
mod port_retry_tests {
    use super::*;

    fn win_bind_conflict() -> io::Error {
        port_error_context(
            "could not bind 192.0.2.1:49152 on test interface".into(),
            mark_socket_bind_error(io::Error::from_raw_os_error(10013)),
        )
    }

    #[test]
    fn windows_conflict_on_ephemeral_candidate_retries() {
        let mut requested = Vec::new();
        let port = bind_with_port_retry(
            None,
            |error| is_port_conflict_on(error, true),
            |port| {
                requested.push(port);
                match requested.len() {
                    1 => Err(io::ErrorKind::AddrInUse.into()),
                    2 => Err(win_bind_conflict()),
                    _ => Ok(49153),
                }
            },
        )
        .unwrap();
        assert_eq!(port, 49153);
        assert_eq!(requested, [9993, 0, 0]);
    }

    #[test]
    fn windows_bind_retry_is_bounded_and_fixed_port_is_strict() {
        for (configured, expected_attempts) in
            [(None, 1 + AUTOMATIC_PORT_ATTEMPTS), (Some(9993), 1)]
        {
            let mut attempts = 0;
            let err = bind_with_port_retry(
                configured,
                |error| is_port_conflict_on(error, true),
                |_| {
                    attempts += 1;
                    Err::<(), _>(win_bind_conflict())
                },
            )
            .unwrap_err();
            assert_eq!(attempts, expected_attempts);
            assert!(err.to_string().contains("192.0.2.1:49152"));
        }
    }

    #[test]
    fn only_windows_bind_wsaeacces_is_a_conflict() {
        let unrelated = port_error_context(
            "interface option".into(),
            io::Error::from_raw_os_error(10013),
        );
        assert!(!is_port_conflict_on(&unrelated, true));
        assert!(!is_port_conflict_on(&win_bind_conflict(), false));
        assert!(!is_port_conflict_on(
            &mark_socket_bind_error(io::ErrorKind::PermissionDenied.into()),
            true
        ));
    }
}
