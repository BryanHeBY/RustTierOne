//! Keep management I/O off the UI thread and publish typed desktop state.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs::File;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::time::{Duration, Instant};

use hyper::{Method, body::Bytes};
use rusttier_management_client::ManagementClient;
use rusttier_management_client::moon_probe::{MoonPreference, MoonProbeRequest, MoonProbeResult};
use rusttier_management_client::peer_names::{PeerNameEdit, PeerNameSettings};
use rusttier_management_client::peer_speed_test::{
    MoonSpeedTestRequest, PeerSpeedTestReply, PeerSpeedTestRequest, PeerSpeedTestSupport,
};
use rusttier_management_client::probe::{ProbeResult, ProbeTarget};
use rusttier_management_client::service::{self, Operation, Status as ServiceStatus};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use tokio::sync::watch;

#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Status {
    pub address: String,
    pub online: bool,
    #[serde(default)]
    pub tcp_fallback_active: bool,
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Network {
    #[serde(default)]
    pub enabled: Option<bool>,
    pub id: String,
    pub name: String,
    pub status: String,
    pub port_device_name: String,
    pub assigned_addresses: Vec<String>,
    #[serde(rename = "authenticationURL")]
    pub login_url: Option<String>,
    pub allow_managed: bool,
    pub allow_global: bool,
    pub allow_default: bool,
    #[serde(rename = "allowDNS")]
    pub allow_dns: bool,
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Peer {
    pub address: String,
    pub display_name: Option<String>,
    pub role: String,
    pub latency: i64,
    pub paths: Vec<PeerPath>,
    #[serde(default)]
    pub network_ips: Vec<PeerIp>,
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PeerIp {
    pub network_id: String,
    pub address: IpAddr,
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PeerPath {
    pub address: String,
    pub active: bool,
    pub expired: bool,
    pub preferred: bool,
    pub last_receive: u64,
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MoonEntry {
    pub id: String,
    pub name: String,
    pub seed: Option<String>,
    pub waiting: bool,
    pub direct_root_path: bool,
    pub roots: Vec<MoonRoot>,
    #[serde(default)]
    pub timestamp: Option<u64>,
    #[serde(default)]
    pub rusttier_endpoints: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub endpoint_preference_supported: bool,
    #[serde(default)]
    pub endpoint_preference: Option<MoonPreference>,
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MoonRoot {
    pub identity: String,
    pub stable_endpoints: Vec<String>,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Snapshot {
    pub status: Status,
    pub networks: Vec<Network>,
    pub peers: Arc<Vec<Peer>>,
    pub peer_error: Option<String>,
    pub moons: Option<Result<Vec<MoonEntry>, String>>,
    pub peer_names: Option<PeerNameSettings>,
    pub peer_speed_test: bool,
    pub moon_speed_test: bool,
}

impl Snapshot {
    pub fn report(&self) -> String {
        let networks: Vec<_> = self
            .networks
            .iter()
            .map(|network| {
                json!({
                    "id": network.id,
                    "status": network.status,
                    "assignedAddresses": network.assigned_addresses,
                    "portDeviceName": network.port_device_name,
                    "allowManaged": network.allow_managed,
                    "allowGlobal": network.allow_global,
                    "allowDefault": network.allow_default,
                    "allowDNS": network.allow_dns,
                })
            })
            .collect();
        serde_json::to_string_pretty(&json!({
            "address": self.status.address,
            "online": self.status.online,
            "tcpFallbackActive": self.status.tcp_fallback_active,
            "networks": networks,
        }))
        .expect("diagnostic data is serializable")
    }
}

#[derive(Clone, Default, PartialEq)]
pub(crate) struct View {
    pub result: Option<Result<Snapshot, ConnectionFailure>>,
    pub notice: Option<String>,
    pub service: Option<ServiceStatus>,
    pub startup: Option<service::StartupPolicy>,
    pub probe: Option<Result<ProbeResult, String>>,
    pub moon_probes: BTreeMap<(String, u64), MoonProbeState>,
    pub speed_test: Option<(SpeedTestDestination, PeerSpeedTestState)>,
    pub speed_support: BTreeMap<String, SpeedSupportState>,
    pub peers_refreshing: bool,
    pub administrator_busy: bool,
    pub service_operation: Option<Operation>,
    pub network_operation: bool,
    #[cfg(target_os = "linux")]
    pub grant: Option<Result<(), io::ErrorKind>>,
    #[cfg(target_os = "linux")]
    pub pending_group: Option<crate::platform::linux_access::Access>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum MoonProbeState {
    Running,
    Complete(Result<Vec<MoonProbeResult>, String>),
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum PeerSpeedTestState {
    Running,
    Complete(Result<PeerSpeedTestReply, String>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SpeedSupportState {
    Checking(Instant),
    Complete(PeerSpeedTestSupport),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum SpeedTestDestination {
    Peer(String),
    Moon {
        world: String,
        root: String,
        endpoint: String,
    },
}

impl View {
    fn node_id(&self) -> Option<&str> {
        self.result
            .as_ref()?
            .as_ref()
            .ok()
            .map(|snapshot| snapshot.status.address.as_str())
    }

    pub(crate) fn probing_moons(&self) -> bool {
        self.moon_probes
            .values()
            .any(|state| matches!(state, MoonProbeState::Running))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ConnectionFailure {
    Service(ServiceStatus),
    Unavailable,
    #[cfg(target_os = "linux")]
    LinuxAccess(crate::platform::linux_access::Access),
    #[cfg(target_os = "macos")]
    MacAccess,
    #[cfg(windows)]
    WindowsAccess,
    Custom(String),
}

#[derive(Clone, Copy)]
pub(crate) enum Observation {
    None,
    Peers,
    Settings,
}

#[derive(Clone)]
pub(crate) enum Action {
    Refresh,
    RefreshPeers,
    Observe(Observation),
    Service(Operation),
    #[cfg(target_os = "linux")]
    GrantDesktopAccess,
    Probe(String, ProbeTarget),
    ProbeMoon(String, u64, MoonProbeRequest),
    TestSpeed(SpeedTestDestination, PeerSpeedTestRequest),
    CheckSpeedSupport {
        node: String,
        peers: Vec<String>,
        retry: bool,
    },
    Join(String),
    Leave(String),
    SetNetworkEnabled {
        id: String,
        enabled: bool,
    },
    SetAllNetworksEnabled(bool),
    EditPeerName(PeerNameEdit),
    OrbitMoon {
        seed: String,
        id: Option<String>,
        name: String,
    },
    ImportMoon {
        path: PathBuf,
        name: String,
    },
    RemoveMoon(String),
    SetMoonPreference(String, Option<MoonPreference>),
    Set {
        id: String,
        key: &'static str,
        value: bool,
    },
}

#[derive(Default)]
struct PeerCache {
    node: String,
    peers: Arc<Vec<Peer>>,
    error: Option<String>,
}

impl PeerCache {
    fn update(&mut self, node: &str, response: Option<Result<Vec<Peer>, String>>) {
        if self.node != node {
            *self = Self {
                node: node.to_owned(),
                ..Self::default()
            };
        }
        match response {
            Some(Ok(mut peers)) => {
                peers.sort_by(|left, right| {
                    (&left.display_name, &left.address).cmp(&(&right.display_name, &right.address))
                });
                if *self.peers != peers {
                    self.peers = Arc::new(peers);
                }
                self.error = None;
            }
            Some(Err(error)) => self.error = Some(error),
            None => {}
        }
    }
}

pub(crate) type ViewUpdates = watch::Receiver<Arc<View>>;
pub(crate) type Worker = (SyncSender<Action>, ViewUpdates);

pub(crate) fn start(state: PathBuf) -> std::io::Result<Worker> {
    let (send, receive) = mpsc::sync_channel(8);
    let (published, view) = watch::channel(Arc::new(View::default()));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    std::thread::Builder::new()
        .name("rusttier-desktop-management".into())
        .spawn(move || {
            let mut action = Action::Refresh;
            let mut observation = Observation::None;
            let mut peer_cache = PeerCache::default();
            let mut probe = None;
            #[cfg(target_os = "linux")]
            let mut grant = None;
            loop {
                let service_action = if let Action::Service(operation) = action {
                    Some(operation)
                } else {
                    None
                };
                #[cfg(target_os = "linux")]
                let granting = matches!(action, Action::GrantDesktopAccess);
                #[cfg(not(target_os = "linux"))]
                let granting = false;
                if service_action.is_some() || granting {
                    published.send_modify(|view| {
                        let view = Arc::make_mut(view);
                        view.administrator_busy = true;
                        view.service_operation = service_action;
                    });
                }
                if matches!(
                    action,
                    Action::SetNetworkEnabled { .. } | Action::SetAllNetworksEnabled(_)
                ) {
                    published.send_modify(|view| {
                        Arc::make_mut(view).network_operation = true;
                    });
                }
                #[cfg(target_os = "linux")]
                if granting {
                    grant =
                        Some(crate::platform::linux_access::grant().map_err(|error| error.kind()));
                    action = Action::Refresh;
                }
                let service_error = service_action
                    .and_then(|operation| crate::platform::service_action(operation).err())
                    .map(|error| error.to_string());
                let service = service::operate(Operation::Status).ok();
                let startup = service::startup_policy().ok();
                if let Action::Probe(ref id, target) = action {
                    let result = runtime
                        .block_on(async {
                            connect(&state, service)?.probe_network(id, target).await
                        })
                        .map_err(|error| error.to_string());
                    probe = Some(result);
                }
                if let Action::ProbeMoon(ref id, revision, ref filter) = action {
                    probe_moons(
                        state.clone(),
                        service,
                        vec![(id.clone(), revision)],
                        filter.clone(),
                        published.clone(),
                    );
                }
                if let Action::TestSpeed(ref destination, ref options) = action {
                    start_speed_test(
                        state.clone(),
                        service,
                        destination.clone(),
                        options.clone(),
                        published.clone(),
                    );
                }
                if let Action::CheckSpeedSupport {
                    ref node,
                    ref peers,
                    retry,
                } = action
                {
                    start_speed_support(
                        state.clone(),
                        service,
                        node.clone(),
                        peers,
                        retry,
                        published.clone(),
                    );
                }
                if let Action::Observe(next) = action {
                    observation = next;
                }
                let refresh_peers = matches!(action, Action::RefreshPeers);
                if refresh_peers {
                    published.send_modify(|view| Arc::make_mut(view).peers_refreshing = true);
                }
                let (result, notice) = runtime.block_on(operate(
                    &state,
                    service,
                    action,
                    if refresh_peers {
                        Observation::Peers
                    } else {
                        observation
                    },
                    &mut peer_cache,
                ));
                #[cfg(target_os = "linux")]
                if matches!(
                    result,
                    Ok(_)
                        | Err(ConnectionFailure::LinuxAccess(
                            crate::platform::linux_access::Access::NeedsNewSession
                        ))
                ) {
                    grant = None;
                }
                #[cfg(target_os = "linux")]
                let pending_group = if matches!(observation, Observation::Settings)
                    && result.is_err()
                    && !matches!(result, Err(ConnectionFailure::LinuxAccess(_)))
                    && state == rusttier_management_client::default_state_dir()
                {
                    crate::platform::linux_access::pending_group_membership()
                } else {
                    None
                };
                let targets = if refresh_peers
                    && let Ok(snapshot) = &result
                    && let Some(Ok(moons)) = &snapshot.moons
                {
                    moon_probe_targets(moons)
                } else {
                    Vec::new()
                };
                let mut next = Some(View {
                    result: Some(result),
                    notice: service_error.or(notice),
                    service,
                    startup,
                    probe: probe.clone(),
                    moon_probes: BTreeMap::new(),
                    speed_test: None,
                    speed_support: BTreeMap::new(),
                    peers_refreshing: false,
                    administrator_busy: false,
                    service_operation: None,
                    network_operation: false,
                    #[cfg(target_os = "linux")]
                    grant,
                    #[cfg(target_os = "linux")]
                    pending_group,
                });
                if !targets.is_empty() {
                    probe_moons(
                        state.clone(),
                        service,
                        targets,
                        MoonProbeRequest::default(),
                        published.clone(),
                    );
                }
                published.send_if_modified(|previous| {
                    let mut next = next.take().expect("watch calls the updater once");
                    next.moon_probes.clone_from(&previous.moon_probes);
                    next.speed_test.clone_from(&previous.speed_test);
                    if next.node_id().is_some() && next.node_id() == previous.node_id() {
                        next.speed_support.clone_from(&previous.speed_support);
                    }
                    if let Some(Ok(snapshot)) = &next.result
                        && let Some(Ok(moons)) = &snapshot.moons
                    {
                        next.moon_probes.retain(|(id, revision), _| {
                            moons
                                .iter()
                                .any(|moon| moon.id == *id && moon.timestamp == Some(*revision))
                        });
                    }
                    if **previous == next {
                        return false;
                    }
                    *previous = Arc::new(next);
                    true
                });
                action = match receive.recv_timeout(Duration::from_secs(4)) {
                    Ok(action) => action,
                    Err(RecvTimeoutError::Timeout) => Action::Refresh,
                    Err(RecvTimeoutError::Disconnected) => return,
                };
            }
        })?;
    Ok((send, view))
}

fn start_speed_support(
    state: PathBuf,
    service: Option<ServiceStatus>,
    node: String,
    peers: &[String],
    retry: bool,
    published: watch::Sender<Arc<View>>,
) {
    const MAX_PENDING: usize = 8;
    const MAX_CACHED: usize = 64;
    const DEADLINE: Duration = Duration::from_secs(4);
    let pending = SpeedSupportState::Checking(Instant::now());
    let mut queued = Vec::new();
    if !published.send_if_modified(|view| {
        if view.node_id() != Some(node.as_str()) {
            return false;
        }
        let checks = &mut Arc::make_mut(view).speed_support;
        let mut available = MAX_PENDING.saturating_sub(
            checks
                .values()
                .filter(|state| matches!(state, SpeedSupportState::Checking(_)))
                .count(),
        );
        for peer in peers {
            if available == 0 {
                break;
            }
            if matches!(checks.get(peer), Some(SpeedSupportState::Checking(_)))
                || (!retry && checks.contains_key(peer))
            {
                continue;
            }
            if checks.len() == MAX_CACHED
                && !checks.contains_key(peer)
                && let Some(expired) = checks.iter().find_map(|(id, state)| {
                    matches!(state, SpeedSupportState::Complete(_)).then(|| id.clone())
                })
            {
                checks.remove(&expired);
            }
            checks.insert(peer.clone(), pending);
            queued.push(peer.clone());
            available -= 1;
        }
        !queued.is_empty()
    }) {
        return;
    }
    let worker = std::thread::Builder::new().name("rusttier-desktop-speed-support".into());
    let host = published.clone();
    let jobs = queued.clone();
    let requester = node.clone();
    if worker
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build();
            for peer in jobs {
                let observed = host.borrow();
                if observed.node_id() != Some(requester.as_str())
                    || observed.speed_support.get(&peer) != Some(&pending)
                {
                    continue;
                }
                drop(observed);
                let support = runtime
                    .as_ref()
                    .ok()
                    .and_then(|runtime| {
                        runtime.block_on(async {
                            tokio::time::timeout(DEADLINE, async {
                                connect(&state, service)?
                                    .peer_speed_test_support(&peer, None)
                                    .await
                            })
                            .await
                            .ok()
                            .and_then(Result::ok)
                        })
                    })
                    .unwrap_or(PeerSpeedTestSupport::Unconfirmed);
                finish_speed_support(&host, &requester, &peer, pending, support);
            }
        })
        .is_err()
    {
        for peer in queued {
            finish_speed_support(
                &published,
                &node,
                &peer,
                pending,
                PeerSpeedTestSupport::Unconfirmed,
            );
        }
    }
}

fn finish_speed_support(
    published: &watch::Sender<Arc<View>>,
    requester: &str,
    peer: &str,
    pending: SpeedSupportState,
    support: PeerSpeedTestSupport,
) {
    published.send_if_modified(|view| {
        if view.node_id() != Some(requester) || view.speed_support.get(peer) != Some(&pending) {
            return false;
        }
        Arc::make_mut(view)
            .speed_support
            .insert(peer.to_owned(), SpeedSupportState::Complete(support));
        true
    });
}

fn start_speed_test(
    state: PathBuf,
    service: Option<ServiceStatus>,
    target: SpeedTestDestination,
    options: PeerSpeedTestRequest,
    published: watch::Sender<Arc<View>>,
) {
    if !published.send_if_modified(|view| {
        if matches!(view.speed_test, Some((_, PeerSpeedTestState::Running))) {
            return false;
        }
        Arc::make_mut(view).speed_test = Some((target.clone(), PeerSpeedTestState::Running));
        true
    }) {
        return;
    }
    let response = published.clone();
    let destination = target.clone();
    let worker = std::thread::Builder::new()
        .name("rusttier-desktop-peer-speed".into())
        .spawn(move || {
            let result = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|error| error.to_string())
                .and_then(|runtime| {
                    runtime
                        .block_on(async {
                            let client = connect(&state, service)?;
                            match &destination {
                                SpeedTestDestination::Peer(peer) => {
                                    client.peer_speed_test(peer, &options).await
                                }
                                SpeedTestDestination::Moon {
                                    world,
                                    root,
                                    endpoint,
                                } => {
                                    client
                                        .moon_speed_test(
                                            world,
                                            &MoonSpeedTestRequest {
                                                root: root.clone(),
                                                endpoint: endpoint.clone(),
                                                address: None,
                                                options,
                                            },
                                        )
                                        .await
                                }
                            }
                        })
                        .map_err(|error| error.to_string())
                });
            response.send_modify(|view| {
                Arc::make_mut(view).speed_test =
                    Some((destination, PeerSpeedTestState::Complete(result)));
            });
        });
    if let Err(error) = worker {
        published.send_modify(|view| {
            Arc::make_mut(view).speed_test =
                Some((target, PeerSpeedTestState::Complete(Err(error.to_string()))));
        });
    }
}

fn moon_probe_targets(moons: &[MoonEntry]) -> Vec<(String, u64)> {
    moons
        .iter()
        .filter(|moon| {
            !moon.waiting
                && (moon
                    .roots
                    .iter()
                    .any(|root| !root.stable_endpoints.is_empty())
                    || moon
                        .rusttier_endpoints
                        .values()
                        .any(|endpoints| !endpoints.is_empty()))
        })
        .filter_map(|moon| Some((moon.id.clone(), moon.timestamp?)))
        .collect()
}

fn probe_moons(
    state: PathBuf,
    service: Option<ServiceStatus>,
    targets: Vec<(String, u64)>,
    filter: MoonProbeRequest,
    published: watch::Sender<Arc<View>>,
) {
    let mut previous = BTreeMap::new();
    if !published.send_if_modified(|view| {
        if view.probing_moons() {
            return false;
        }
        let view = Arc::make_mut(view);
        for key in &targets {
            if let Some(MoonProbeState::Complete(Ok(rows))) = view
                .moon_probes
                .insert(key.clone(), MoonProbeState::Running)
            {
                previous.insert(key.clone(), rows);
            }
        }
        true
    }) {
        return;
    }
    let sink = published.clone();
    let queued = targets.clone();
    let worker = std::thread::Builder::new()
        .name("rusttier-desktop-moon-probe".into())
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build();
            for target in queued {
                // A concurrent snapshot may have removed or replaced this definition.
                if !sink.borrow().moon_probes.contains_key(&target) {
                    continue;
                }
                let result = runtime
                    .as_ref()
                    .map_err(ToString::to_string)
                    .and_then(|runtime| {
                        runtime
                            .block_on(async {
                                connect(&state, service)?
                                    .probe_moon(&target.0, &filter)
                                    .await
                            })
                            .map_err(|error| error.to_string())
                    });
                let result = result.map(|mut rows| {
                    if (filter.endpoint.is_some() || filter.root.is_some())
                        && let Some(previous) = previous.remove(&target)
                    {
                        rows.extend(previous.into_iter().filter(|row| {
                            filter
                                .endpoint
                                .as_ref()
                                .is_some_and(|url| url != &row.endpoint)
                                || filter.root.as_ref().is_some_and(|root| root != &row.root)
                        }));
                    }
                    rows
                });
                finish_moon_probe(&sink, &target, result);
            }
        });
    if let Err(error) = worker {
        for target in targets {
            finish_moon_probe(&published, &target, Err(error.to_string()));
        }
    }
}

fn finish_moon_probe(
    published: &watch::Sender<Arc<View>>,
    target: &(String, u64),
    result: Result<Vec<MoonProbeResult>, String>,
) {
    published.send_modify(|view| {
        if let Some(slot) = Arc::make_mut(view).moon_probes.get_mut(target) {
            *slot = MoonProbeState::Complete(result);
        }
    });
}

fn connect(
    state: &Path,
    _service: Option<ServiceStatus>,
) -> Result<ManagementClient, Box<dyn Error>> {
    #[cfg(unix)]
    if state == rusttier_management_client::default_state_dir() {
        #[cfg(target_os = "macos")]
        let socket = "/var/run/rusttier-one/management.sock";
        #[cfg(target_os = "linux")]
        let socket = "/run/rusttier-one/management.sock";
        // A loose daemon without a registered service may use the default state
        // directory and TCP. The packaged service only needs its local socket.
        if matches!(
            _service,
            None | Some(ServiceStatus::NotInstalled | ServiceStatus::Unknown)
        ) && Path::new(socket)
            .symlink_metadata()
            .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
            && let Ok(client) = credentials(state)
        {
            return Ok(client);
        }
        return Ok(ManagementClient::from_unix_socket(socket.into(), 0));
    }
    credentials(state)
}

fn credentials(state: &Path) -> Result<ManagementClient, Box<dyn Error>> {
    #[cfg(windows)]
    let token = crate::credential::get(state)
        .map_err(|error| io::Error::new(io::ErrorKind::PermissionDenied, error.to_string()))?
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "desktop access requires a service credential",
            )
        })?;
    #[cfg(windows)]
    let token = Some(token.as_str());
    #[cfg(unix)]
    let token = None;
    ManagementClient::from_credentials(Ipv4Addr::LOCALHOST.into(), state, None, token)
}

fn connection_failure(
    error: &(dyn Error + 'static),
    system: bool,
    service: Option<ServiceStatus>,
) -> ConnectionFailure {
    if !system {
        return ConnectionFailure::Custom(error.to_string());
    }
    #[cfg(unix)]
    if error
        .source()
        .and_then(|cause| cause.downcast_ref::<io::Error>())
        .is_some_and(|cause| cause.kind() == io::ErrorKind::PermissionDenied)
    {
        #[cfg(target_os = "linux")]
        return ConnectionFailure::LinuxAccess(crate::platform::linux_access::access());
        #[cfg(target_os = "macos")]
        return ConnectionFailure::MacAccess;
    }
    if let Some(
        status @ (ServiceStatus::NotInstalled
        | ServiceStatus::Stopped
        | ServiceStatus::Starting
        | ServiceStatus::Stopping
        | ServiceStatus::Failed
        | ServiceStatus::Paused),
    ) = service
    {
        return ConnectionFailure::Service(status);
    }
    #[cfg(windows)]
    if error
        .downcast_ref::<io::Error>()
        .is_some_and(|cause| cause.kind() == io::ErrorKind::PermissionDenied)
    {
        return ConnectionFailure::WindowsAccess;
    }
    ConnectionFailure::Unavailable
}

async fn operate(
    state: &Path,
    service: Option<ServiceStatus>,
    action: Action,
    observation: Observation,
    peer_cache: &mut PeerCache,
) -> (Result<Snapshot, ConnectionFailure>, Option<String>) {
    let system = state == rusttier_management_client::default_state_dir();
    let classify = |error: Box<dyn Error>| connection_failure(error.as_ref(), system, service);
    let client = match connect(state, service) {
        Ok(client) => client,
        Err(error) => return (Err(classify(error)), None),
    };
    let notice = change(&client, action)
        .await
        .err()
        .map(|error| error.to_string());
    let include_peers = matches!(observation, Observation::Peers);
    let snapshot = async {
        let status: Status = request(&client, Method::GET, "/status", None).await?;
        let mut networks: Vec<Network> = request(&client, Method::GET, "/network", None).await?;
        networks.retain(|network| is_network_id(&network.id));
        networks.sort_by(|left, right| (&left.name, &left.id).cmp(&(&right.name, &right.id)));
        let response = if include_peers {
            Some(
                request(&client, Method::GET, "/peer?names=true&ips=true", None)
                    .await
                    .map_err(|error| error.to_string()),
            )
        } else {
            None
        };
        let peer_names = if matches!(observation, Observation::Peers | Observation::Settings) {
            client.peer_name_settings().await.ok()
        } else {
            None
        };
        let capabilities = if include_peers {
            client
                .capabilities()
                .await
                .ok()
                .flatten()
                .unwrap_or_default()
        } else {
            Default::default()
        };
        peer_cache.update(&status.address, response);
        let moons = if include_peers {
            Some(
                request(&client, Method::GET, "/moon/managed", None)
                    .await
                    .map_err(|error| error.to_string()),
            )
        } else {
            None
        };
        Ok::<_, Box<dyn Error>>(Snapshot {
            status,
            networks,
            peers: peer_cache.peers.clone(),
            peer_error: peer_cache.error.clone(),
            moons,
            peer_names,
            peer_speed_test: capabilities.peer_speed_test,
            moon_speed_test: capabilities.moon_endpoints && capabilities.peer_speed_test,
        })
    }
    .await
    .map_err(classify);
    match snapshot {
        Ok(snapshot) => (Ok(snapshot), notice),
        Err(error) => (Err(error), None),
    }
}

async fn change(client: &ManagementClient, action: Action) -> Result<(), Box<dyn Error>> {
    let (method, id, body) = match action {
        #[cfg(target_os = "linux")]
        Action::GrantDesktopAccess => return Ok(()),
        Action::Refresh
        | Action::RefreshPeers
        | Action::Observe(_)
        | Action::Service(_)
        | Action::Probe(_, _)
        | Action::ProbeMoon(..)
        | Action::CheckSpeedSupport { .. }
        | Action::TestSpeed(..) => {
            return Ok(());
        }
        Action::EditPeerName(edit) => return client.edit_peer_names(&edit).await,
        Action::OrbitMoon { seed, id, name } => {
            request::<Value>(
                client,
                Method::POST,
                "/moon/managed",
                Some(json!({"seed": seed, "id": id, "name": name})),
            )
            .await?;
            return Ok(());
        }
        Action::ImportMoon { path, name } => {
            let mut encoded = Vec::new();
            File::open(path)?.take(32_769).read_to_end(&mut encoded)?;
            if encoded.len() > 32_768 {
                return Err("Moon definition is too large".into());
            }
            request::<Value>(
                client,
                Method::POST,
                "/moon/managed",
                Some(json!({"definition": hex::encode(encoded), "name": name})),
            )
            .await?;
            return Ok(());
        }
        Action::RemoveMoon(id) => {
            if !is_network_id(&id) {
                return Err("Invalid Moon ID".into());
            }
            request::<Value>(client, Method::DELETE, &format!("/moon/{id}"), None).await?;
            return Ok(());
        }
        Action::SetMoonPreference(id, preference) => {
            client.set_moon_preference(&id, preference.as_ref()).await?;
            return Ok(());
        }
        Action::Join(id) => (Method::POST, id, None),
        Action::Leave(id) => (Method::DELETE, id, None),
        Action::SetNetworkEnabled { id, enabled } => {
            if !is_network_id(&id) {
                return Err("Enter a 16-digit hexadecimal network ID.".into());
            }
            request::<Value>(
                client,
                Method::PUT,
                &format!("/network/{id}/enabled"),
                Some(json!({"enabled": enabled})),
            )
            .await?;
            return Ok(());
        }
        Action::SetAllNetworksEnabled(enabled) => {
            request::<Value>(
                client,
                Method::PUT,
                "/network/enabled",
                Some(json!({"enabled": enabled})),
            )
            .await?;
            return Ok(());
        }
        Action::Set { id, key, value } => (Method::POST, id, Some(json!({ (key): value }))),
    };
    if !is_network_id(&id) {
        return Err("Enter a 16-digit hexadecimal network ID.".into());
    }
    request::<Value>(client, method, &format!("/network/{id}"), body).await?;
    Ok(())
}

async fn request<T: DeserializeOwned>(
    client: &ManagementClient,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> Result<T, Box<dyn Error>> {
    let body = body
        .as_ref()
        .map(serde_json::to_vec)
        .transpose()?
        .map(Bytes::from);
    let response = client
        .request_success(client.request(method, path, body)?)
        .await?;
    Ok(serde_json::from_slice(&response)?)
}

pub(crate) fn is_network_id(id: &str) -> bool {
    id.len() == 16 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_default_endpoint_reports_the_service_state() {
        let error = io::Error::new(io::ErrorKind::NotFound, "private discovery file");
        assert_eq!(
            connection_failure(&error, true, Some(ServiceStatus::Stopped)),
            ConnectionFailure::Service(ServiceStatus::Stopped)
        );
        assert_eq!(
            connection_failure(&error, true, Some(ServiceStatus::Running)),
            ConnectionFailure::Unavailable
        );
        assert_eq!(
            connection_failure(&error, false, Some(ServiceStatus::Stopped)),
            ConnectionFailure::Custom("private discovery file".into())
        );
    }

    #[cfg(unix)]
    #[test]
    fn packaged_desktop_uses_its_socket_even_when_the_service_is_stopped() {
        let home = rusttier_management_client::default_state_dir();
        let client = connect(&home, Some(ServiceStatus::Stopped)).unwrap();
        let request = client.request(Method::GET, "/status", None).unwrap();
        assert_eq!(request.headers()[hyper::header::HOST], "localhost");
    }

    #[cfg(windows)]
    #[test]
    fn missing_credentials_prompt_only_when_the_installed_service_can_be_reached() {
        let denied = io::Error::from(io::ErrorKind::PermissionDenied);
        assert_eq!(
            connection_failure(&denied, true, Some(ServiceStatus::Running)),
            ConnectionFailure::WindowsAccess
        );
        assert_eq!(
            connection_failure(&denied, true, Some(ServiceStatus::Stopped)),
            ConnectionFailure::Service(ServiceStatus::Stopped)
        );
    }

    #[test]
    fn refreshing_peers_probes_only_loaded_moons_with_endpoints() {
        let moon = |id: &str, waiting, timestamp, roots, extended| {
            serde_json::from_value(json!({
                "id": id,
                "name": "",
                "waiting": waiting,
                "directRootPath": false,
                "timestamp": timestamp,
                "roots": roots,
                "rusttierEndpoints": extended,
            }))
            .unwrap()
        };
        let stable =
            json!([{"identity": "123456789a:0:key", "stableEndpoints": ["192.0.2.1/9993"]}]);
        let extended = json!({"123456789b": ["tcp://moon.example:443"]});
        assert_eq!(
            moon_probe_targets(&[
                moon(
                    "000000123456789a",
                    false,
                    Some(1),
                    stable.clone(),
                    json!({})
                ),
                moon("000000123456789b", false, Some(2), json!([]), extended),
                moon("000000123456789c", true, Some(3), stable.clone(), json!({})),
                moon("000000123456789d", false, Some(4), json!([]), json!({})),
                moon("000000123456789e", false, None, stable, json!({})),
            ]),
            vec![
                ("000000123456789a".into(), 1),
                ("000000123456789b".into(), 2)
            ]
        );
    }

    #[test]
    fn peer_request_failure_keeps_last_success_for_the_same_node() {
        let mut cache = PeerCache::default();
        let peer = |address: &str| Peer {
            address: address.into(),
            display_name: None,
            role: "LEAF".into(),
            latency: -1,
            paths: Vec::new(),
            network_ips: Vec::new(),
        };
        cache.update("node-a", Some(Ok(vec![peer("0123456789")])));
        let first = Arc::clone(&cache.peers);
        cache.update("node-a", Some(Err("timed out".into())));
        assert!(Arc::ptr_eq(&first, &cache.peers));
        assert_eq!(cache.error.as_deref(), Some("timed out"));
        cache.update("node-a", Some(Ok(vec![peer("0123456789")])));
        assert!(Arc::ptr_eq(&first, &cache.peers));
        assert!(cache.error.is_none());
        cache.update("node-a", Some(Ok(vec![])));
        assert!(cache.peers.is_empty());
        cache.update("node-a", Some(Ok(vec![peer("9876543210")])));
        cache.update("node-b", Some(Err("timed out".into())));
        assert!(cache.peers.is_empty());
    }
}
