//! Keep management I/O off the UI thread and publish typed desktop state.

use std::collections::{BTreeMap, VecDeque};
use std::error::Error;
use std::fs::File;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::time::{Duration, Instant};

use hyper::{Method, body::Bytes};
use rusttier_management_client::ManagementClient;
use rusttier_management_client::moon_probe::{
    MoonPathSnapshot, MoonPreference, MoonProbeRequest, MoonProbeResult, MoonRootDefaultPath,
};
use rusttier_management_client::peer_names::{PeerNameEdit, PeerNameSettings};
use rusttier_management_client::peer_speed_test::{
    MoonSpeedTestRequest, PeerMeasurementMode, PeerMeasurementReply, PeerMeasurementReport,
    PeerSpeedTestPhase, PeerSpeedTestProgress, PeerSpeedTestRequest, PeerSpeedTestSupport,
    SpeedTestResponderSetting,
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
    pub local_socket: Option<u64>,
    pub local_port: Option<u16>,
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
    pub signature: Option<String>,
    #[serde(skip)]
    pub observations: Vec<TimedMoonProbe>,
    #[serde(skip)]
    pub default_paths: Vec<MoonRootDefaultPath>,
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
    pub speed_test_responder: Option<ResponderSetting>,
    pub peer_speed_test: bool,
    pub moon_speed_test: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResponderSetting {
    Available(bool),
    Unsupported,
    Unavailable,
}

impl ResponderSetting {
    fn from_reply(reply: Result<Option<SpeedTestResponderSetting>, Box<dyn Error>>) -> Self {
        match reply {
            Ok(Some(setting)) => Self::Available(setting.enabled),
            Ok(None) => Self::Unsupported,
            Err(_) => Self::Unavailable,
        }
    }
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
    pub(crate) moon_probe_epoch: u64,
    pub(crate) moon_probe_job: bool,
    pub(crate) moon_probe_active: bool,
    pub speed_test: Option<SpeedTestRun>,
    pub speed_support: BTreeMap<SpeedSupportTarget, SpeedSupportState>,
    pub peers_refreshing: bool,
    pub administrator_busy: bool,
    pub service_operation: Option<Operation>,
    pub network_operation: Option<NetworkOperation>,
    pub network_revision: u64,
    #[cfg(target_os = "linux")]
    pub grant: Option<Result<(), io::ErrorKind>>,
    #[cfg(target_os = "linux")]
    pub pending_group: Option<crate::platform::linux_access::Access>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum MoonProbeState {
    Running,
    Complete(Result<Vec<TimedMoonProbe>, String>),
}

const MOON_PROBE_INTERVAL: Duration = Duration::from_secs(30);
const MOON_PROBE_TTL: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct TimedMoonProbe {
    pub row: MoonProbeResult,
    checked: Instant,
    expired: bool,
}

impl TimedMoonProbe {
    pub(crate) fn stale(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.checked) >= MOON_PROBE_TTL
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum PeerSpeedTestState {
    Running,
    Complete(Result<PeerMeasurementReply, String>),
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct SpeedTestRun {
    id: u64,
    pub destination: SpeedTestDestination,
    pub network: Option<String>,
    pub state: PeerSpeedTestState,
    pub duration_ms: u32,
    pub trace: SpeedTrace,
    confirmed_partial: Option<PeerMeasurementReport>,
}

type SpeedMeasurement = (PeerMeasurementReply, Option<PeerMeasurementReport>);

impl SpeedTestRun {
    pub(crate) fn completed_report(&self) -> Option<&PeerMeasurementReport> {
        match &self.state {
            PeerSpeedTestState::Complete(Ok(PeerMeasurementReply::Complete { report })) => {
                Some(report)
            }
            _ => None,
        }
    }

    pub(crate) fn confirmed_report(&self) -> Option<&PeerMeasurementReport> {
        self.completed_report().or(self.confirmed_partial.as_ref())
    }

    fn retain_confirmed(&mut self, mut report: PeerMeasurementReport) {
        if let Some(earlier) = self.confirmed_partial.take()
            && earlier.peer_id == report.peer_id
            && earlier.network_id == report.network_id
        {
            report.download = report.download.or(earlier.download);
            report.upload = report.upload.or(earlier.upload);
            report.jitter_ms = report.jitter_ms.or(earlier.jitter_ms);
        }
        self.confirmed_partial = Some(report);
    }

    fn finish(&mut self, result: Result<SpeedMeasurement, String>) {
        let reply = result.map(|(reply, partial)| {
            if matches!(reply, PeerMeasurementReply::TimedOut) {
                if let Some(partial) = partial {
                    self.retain_confirmed(partial);
                }
            } else {
                self.confirmed_partial = None;
            }
            reply
        });
        if reply.is_err() {
            self.confirmed_partial = None;
        }
        self.state = PeerSpeedTestState::Complete(reply);
    }

    pub(crate) fn matches_selection(
        &self,
        destination: Option<&SpeedTestDestination>,
        network: Option<&str>,
        duration_ms: u32,
    ) -> bool {
        Some(&self.destination) == destination
            && self.network.as_deref() == network
            && self.duration_ms == duration_ms
    }
}

/// Bounded UI history kept through completion; a final report remains authoritative.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct SpeedTrace {
    pub phase: Option<PeerSpeedTestPhase>,
    pub rtt_ms: Option<f64>,
    pub loaded_latency_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub phase_elapsed_ms: f64,
    pub finished_directions: Vec<PeerSpeedTestPhase>,
    pub upload: VecDeque<RateSample>,
    pub download: VecDeque<RateSample>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct RateSample {
    pub elapsed_ms: f64,
    pub bits_per_second: f64,
}

impl SpeedTrace {
    fn absorb(&mut self, sample: PeerSpeedTestProgress) {
        // Ignore stale observations before they can change either the active phase or metrics.
        if self.phase != Some(sample.phase) {
            if self.finished_directions.contains(&sample.phase)
                || (sample.phase == PeerSpeedTestPhase::Latency && self.phase.is_some())
            {
                return;
            }
            if let Some(phase @ (PeerSpeedTestPhase::Upload | PeerSpeedTestPhase::Download)) =
                self.phase
                && !self.finished_directions.contains(&phase)
            {
                self.finished_directions.push(phase);
            }
            self.phase_elapsed_ms = 0.;
            self.loaded_latency_ms = None;
        } else if sample.elapsed_ms < self.phase_elapsed_ms {
            return;
        }
        if sample.elapsed_ms.is_finite() && sample.elapsed_ms >= 0. {
            self.phase_elapsed_ms = self.phase_elapsed_ms.max(sample.elapsed_ms);
        }
        self.phase = Some(sample.phase);
        if let Some(jitter) = sample
            .jitter_ms
            .filter(|jitter| jitter.is_finite() && *jitter >= 0.)
        {
            self.jitter_ms = Some(jitter);
        }
        if let Some(loaded) = sample
            .loaded_latency_ms
            .filter(|rtt| rtt.is_finite() && *rtt >= 0.)
        {
            self.loaded_latency_ms = Some(loaded);
        }
        if let Some(rtt) = sample.rtt_ms.filter(|rtt| rtt.is_finite() && *rtt >= 0.) {
            self.rtt_ms = Some(rtt);
        }
        let Some(rate) = sample
            .bits_per_second
            .filter(|rate| rate.is_finite() && *rate >= 0.)
        else {
            return;
        };
        if !sample.elapsed_ms.is_finite() || sample.elapsed_ms < 0. {
            return;
        }
        let series = match sample.phase {
            PeerSpeedTestPhase::Latency => return,
            PeerSpeedTestPhase::Upload => &mut self.upload,
            PeerSpeedTestPhase::Download => &mut self.download,
        };
        if series
            .back()
            .is_some_and(|last| last.elapsed_ms >= sample.elapsed_ms)
        {
            return;
        }
        const POINTS_PER_DIRECTION: usize = 128;
        if series.len() == POINTS_PER_DIRECTION {
            series.pop_front();
        }
        series.push_back(RateSample {
            elapsed_ms: sample.elapsed_ms,
            bits_per_second: rate,
        });
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SpeedSupportState {
    Checking(Instant),
    Complete(PeerSpeedTestSupport),
}

impl SpeedSupportState {
    pub(crate) fn supports(self, exact: bool) -> bool {
        matches!(self, Self::Complete(PeerSpeedTestSupport::Confirmed { moon_endpoint }) if !exact || moon_endpoint)
    }
}

/// A capability result applies only to the peer and authorization network checked.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct SpeedSupportTarget {
    pub peer: String,
    pub network: Option<String>,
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

impl SpeedTestDestination {
    pub(crate) fn support_target(&self, network: Option<String>) -> SpeedSupportTarget {
        let peer = match self {
            Self::Peer(peer) | Self::Moon { root: peer, .. } => peer.clone(),
        };
        SpeedSupportTarget { peer, network }
    }
}

/// An acknowledged UI intent temporarily takes precedence over the old snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum NetworkOperation {
    One { id: String, enabled: bool },
    All { enabled: bool },
}

impl NetworkOperation {
    pub(crate) fn pending_enabled(&self, network: &Network) -> Option<bool> {
        let prior = network.enabled?;
        match self {
            Self::One { id, enabled } if id == &network.id && prior != *enabled => Some(*enabled),
            Self::All { enabled } if prior != *enabled => Some(*enabled),
            _ => None,
        }
    }
}

impl View {
    /// Ignore older snapshot publications for an already queued UI operation.
    pub(crate) fn retain_queued_network_operation(&mut self, previous: &Self) {
        if self.network_revision < previous.network_revision && previous.network_operation.is_some()
        {
            self.network_revision = previous.network_revision;
            self.network_operation
                .clone_from(&previous.network_operation);
        }
    }

    pub(crate) fn pending_network_enabled(&self, network: &Network) -> Option<bool> {
        self.network_operation.as_ref()?.pending_enabled(network)
    }

    pub(crate) fn network_enabling(&self, network: &Network) -> bool {
        self.pending_network_enabled(network) == Some(true)
    }

    pub(crate) fn speed_support_state(
        &self,
        target: &SpeedSupportTarget,
    ) -> Option<SpeedSupportState> {
        self.speed_support.get(target).copied()
    }

    fn speed_run_mut(&mut self, id: u64) -> Option<&mut SpeedTestRun> {
        self.speed_test
            .as_mut()
            .filter(|run| run.id == id && run.state == PeerSpeedTestState::Running)
    }

    fn node_id(&self) -> Option<&str> {
        self.result
            .as_ref()?
            .as_ref()
            .ok()
            .map(|snapshot| snapshot.status.address.as_str())
    }

    pub(crate) fn probing_moons(&self) -> bool {
        self.moon_probe_job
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

#[derive(Clone, Copy, PartialEq, Eq)]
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
    TestSpeed(
        SpeedTestDestination,
        PeerSpeedTestRequest,
        watch::Receiver<()>,
    ),
    CheckSpeedSupport {
        node: String,
        targets: Vec<SpeedSupportTarget>,
        retry: bool,
    },
    Join(String),
    Leave(String),
    ChangeNetworks {
        revision: u64,
        operation: NetworkOperation,
    },
    EditPeerName(PeerNameEdit),
    SetSpeedTestResponder(bool),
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

impl Action {
    /// Only a new deliberate state change replaces a previous action outcome.
    fn replaces_notice(&self) -> bool {
        match self {
            Self::Refresh
            | Self::RefreshPeers
            | Self::Observe(_)
            | Self::Probe(..)
            | Self::ProbeMoon(..)
            | Self::TestSpeed(..)
            | Self::CheckSpeedSupport { .. } => false,
            Self::Service(operation) => !matches!(operation, Operation::Status),
            #[cfg(target_os = "linux")]
            Self::GrantDesktopAccess => true,
            Self::Join(_)
            | Self::Leave(_)
            | Self::ChangeNetworks { .. }
            | Self::EditPeerName(_)
            | Self::SetSpeedTestResponder(_)
            | Self::OrbitMoon { .. }
            | Self::ImportMoon { .. }
            | Self::RemoveMoon(_)
            | Self::SetMoonPreference(..)
            | Self::Set { .. } => true,
        }
    }
}

fn action_notice(
    previous: &Option<String>,
    current: Option<String>,
    replace: bool,
) -> Option<String> {
    if replace { current } else { previous.clone() }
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
pub(crate) type Worker = (Requests, ViewUpdates);

#[derive(Clone, Copy)]
struct VisiblePage {
    page: Observation,
    revision: u64,
}

/// UI observation is latest-state, not another entry in the bounded action
/// queue. Closing or minimizing the window cannot lose the only stop signal.
#[derive(Clone)]
pub(crate) struct Requests {
    actions: SyncSender<Action>,
    visible: watch::Sender<VisiblePage>,
}

impl Requests {
    pub(crate) fn try_send(&self, action: Action) -> Result<(), String> {
        if let Action::Observe(page) = action {
            self.visible.send_if_modified(|visible| {
                if visible.page == page {
                    return false;
                }
                visible.page = page;
                visible.revision = visible.revision.wrapping_add(1);
                true
            });
            // An already-queued action is itself sufficient to wake the worker.
            let _ = self.actions.try_send(Action::Refresh);
            Ok(())
        } else {
            self.actions
                .try_send(action)
                .map_err(|error| error.to_string())
        }
    }
}

pub(crate) fn start(state: PathBuf) -> std::io::Result<Worker> {
    let (send, receive) = mpsc::sync_channel(8);
    let (visible, observed_page) = watch::channel(VisiblePage {
        page: Observation::None,
        revision: 0,
    });
    let (published, view) = watch::channel(Arc::new(View::default()));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    std::thread::Builder::new()
        .name("rusttier-desktop-management".into())
        .spawn(move || {
            let mut action = Action::Refresh;
            let mut observed_revision = 0;
            let mut moon_refresh = MoonRefresh::default();
            let mut peer_cache = PeerCache::default();
            let mut probe = None;
            let mut network_revision = 0;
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
                if let Action::ChangeNetworks {
                    revision,
                    operation,
                } = &action
                {
                    network_revision = *revision;
                    published.send_modify(|view| {
                        let view = Arc::make_mut(view);
                        view.network_revision = *revision;
                        view.network_operation = Some(operation.clone());
                    });
                }
                let replace_notice = action.replaces_notice();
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
                let manual_moon = match &action {
                    Action::ProbeMoon(id, revision, filter) => {
                        Some((vec![(id.clone(), *revision)], filter.clone()))
                    }
                    _ => None,
                };
                if let Action::TestSpeed(ref destination, ref options, ref cancellation) = action {
                    start_speed_test(
                        state.clone(),
                        service,
                        destination.clone(),
                        options.clone(),
                        cancellation.clone(),
                        published.clone(),
                    );
                }
                if let Action::CheckSpeedSupport {
                    ref node,
                    ref targets,
                    retry,
                } = action
                {
                    start_speed_support(
                        state.clone(),
                        service,
                        node.clone(),
                        targets,
                        retry,
                        published.clone(),
                    );
                }
                let visible = *observed_page.borrow();
                let observation = visible.page;
                if visible.revision != observed_revision {
                    observed_revision = visible.revision;
                    moon_refresh.started = None;
                    published.send_modify(|view| {
                        let view = Arc::make_mut(view);
                        view.moon_probe_active = false;
                        view.moon_probe_epoch += 1;
                        view.moon_probes
                            .retain(|_, state| !matches!(state, MoonProbeState::Running));
                    });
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
                let observed = observation == Observation::Peers
                    && observed_page.borrow().revision == visible.revision;
                let now = Instant::now();
                let (changed, auto_targets) = moon_refresh.observe(observed, result.as_ref().ok());
                let mut next = Some(View {
                    result: Some(result),
                    notice: service_error.or(notice),
                    service,
                    startup,
                    probe: probe.clone(),
                    moon_probes: BTreeMap::new(),
                    moon_probe_epoch: 0,
                    moon_probe_job: false,
                    moon_probe_active: false,
                    speed_test: None,
                    speed_support: BTreeMap::new(),
                    peers_refreshing: false,
                    administrator_busy: false,
                    service_operation: None,
                    network_operation: None,
                    network_revision,
                    #[cfg(target_os = "linux")]
                    grant,
                    #[cfg(target_os = "linux")]
                    pending_group,
                });
                published.send_if_modified(|previous| {
                    let mut next = next.take().expect("watch calls the updater once");
                    next.notice = action_notice(&previous.notice, next.notice, replace_notice);
                    next.moon_probe_active = observed;
                    next.moon_probe_epoch = previous.moon_probe_epoch + u64::from(changed);
                    next.moon_probe_job = previous.moon_probe_job;
                    if !changed {
                        next.moon_probes.clone_from(&previous.moon_probes);
                    }
                    for state in next.moon_probes.values_mut() {
                        if let MoonProbeState::Complete(Ok(rows)) = state {
                            for row in rows {
                                row.expired = row.stale(now);
                            }
                        }
                    }
                    if next.node_id().is_some() && next.node_id() == previous.node_id() {
                        next.speed_test.clone_from(&previous.speed_test);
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
                let request = manual_moon.or_else(|| {
                    (refresh_peers || moon_refresh.due(now))
                        .then_some((auto_targets, MoonProbeRequest::default()))
                });
                if let Some((targets, filter)) = request
                    && probe_moons(
                        state.clone(),
                        service,
                        targets,
                        filter,
                        &published,
                        observed_page.clone(),
                    )
                {
                    moon_refresh.started = Some(now);
                }
                action = match receive.recv_timeout(Duration::from_secs(4)) {
                    Ok(action) => action,
                    Err(RecvTimeoutError::Timeout) => Action::Refresh,
                    Err(RecvTimeoutError::Disconnected) => return,
                };
            }
        })?;
    Ok((
        Requests {
            actions: send,
            visible,
        },
        view,
    ))
}

fn start_speed_support(
    state: PathBuf,
    service: Option<ServiceStatus>,
    node: String,
    targets: &[SpeedSupportTarget],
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
        for target in targets {
            if available == 0 {
                break;
            }
            if matches!(checks.get(target), Some(SpeedSupportState::Checking(_)))
                || (!retry && checks.contains_key(target))
            {
                continue;
            }
            if checks.len() == MAX_CACHED
                && !checks.contains_key(target)
                && let Some(expired) = checks.iter().find_map(|(id, state)| {
                    matches!(state, SpeedSupportState::Complete(_)).then(|| id.clone())
                })
            {
                checks.remove(&expired);
            }
            checks.insert(target.clone(), pending);
            queued.push(target.clone());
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
            for target in jobs {
                let observed = host.borrow();
                if observed.node_id() != Some(requester.as_str())
                    || observed.speed_support.get(&target) != Some(&pending)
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
                                    .peer_speed_test_support(
                                        &target.peer,
                                        target.network.as_deref(),
                                    )
                                    .await
                            })
                            .await
                            .ok()
                            .and_then(Result::ok)
                        })
                    })
                    .unwrap_or(PeerSpeedTestSupport::Unconfirmed);
                finish_speed_support(&host, &requester, &target, pending, support);
            }
        })
        .is_err()
    {
        for target in queued {
            finish_speed_support(
                &published,
                &node,
                &target,
                pending,
                PeerSpeedTestSupport::Unconfirmed,
            );
        }
    }
}

fn finish_speed_support(
    published: &watch::Sender<Arc<View>>,
    requester: &str,
    target: &SpeedSupportTarget,
    pending: SpeedSupportState,
    support: PeerSpeedTestSupport,
) {
    published.send_if_modified(|view| {
        if view.node_id() != Some(requester) || view.speed_support.get(target) != Some(&pending) {
            return false;
        }
        Arc::make_mut(view)
            .speed_support
            .insert(target.clone(), SpeedSupportState::Complete(support));
        true
    });
}

fn start_speed_test(
    state: PathBuf,
    service: Option<ServiceStatus>,
    target: SpeedTestDestination,
    options: PeerSpeedTestRequest,
    cancellation: watch::Receiver<()>,
    published: watch::Sender<Arc<View>>,
) {
    static NEXT_SPEED_RUN: AtomicU64 = AtomicU64::new(0);
    let id = NEXT_SPEED_RUN.fetch_add(1, Ordering::Relaxed);
    if !published.send_if_modified(|view| {
        if view.node_id().is_none()
            || view
                .speed_test
                .as_ref()
                .is_some_and(|run| run.state == PeerSpeedTestState::Running)
        {
            return false;
        }
        Arc::make_mut(view).speed_test = Some(SpeedTestRun {
            id,
            destination: target.clone(),
            network: options.network_id.clone(),
            state: PeerSpeedTestState::Running,
            duration_ms: options.duration_ms.unwrap_or(2_000),
            trace: SpeedTrace::default(),
            confirmed_partial: None,
        });
        true
    }) {
        return;
    }
    let response = published.clone();
    let destination = target;
    let worker = std::thread::Builder::new()
        .name("rusttier-desktop-peer-speed".into())
        .spawn(move || {
            let result = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|error| error.to_string())
                .and_then(|runtime| {
                    runtime.block_on(measurement_until_dismissed(cancellation, async {
                        let client = connect(&state, service)?;
                        let on_progress = |sample| {
                            update_speed_run(&response, id, |run| run.trace.absorb(sample));
                        };
                        let mut on_confirmed = |report| {
                            update_speed_run(&response, id, |run| run.retain_confirmed(report));
                        };
                        match &destination {
                            SpeedTestDestination::Peer(peer) => {
                                client
                                    .peer_measurement_observed(
                                        peer,
                                        &options,
                                        PeerMeasurementMode::Both,
                                        on_progress,
                                        Some(&mut on_confirmed),
                                    )
                                    .await
                            }
                            SpeedTestDestination::Moon {
                                world,
                                root,
                                endpoint,
                            } => {
                                client
                                    .moon_measurement_observed(
                                        world,
                                        &MoonSpeedTestRequest {
                                            root: root.clone(),
                                            endpoint: endpoint.clone(),
                                            address: None,
                                            options,
                                        },
                                        PeerMeasurementMode::Both,
                                        on_progress,
                                        Some(&mut on_confirmed),
                                    )
                                    .await
                            }
                        }
                    }))
                });
            update_speed_run(&response, id, |run| {
                run.finish(result);
            });
        });
    if let Err(error) = worker {
        update_speed_run(&published, id, |run| {
            run.state = PeerSpeedTestState::Complete(Err(error.to_string()));
        });
    }
}

async fn measurement_until_dismissed(
    mut dismissal: watch::Receiver<()>,
    measure: impl Future<Output = Result<SpeedMeasurement, Box<dyn Error>>>,
) -> Result<SpeedMeasurement, String> {
    tokio::select! {
        biased;
        // Each popup owns its own sender; dropping it cancels only this popup's request.
        _ = dismissal.changed() => Ok((PeerMeasurementReply::Cancelled, None)),
        result = measure => match result {
            Err(error) if error.downcast_ref::<io::Error>().is_some_and(|error| error.kind() == io::ErrorKind::TimedOut) =>
                Ok((PeerMeasurementReply::TimedOut, None)),
            result => result.map_err(|error| error.to_string()),
        }
    }
}

/// An old callback must not overwrite the new node's or a replacement run's state.
fn update_speed_run(
    publisher: &watch::Sender<Arc<View>>,
    id: u64,
    update: impl FnOnce(&mut SpeedTestRun),
) {
    let mut update = Some(update);
    publisher.send_if_modified(|view| {
        if let Some(run) = Arc::make_mut(view).speed_run_mut(id) {
            update.take().expect("watch calls the updater once")(run);
            true
        } else {
            false
        }
    });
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

#[derive(Default)]
struct MoonRefresh {
    observing: bool,
    context: Option<MoonProbeContext>,
    started: Option<Instant>,
}

#[derive(PartialEq, Eq)]
struct MoonProbeContext {
    node: String,
    online: bool,
    tcp_fallback_active: bool,
    networks: Vec<Network>,
    definitions: Vec<(String, u64)>,
    signatures: Vec<(String, Option<String>)>,
}

impl MoonRefresh {
    fn observe(
        &mut self,
        observed: bool,
        snapshot: Option<&Snapshot>,
    ) -> (bool, Vec<(String, u64)>) {
        if observed && !self.observing {
            self.started = None;
        }
        self.observing = observed;
        if !observed {
            return (false, Vec::new());
        }
        let context = snapshot.and_then(|snapshot| {
            let mut networks = snapshot.networks.clone();
            networks.sort_by(|x, y| x.id.cmp(&y.id));
            let moons = snapshot.moons.as_ref()?.as_ref().ok()?;
            let mut definitions = moon_probe_targets(moons);
            definitions.sort();
            let mut signatures: Vec<_> = moons
                .iter()
                .map(|moon| (moon.id.clone(), moon.signature.clone()))
                .collect();
            signatures.sort();
            Some(MoonProbeContext {
                node: snapshot.status.address.clone(),
                online: snapshot.status.online,
                tcp_fallback_active: snapshot.status.tcp_fallback_active,
                networks,
                definitions,
                signatures,
            })
        });
        let changed = self.context != context;
        if changed {
            self.started = None;
        }
        self.context = context;
        let targets = self
            .context
            .as_ref()
            .map(|context| context.definitions.clone())
            .unwrap_or_default();
        (changed, targets)
    }

    fn due(&self, now: Instant) -> bool {
        self.observing
            && self
                .started
                .is_none_or(|started| now.saturating_duration_since(started) >= MOON_PROBE_INTERVAL)
    }
}

fn moon_probe_allowed(view: &View) -> bool {
    view.moon_probe_active
        && !view
            .speed_test
            .as_ref()
            .is_some_and(|run| run.state == PeerSpeedTestState::Running)
}

fn probe_moons(
    state: PathBuf,
    service: Option<ServiceStatus>,
    mut targets: Vec<(String, u64)>,
    filter: MoonProbeRequest,
    published: &watch::Sender<Arc<View>>,
    mut visibility: watch::Receiver<VisiblePage>,
) -> bool {
    let page = *visibility.borrow();
    if page.page != Observation::Peers {
        return false;
    }
    let mut previous = BTreeMap::new();
    let mut epoch = 0;
    if targets.is_empty()
        || !published.send_if_modified(|view| {
            if view.probing_moons() || !moon_probe_allowed(view) {
                return false;
            }
            let Some(Ok(snapshot)) = &view.result else {
                return false;
            };
            let Some(Ok(moons)) = &snapshot.moons else {
                return false;
            };
            targets.retain(|key| {
                moons
                    .iter()
                    .any(|moon| moon.id == key.0 && moon.timestamp == Some(key.1) && !moon.waiting)
            });
            if targets.is_empty() {
                return false;
            }
            let view = Arc::make_mut(view);
            epoch = view.moon_probe_epoch;
            view.moon_probe_job = true;
            for key in &targets {
                if let Some(MoonProbeState::Complete(Ok(rows))) = view
                    .moon_probes
                    .insert(key.clone(), MoonProbeState::Running)
                {
                    previous.insert(key.clone(), rows);
                }
            }
            true
        })
    {
        return false;
    }
    let sink = published.clone();
    let mut changes = sink.subscribe();
    let queued = targets.clone();
    let worker = std::thread::Builder::new()
        .name("rusttier-desktop-moon-probe".into())
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build();
            for target in queued {
                {
                    let view = sink.borrow();
                    if view.moon_probe_epoch != epoch || !moon_probe_allowed(&view) {
                        break;
                    }
                    if !matches!(view.moon_probes.get(&target), Some(MoonProbeState::Running)) {
                        continue;
                    }
                }
                let result = match &runtime {
                    Err(error) => Err(error.to_string()),
                    Ok(runtime) => {
                        let result = runtime.block_on(async {
                            tokio::select! {
                                biased;
                                _ = visibility.wait_for(|current| current.revision != page.revision) => None,
                                _ = changes.wait_for(|view| {
                                    view.moon_probe_epoch != epoch || !moon_probe_allowed(view)
                                }) => None,
                                result = tokio::time::timeout(Duration::from_secs(12), async {
                                    connect(&state, service)?.probe_moon(&target.0, &filter).await
                                }) => Some(match result {
                                    Ok(result) => result.map_err(|error| error.to_string()),
                                    Err(error) => Err(error.to_string()),
                                }),
                            }
                        });
                        let Some(result) = result else {
                            break;
                        };
                        result
                    }
                };
                let checked = Instant::now();
                finish_moon_probe(
                    &sink,
                    &target,
                    epoch,
                    result.map(|rows| {
                        let mut rows: Vec<_> = rows
                            .into_iter()
                            .map(|row| TimedMoonProbe {
                                row,
                                checked,
                                expired: false,
                            })
                            .collect();
                        if (filter.endpoint.is_some() || filter.root.is_some())
                            && let Some(previous) = previous.remove(&target)
                        {
                            rows.extend(previous.into_iter().filter(|tracked| {
                                filter
                                    .endpoint
                                    .as_ref()
                                    .is_some_and(|url| url != &tracked.row.endpoint)
                                    || filter
                                        .root
                                        .as_ref()
                                        .is_some_and(|root| root != &tracked.row.root)
                            }));
                        }
                        rows
                    }),
                );
            }
            release_moon_probe_job(&sink, epoch, previous);
        });
    if let Err(error) = worker {
        for target in targets {
            finish_moon_probe(published, &target, epoch, Err(error.to_string()));
        }
        release_moon_probe_job(published, epoch, BTreeMap::new());
    }
    true
}

fn release_moon_probe_job(
    published: &watch::Sender<Arc<View>>,
    epoch: u64,
    mut previous: BTreeMap<(String, u64), Vec<TimedMoonProbe>>,
) {
    published.send_modify(|view| {
        let view = Arc::make_mut(view);
        view.moon_probe_job = false;
        if view.moon_probe_epoch == epoch {
            view.moon_probes.retain(|key, state| {
                if matches!(state, MoonProbeState::Running) {
                    if let Some(rows) = previous.remove(key) {
                        *state = MoonProbeState::Complete(Ok(rows));
                    } else {
                        return false;
                    }
                }
                true
            });
        }
    });
}

fn finish_moon_probe(
    published: &watch::Sender<Arc<View>>,
    target: &(String, u64),
    epoch: u64,
    result: Result<Vec<TimedMoonProbe>, String>,
) {
    published.send_if_modified(|view| {
        if view.moon_probe_epoch != epoch || !view.moon_probe_active {
            return false;
        }
        if let Some(slot @ MoonProbeState::Running) =
            Arc::make_mut(view).moon_probes.get_mut(target)
        {
            *slot = MoonProbeState::Complete(result);
            true
        } else {
            false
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
    operate_with_client(&client, action, observation, peer_cache, classify).await
}

async fn read_moon_observations(client: &ManagementClient, moons: &mut [MoonEntry]) {
    async fn read_one(client: &ManagementClient, moon: Option<&mut MoonEntry>) {
        let Some(moon) = moon else { return };
        if !moon.waiting
            && moon.timestamp.is_some()
            && moon.signature.is_some()
            && is_network_id(&moon.id)
            && let Ok(snapshot) = client.moon_path_snapshot(&moon.id).await
        {
            record_moon_observations(moon, snapshot, Instant::now());
        }
    }

    // Bound fan-out and the amount of time the Peers snapshot may be delayed.
    // A timeout leaves already received evidence intact.
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        for chunk in moons.chunks_mut(4) {
            let mut entries = chunk.iter_mut();
            tokio::join!(
                read_one(client, entries.next()),
                read_one(client, entries.next()),
                read_one(client, entries.next()),
                read_one(client, entries.next()),
            );
        }
    })
    .await;
}

fn record_moon_observations(moon: &mut MoonEntry, snapshot: MoonPathSnapshot, received: Instant) {
    // Check both signed definition fields. An update can land in the daemon
    // between the managed-Moon response and the path-snapshot response.
    if moon.timestamp != Some(snapshot.timestamp)
        || moon.signature.as_deref() != Some(&snapshot.signature)
    {
        return;
    }
    moon.default_paths = snapshot.core_default_paths;
    moon.observations = snapshot
        .observed
        .into_iter()
        .filter_map(|observation| {
            let age = Duration::from_millis(observation.age_ms);
            let checked = received.checked_sub(age)?;
            Some(TimedMoonProbe {
                row: observation.result,
                checked,
                expired: age >= MOON_PROBE_TTL,
            })
        })
        .collect();
}

async fn operate_with_client(
    client: &ManagementClient,
    action: Action,
    observation: Observation,
    peer_cache: &mut PeerCache,
    classify: impl FnOnce(Box<dyn Error>) -> ConnectionFailure,
) -> (Result<Snapshot, ConnectionFailure>, Option<String>) {
    let notice = change(client, action)
        .await
        .err()
        .map(|error| error.to_string());
    let include_peers = matches!(observation, Observation::Peers);
    let snapshot = async {
        let status: Status = request(client, Method::GET, "/status", None).await?;
        let mut networks: Vec<Network> = request(client, Method::GET, "/network", None).await?;
        networks.retain(|network| is_network_id(&network.id));
        networks.sort_by(|left, right| (&left.name, &left.id).cmp(&(&right.name, &right.id)));
        let response = if include_peers {
            Some(
                request(client, Method::GET, "/peer?names=true&ips=true", None)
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
        let speed_test_responder = if matches!(observation, Observation::Settings) {
            Some(ResponderSetting::from_reply(
                client.peer_speed_test_responder().await,
            ))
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
        let mut moons: Option<Result<Vec<MoonEntry>, String>> = if include_peers {
            Some(
                request(client, Method::GET, "/moon/managed", None)
                    .await
                    .map_err(|error| error.to_string()),
            )
        } else {
            None
        };
        // The capability is part of the existing Peers snapshot. A daemon
        // that doesn't advertise it never receives per-Moon snapshot calls.
        if capabilities.moon_path_snapshot
            && let Some(Ok(moons)) = &mut moons
        {
            read_moon_observations(client, moons).await;
        }
        Ok::<_, Box<dyn Error>>(Snapshot {
            status,
            networks,
            peers: peer_cache.peers.clone(),
            peer_error: peer_cache.error.clone(),
            moons,
            peer_names,
            speed_test_responder,
            peer_speed_test: capabilities.peer_speed_test,
            moon_speed_test: capabilities.moon_endpoints && capabilities.peer_speed_test,
        })
    }
    .await
    .map_err(classify);
    (snapshot, notice)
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
        Action::SetSpeedTestResponder(enabled) => {
            let setting = client.set_peer_speed_test_responder(enabled).await?;
            return if setting.enabled == enabled {
                Ok(())
            } else {
                Err("The service did not apply the speed test responder setting".into())
            };
        }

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
        Action::ChangeNetworks {
            operation: NetworkOperation::One { id, enabled },
            ..
        } => {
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
        Action::ChangeNetworks {
            operation: NetworkOperation::All { enabled },
            ..
        } => {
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

    #[tokio::test]
    async fn responder_mutation_sends_explicit_false_once_and_refresh_reads_it() {
        use std::num::NonZeroU16;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = ManagementClient::from_credentials(
            addr.ip(),
            Path::new(""),
            NonZeroU16::new(addr.port()),
            Some("test-token"),
        )
        .unwrap();
        let server = tokio::spawn(async move {
            for (prefix, reply) in [
                (
                    "PATCH /config/peer-speed-test-responder ",
                    r#"{"enabled":false}"#,
                ),
                ("GET /status ", r#"{"address":"123456789a","online":true}"#),
                ("GET /network ", "[]"),
                ("GET /config/peer-names ", "{}"),
                (
                    "GET /config/peer-speed-test-responder ",
                    r#"{"enabled":false}"#,
                ),
                ("GET /status ", r#"{"address":"123456789a","online":true}"#),
                ("GET /network ", "[]"),
                ("GET /config/peer-names ", "{}"),
                (
                    "GET /config/peer-speed-test-responder ",
                    r#"{"enabled":false}"#,
                ),
            ] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut headers = Vec::new();
                while !headers.ends_with(b"\r\n\r\n") {
                    assert!(headers.len() < 2048);
                    headers.push(socket.read_u8().await.unwrap());
                }
                let headers = std::str::from_utf8(&headers).unwrap().to_ascii_lowercase();
                assert!(
                    headers.starts_with(&prefix.to_ascii_lowercase()),
                    "{headers}"
                );
                assert!(
                    headers.lines().any(|line| line.ends_with(": test-token")),
                    "{headers}"
                );
                if prefix.starts_with("PATCH") {
                    let length = headers
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length: "))
                        .unwrap()
                        .parse()
                        .unwrap();
                    let mut payload = vec![0; length];
                    socket.read_exact(&mut payload).await.unwrap();
                    assert_eq!(
                        serde_json::from_slice::<Value>(&payload).unwrap(),
                        json!({"enabled": false})
                    );
                }
                let message = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                );
                socket.write_all(message.as_bytes()).await.unwrap();
            }
        });
        let mut cache = PeerCache::default();
        tokio::time::timeout(Duration::from_secs(5), async {
            for action in [Action::SetSpeedTestResponder(false), Action::Refresh] {
                let (snapshot, notice) =
                    operate_with_client(&client, action, Observation::Settings, &mut cache, |e| {
                        ConnectionFailure::Custom(e.to_string())
                    })
                    .await;
                assert!(notice.is_none(), "{notice:?}");
                assert_eq!(
                    snapshot.unwrap().speed_test_responder,
                    Some(ResponderSetting::Available(false)),
                );
            }
            server.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn action_conflict_survives_failed_snapshot_and_automatic_refresh() {
        use std::num::NonZeroU16;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = ManagementClient::from_credentials(
            addr.ip(),
            Path::new(""),
            NonZeroU16::new(addr.port()),
            Some("test-token"),
        )
        .unwrap();
        const ID: &str = "123456789a000001";
        const STATUS: &str = r#"{"address":"123456789a","online":true}"#;
        let server = tokio::spawn(async move {
            for (line, status, body) in [
                (
                    "POST /network/123456789a000001 HTTP/1.1",
                    "409 Conflict",
                    "{}",
                ),
                ("GET /status HTTP/1.1", "503 Service Unavailable", "{}"),
                ("GET /status HTTP/1.1", "200 OK", STATUS),
                ("GET /network HTTP/1.1", "200 OK", "[]"),
                ("POST /network/123456789a000001 HTTP/1.1", "200 OK", "{}"),
                ("GET /status HTTP/1.1", "200 OK", STATUS),
                ("GET /network HTTP/1.1", "200 OK", "[]"),
            ] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut headers = Vec::new();
                while !headers.ends_with(b"\r\n\r\n") {
                    assert!(headers.len() < 2048);
                    headers.push(socket.read_u8().await.unwrap());
                }
                assert_eq!(
                    std::str::from_utf8(&headers).unwrap().lines().next(),
                    Some(line)
                );
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let mut cache = PeerCache::default();
        let mut notice = None;
        for (action, expected_failure, preserve_conflict) in [
            (Action::Join(ID.into()), true, true),
            (Action::Refresh, false, true),
            (Action::Join(ID.into()), false, false),
        ] {
            let replace = action.replaces_notice();
            let (snapshot, next_notice) =
                operate_with_client(&client, action, Observation::None, &mut cache, |e| {
                    ConnectionFailure::Custom(e.to_string())
                })
                .await;
            match snapshot {
                Err(ConnectionFailure::Custom(error)) if expected_failure => {
                    assert!(error.contains("503"), "{error}")
                }
                Ok(_) if !expected_failure => {}
                _ => panic!("snapshot outcome differed from expected failure={expected_failure}"),
            }
            notice = action_notice(&notice, next_notice, replace);
            if preserve_conflict {
                assert!(
                    notice.as_ref().is_some_and(|error| error.contains("409")),
                    "{notice:?}"
                );
            } else {
                assert!(notice.is_none());
            }
        }
        server.await.unwrap();
    }

    #[test]
    fn speed_support_does_not_cross_authorization_networks() {
        let destination = SpeedTestDestination::Moon {
            world: "000000123456789a".into(),
            root: "123456789a".into(),
            endpoint: "tcp://moon.example.net:18443".into(),
        };
        let automatic = destination.support_target(None);
        let authorized = destination.support_target(Some("123456789a000001".into()));
        let unauthorized = destination.support_target(Some("123456789a000002".into()));
        assert_eq!(automatic.peer, "123456789a");
        let confirmed = SpeedSupportState::Complete(PeerSpeedTestSupport::Confirmed {
            moon_endpoint: true,
        });
        let mut view = View::default();
        view.speed_support.insert(automatic.clone(), confirmed);
        assert_eq!(view.speed_support_state(&authorized), None);
        view.speed_support.insert(authorized.clone(), confirmed);
        view.speed_support.insert(
            unauthorized.clone(),
            SpeedSupportState::Complete(PeerSpeedTestSupport::Unauthorized),
        );
        assert!(view.speed_support_state(&automatic).unwrap().supports(true));
        assert!(
            view.speed_support_state(&authorized)
                .unwrap()
                .supports(true)
        );
        assert!(
            !view
                .speed_support_state(&unauthorized)
                .unwrap()
                .supports(true)
        );
    }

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

#[cfg(test)]
mod live_desktop_tests {
    #[test]
    fn a_completed_run_only_matches_its_selected_duration_path_and_network() {
        let destination = super::SpeedTestDestination::Peer("peer".into());
        let run = super::SpeedTestRun {
            id: 1,
            destination: destination.clone(),
            network: Some("network".into()),
            state: super::PeerSpeedTestState::Complete(Ok(super::PeerMeasurementReply::TimedOut)),
            duration_ms: 2_000,
            trace: super::SpeedTrace::default(),
            confirmed_partial: None,
        };
        assert!(run.matches_selection(Some(&destination), Some("network"), 2_000));
        assert!(!run.matches_selection(Some(&destination), Some("network"), 5_000));
        assert!(!run.matches_selection(Some(&destination), Some("network"), 10_000));
        assert!(!run.matches_selection(Some(&destination), None, 2_000));
        assert!(!run.matches_selection(None, Some("network"), 2_000));
    }

    #[tokio::test]
    async fn popup_dismissal_is_scoped_and_typed_deadline_is_localizable() {
        let (first, first_request) = tokio::sync::watch::channel(());
        let (_second, second_request) = tokio::sync::watch::channel(());
        drop(first);
        let cancelled =
            super::measurement_until_dismissed(first_request, std::future::pending()).await;
        assert!(matches!(
            cancelled,
            Ok((super::PeerMeasurementReply::Cancelled, None))
        ));
        let timed_out = super::measurement_until_dismissed(second_request, async {
            Err(Box::<dyn std::error::Error>::from(std::io::Error::from(
                std::io::ErrorKind::TimedOut,
            )))
        })
        .await;
        assert!(matches!(
            timed_out,
            Ok((super::PeerMeasurementReply::TimedOut, None))
        ));
    }

    use super::*;

    #[test]
    fn timeout_preserves_confirmed_transfer_without_publishing_a_complete_report() {
        use rusttier_management_client::peer_speed_test::PeerSpeedTestTransfer;
        let mut run = SpeedTestRun {
            id: 8,
            destination: SpeedTestDestination::Peer("peer".into()),
            network: None,
            state: PeerSpeedTestState::Running,
            duration_ms: 2_000,
            trace: SpeedTrace::default(),
            confirmed_partial: None,
        };
        let report = PeerMeasurementReport {
            peer_id: "peer".into(),
            network_id: "network".into(),
            rtt_ms: 90.,
            jitter_ms: Some(3.),
            upload: None,
            download: Some(PeerSpeedTestTransfer {
                bytes_received: 0,
                bytes_sent: 42,
                duration_ms: 2_000.,
                bits_per_second: 0.,
            }),
            moon_endpoint: None,
        };
        run.retain_confirmed(report.clone());
        assert!(run.completed_report().is_none());
        assert_eq!(run.confirmed_report().unwrap().download, report.download);
        assert!(run.confirmed_report().unwrap().upload.is_none());

        // A later upload-only event must not erase the download. A UI-side
        // timeout can occur before a terminal partial report arrives.
        let mut upload = report.clone();
        upload.upload = upload.download.take();
        upload.jitter_ms = None;
        run.retain_confirmed(upload.clone());
        let both = run.confirmed_report().unwrap().clone();
        assert_eq!(both.download, report.download);
        assert_eq!(both.upload, upload.upload);
        assert_eq!(both.jitter_ms, report.jitter_ms);
        run.finish(Ok((PeerMeasurementReply::TimedOut, None)));
        assert!(matches!(
            run.state,
            PeerSpeedTestState::Complete(Ok(PeerMeasurementReply::TimedOut))
        ));
        assert_eq!(run.confirmed_report(), Some(&both));
        assert!(run.completed_report().is_none());
        run.finish(Ok((PeerMeasurementReply::Cancelled, Some(report.clone()))));
        assert!(run.confirmed_report().is_none());
        run.finish(Ok((
            PeerMeasurementReply::Complete {
                report: Box::new(report.clone()),
            },
            None,
        )));
        assert_eq!(run.confirmed_report(), Some(&report));
        assert_eq!(run.completed_report(), Some(&report));
    }

    fn network(id: &str, enabled: bool) -> Network {
        Network {
            enabled: Some(enabled),
            id: id.into(),
            name: String::new(),
            status: if enabled {
                "OK"
            } else {
                "REQUESTING_CONFIGURATION"
            }
            .into(),
            port_device_name: String::new(),
            assigned_addresses: Vec::new(),
            login_url: None,
            allow_managed: false,
            allow_global: false,
            allow_default: false,
            allow_dns: false,
        }
    }

    #[test]
    fn responder_readback_keeps_explicit_disable_and_never_assumes_enabled() {
        assert_eq!(
            ResponderSetting::from_reply(Ok(Some(SpeedTestResponderSetting { enabled: false }))),
            ResponderSetting::Available(false),
        );
        assert_eq!(
            ResponderSetting::from_reply(Ok(Some(SpeedTestResponderSetting { enabled: true }))),
            ResponderSetting::Available(true),
        );
        assert_eq!(
            ResponderSetting::from_reply(Ok(None)),
            ResponderSetting::Unsupported
        );
        assert_eq!(
            ResponderSetting::from_reply(Err("access denied".into())),
            ResponderSetting::Unavailable,
        );
        assert!(Action::SetSpeedTestResponder(false).replaces_notice());
    }

    #[test]
    fn enabling_target_replaces_stale_snapshot_without_touching_other_networks() {
        let target = network("a", false);
        let other = network("b", false);
        let confirmed = network("a", true);
        let mut view = View {
            network_operation: Some(NetworkOperation::One {
                id: target.id.clone(),
                enabled: true,
            }),
            network_revision: 1,
            ..View::default()
        };
        assert!(view.network_enabling(&target));
        assert!(!view.network_enabling(&other));
        assert!(!view.network_enabling(&confirmed));
        let mut stale = View::default();
        stale.retain_queued_network_operation(&view);
        assert!(stale.network_enabling(&target));
        let mut acknowledged = View {
            network_revision: 1,
            ..View::default()
        };
        acknowledged.retain_queued_network_operation(&view);
        assert!(!acknowledged.network_enabling(&target));
        view.network_operation = Some(NetworkOperation::All { enabled: true });
        assert!(view.network_enabling(&other));
        assert!(!view.network_enabling(&confirmed));
        view.network_operation = None;
        assert!(!view.network_enabling(&target));
    }

    #[test]
    fn old_speed_callback_cannot_modify_replaced_or_completed_run() {
        let (published, _) = watch::channel(Arc::new(View {
            speed_test: Some(SpeedTestRun {
                id: 42,
                destination: SpeedTestDestination::Peer("peer".into()),
                network: None,
                state: PeerSpeedTestState::Running,
                duration_ms: 2_000,
                trace: SpeedTrace::default(),
                confirmed_partial: None,
            }),
            ..View::default()
        }));
        update_speed_run(&published, 41, |_| panic!("stale update"));
        update_speed_run(&published, 42, |run| {
            run.state = PeerSpeedTestState::Complete(Ok(PeerMeasurementReply::Cancelled));
        });
        update_speed_run(&published, 42, |_| panic!("late progress"));
        assert!(matches!(
            published.borrow().speed_test.as_ref().unwrap().state,
            PeerSpeedTestState::Complete(Ok(PeerMeasurementReply::Cancelled))
        ));
    }

    #[test]
    fn stale_speed_samples_cannot_resurrect_finished_phase_or_metrics() {
        use PeerSpeedTestPhase::{Download, Latency, Upload};

        for (first, second) in [(Download, Upload), (Upload, Download)] {
            let mut trace = SpeedTrace::default();
            let sample = |phase, elapsed_ms, loaded_latency_ms| PeerSpeedTestProgress {
                phase,
                elapsed_ms,
                bits_per_second: Some(0.),
                rtt_ms: None,
                loaded_latency_ms,
                jitter_ms: None,
            };
            trace.absorb(sample(first, 1900., None));
            trace.absorb(sample(second, 200., Some(45.)));
            let current = trace.clone();
            for stale in [
                sample(first, 1950., Some(99.)),
                sample(second, 100., Some(1.)),
                sample(Latency, 500., Some(9.)),
            ] {
                trace.absorb(stale);
                assert_eq!(trace, current);
            }
        }
    }

    #[test]
    fn speed_trace_is_bounded_and_never_invents_latency_or_rate() {
        let mut trace = SpeedTrace::default();
        trace.absorb(PeerSpeedTestProgress {
            phase: PeerSpeedTestPhase::Latency,
            elapsed_ms: 0.,
            bits_per_second: None,
            rtt_ms: None,
            loaded_latency_ms: None,
            jitter_ms: None,
        });
        assert_eq!(trace.rtt_ms, None);
        assert_eq!(trace.jitter_ms, None);
        assert!(trace.upload.is_empty());
        for i in 1..=140 {
            trace.absorb(PeerSpeedTestProgress {
                phase: PeerSpeedTestPhase::Upload,
                elapsed_ms: f64::from(i) * 200.,
                bits_per_second: Some(1_000.),
                rtt_ms: Some(23.),
                loaded_latency_ms: None,
                jitter_ms: None,
            });
        }
        trace.absorb(PeerSpeedTestProgress {
            phase: PeerSpeedTestPhase::Upload,
            elapsed_ms: 28_003.,
            bits_per_second: None,
            rtt_ms: None,
            loaded_latency_ms: Some(33.),
            jitter_ms: Some(2.),
        });
        assert_eq!(trace.loaded_latency_ms, Some(33.));
        trace.absorb(PeerSpeedTestProgress {
            phase: PeerSpeedTestPhase::Download,
            elapsed_ms: 200.,
            bits_per_second: Some(2_000.),
            rtt_ms: None,
            loaded_latency_ms: None,
            jitter_ms: None,
        });
        assert_eq!(trace.rtt_ms, Some(23.));
        assert_eq!(trace.jitter_ms, Some(2.));
        assert_eq!(trace.loaded_latency_ms, None);
        assert_eq!(trace.finished_directions, [PeerSpeedTestPhase::Upload]);
        assert_eq!(trace.phase_elapsed_ms, 200.);
        assert_eq!(trace.phase, Some(PeerSpeedTestPhase::Download));
        assert_eq!(trace.upload.len(), 128);
        assert_eq!(trace.upload.back().unwrap().bits_per_second, 1_000.);
        assert_eq!(trace.download.back().unwrap().bits_per_second, 2_000.);
    }
}

#[cfg(test)]
mod moon_watch_tests {
    use super::*;

    #[test]
    fn background_notification_is_not_lost_when_the_action_queue_is_full() {
        let (actions, _receive) = mpsc::sync_channel(1);
        let (visible, observed) = watch::channel(VisiblePage {
            page: Observation::Peers,
            revision: 1,
        });
        let requests = Requests { actions, visible };
        requests.try_send(Action::Refresh).unwrap();
        requests
            .try_send(Action::Observe(Observation::None))
            .unwrap();
        assert!(observed.borrow().page == Observation::None);
        requests
            .try_send(Action::Observe(Observation::Peers))
            .unwrap();
        assert!(observed.borrow().page == Observation::Peers);
        assert_eq!(observed.borrow().revision, 3);
    }

    #[test]
    fn observer_entry_reentry_and_interval_are_independent_of_four_second_snapshots() {
        let mut watch = MoonRefresh::default();
        let start = Instant::now();
        assert!(!watch.due(start));
        watch.observe(true, None);
        assert!(watch.due(start));
        watch.started = Some(start);
        assert!(!watch.due(start + Duration::from_secs(4)));
        assert!(!watch.due(start + MOON_PROBE_INTERVAL - Duration::from_millis(1)));
        assert!(watch.due(start + MOON_PROBE_INTERVAL));
        watch.observe(false, None);
        assert!(!watch.due(start + MOON_PROBE_INTERVAL));
        watch.observe(true, None);
        assert!(watch.due(start + Duration::from_secs(5)));
    }

    #[test]
    fn old_epoch_cannot_repaint_and_manual_cannot_start_a_second_batch() {
        let target = (String::from("000000123456789a"), 2);
        let mut view = View {
            moon_probe_epoch: 3,
            moon_probe_job: true,
            moon_probe_active: true,
            ..View::default()
        };
        view.moon_probes
            .insert(target.clone(), MoonProbeState::Running);
        let (sender, watch) = watch::channel(Arc::new(view));
        let (_visibility, observed) = watch::channel(VisiblePage {
            page: Observation::Peers,
            revision: 1,
        });
        assert!(!probe_moons(
            PathBuf::new(),
            None,
            vec![target.clone()],
            MoonProbeRequest::default(),
            &sender,
            observed
        ));
        finish_moon_probe(&sender, &target, 2, Err("old result".into()));
        assert_eq!(
            watch.borrow().moon_probes.get(&target),
            Some(&MoonProbeState::Running)
        );
        finish_moon_probe(&sender, &target, 3, Err("new result".into()));
        assert_eq!(
            watch.borrow().moon_probes.get(&target),
            Some(&MoonProbeState::Complete(Err("new result".into())))
        );
        release_moon_probe_job(&sender, 3, BTreeMap::new());
        assert!(!watch.borrow().probing_moons());
    }

    #[test]
    fn service_snapshot_respects_signed_generation_and_keeps_original_age() {
        let received = Instant::now();
        let mut moon: MoonEntry = serde_json::from_value(json!({
            "id": "000000123456789a",
            "name": "",
            "waiting": false,
            "directRootPath": false,
            "timestamp": 2,
            "signature": "current",
            "roots": [],
        }))
        .unwrap();
        let snapshot = |timestamp, signature, age_ms| {
            serde_json::from_value(json!({
                "timestamp": timestamp,
                "signature": signature,
                "preferred": null,
                "observed": [{
                    "ageMs": age_ms,
                    "result": {
                        "root": "123456789a",
                        "endpoint": "tcp://192.0.2.1:9993",
                        "address": "192.0.2.1:9993",
                        "outcome": "verified",
                        "tcpConnected": true,
                        "elapsedMs": 12,
                    },
                }],
            }))
            .unwrap()
        };
        record_moon_observations(&mut moon, snapshot(1, "current", 1), received);
        record_moon_observations(&mut moon, snapshot(2, "other-signature", 1), received);
        assert!(moon.observations.is_empty());
        let later = received + Duration::from_secs(2);
        record_moon_observations(&mut moon, snapshot(2, "current", 59_000), received);
        assert!(!moon.observations[0].stale(received));
        let original = moon.observations[0].checked;
        record_moon_observations(&mut moon, snapshot(2, "current", 61_000), later);
        assert_eq!(moon.observations[0].checked, original);
        assert!(moon.observations[0].stale(later));
    }

    #[test]
    fn freshness_is_based_on_when_the_result_completed() {
        let completed = Instant::now();
        let timed = TimedMoonProbe {
            row: serde_json::from_value(json!({
                "root": "123456789a",
                "endpoint": "udp://192.0.2.1:9993",
                "address": "192.0.2.1:9993",
                "outcome": "verified",
                "tcpConnected": false,
                "elapsedMs": 12,
            }))
            .unwrap(),
            checked: completed,
            expired: false,
        };
        assert!(!timed.stale(completed + MOON_PROBE_TTL - Duration::from_millis(1)));
        assert!(timed.stale(completed + MOON_PROBE_TTL));
    }
}
