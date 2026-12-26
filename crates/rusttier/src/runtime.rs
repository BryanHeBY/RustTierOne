//! Public asynchronous node handles and the runtime lifecycle.
//!
//! A dedicated thread owns each native node. Cloneable handles send commands to
//! that owner through a bounded queue and receive snapshots by value.

mod multicast;
#[cfg(feature = "hosted-sdk")]
pub(crate) mod owned_ingress;
mod port;
mod worker;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod wire_tests;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use tokio::sync::{broadcast, mpsc, oneshot, watch};

use crate::{
    AddressPrefix, BondConfig, BondPolicy, Error, IpPort, ManagedMoon, Moon, NetworkConfig,
    NetworkMembership, NodeEvent, NodeId, NodeOptions, NodeStatus, PeerInfo, PhysicalPathConfig,
    StateStore, TopologyStatus, WireTransport,
};

pub(crate) use port::{AuthorizedPacket, IpMtu, PacketDelivery, PortToken, ip_mtu_allows};
pub use port::{FramePort, FrameSender, OwnedFrame, ReceivedFrame};
use worker::{Command, Reply, run};

const COMMAND_CAPACITY: usize = 64;
const EVENT_CAPACITY: usize = 64;

/// A failed node, transport, or port operation in the asynchronous runtime.
#[derive(Debug)]
pub enum RuntimeError {
    /// The underlying native node operation failed.
    Node(Error),
    /// The transport, clock, or host task reported an I/O error.
    Io(io::Error),
    /// The runtime no longer accepts or answers commands.
    Closed,
    /// The network already has a live frame port.
    PortInUse(u64),
    /// The requested operation belongs to a retired frame port.
    PortClosed(u64),
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Node(error) => fmt::Display::fmt(error, formatter),
            Self::Io(error) => fmt::Display::fmt(error, formatter),
            Self::Closed => formatter.write_str("RustTier node stopped"),
            Self::PortInUse(id) => write!(formatter, "network {id:016x} already has a frame port"),
            Self::PortClosed(id) => write!(formatter, "network {id:016x} frame port closed"),
        }
    }
}

impl std::error::Error for RuntimeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Node(error) => Some(error),
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<Error> for RuntimeError {
    fn from(error: Error) -> Self {
        Self::Node(error)
    }
}

impl From<io::Error> for RuntimeError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// An event broadcast by the owner thread to asynchronous hosts.
#[derive(Clone, Debug)]
pub enum RuntimeEvent {
    /// A native lifecycle event.
    Node(NodeEvent),
    /// A local diagnostic from a trace-enabled native core.
    Trace(String),
    /// Trace data received from a peer. Treat the bytes as untrusted input.
    RemoteTrace {
        /// The authenticated source node.
        origin: NodeId,
        /// The owned trace payload without its wire terminator.
        payload: Vec<u8>,
    },
    /// An application message from another ZeroTier node.
    UserMessage {
        /// The authenticated source node.
        origin: NodeId,
        /// An application-defined message type.
        type_id: u64,
        /// The owned application message bytes.
        payload: Vec<u8>,
    },
    /// The transport failed to send a datagram accepted by the native callback.
    TransmitFailed {
        /// The destination underlay socket address.
        remote: SocketAddr,
        /// The kind of I/O failure reported by the transport.
        kind: io::ErrorKind,
    },
}

/// The lifetime of one asynchronous ZeroTier node. Dropping the runtime
/// requests shutdown. Use [`Self::shutdown`] to await destruction of the native node.
pub struct NodeRuntime {
    handle: NodeHandle,
    stop: Option<oneshot::Sender<()>>,
    done: oneshot::Receiver<Result<(), RuntimeError>>,
}

impl NodeRuntime {
    /// Start a native node on a dedicated thread and restore remembered networks and Moons.
    /// The future completes after the owner thread initializes the node.
    pub async fn start(
        store: impl StateStore + Send + 'static,
        transport: impl WireTransport,
        options: NodeOptions,
    ) -> Result<Self, RuntimeError> {
        Self::start_inner(
            store,
            transport,
            options,
            #[cfg(feature = "hosted-sdk")]
            None,
        )
        .await
    }

    /// Start a native node with hosted owned-IP ingress bound to the supplied inbox.
    #[cfg(feature = "hosted-sdk")]
    pub async fn start_with_owned_ip_ingress(
        store: impl StateStore + Send + 'static,
        transport: impl WireTransport,
        options: NodeOptions,
        inbox: Arc<owned_ingress::OwnedIpInbox>,
    ) -> Result<Self, RuntimeError> {
        inbox.bind_runtime()?;
        Self::start_inner(store, transport, options, Some(inbox)).await
    }

    async fn start_inner(
        store: impl StateStore + Send + 'static,
        transport: impl WireTransport,
        options: NodeOptions,
        #[cfg(feature = "hosted-sdk")] owned_ingress: Option<Arc<owned_ingress::OwnedIpInbox>>,
    ) -> Result<Self, RuntimeError> {
        let (commands, requests) = mpsc::channel(COMMAND_CAPACITY);
        let (stop, stopped) = oneshot::channel();
        let (ready, started) = oneshot::channel();
        let (finished, done) = oneshot::channel();
        let (events, event_receiver) = broadcast::channel(EVENT_CAPACITY);
        thread::Builder::new()
            .name("rusttier-node".into())
            .spawn(move || {
                let result = (|| {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()?;
                    runtime.block_on(run(
                        store,
                        transport,
                        options,
                        requests,
                        stopped,
                        ready,
                        events,
                        #[cfg(feature = "hosted-sdk")]
                        owned_ingress,
                    ))
                })();
                let _ = finished.send(result);
            })?;
        let ready = match started.await {
            Ok(ready) => ready,
            Err(_) => {
                return Err(done
                    .await
                    .ok()
                    .and_then(Result::err)
                    .unwrap_or(RuntimeError::Closed));
            }
        };
        Ok(Self {
            handle: NodeHandle {
                id: ready.id,
                peer_ip_cursor: Arc::default(),
                queues: ready.queues,
                tx_gate: ready.tx_gate,
                memberships: ready.memberships,
                commands,
                events: Arc::new(event_receiver),
            },
            stop: Some(stop),
            done,
        })
    }

    /// Clone a handle for issuing asynchronous commands to the node.
    pub fn handle(&self) -> NodeHandle {
        self.handle.clone()
    }

    /// Request shutdown and await destruction of the native node.
    pub async fn shutdown(mut self) -> Result<(), RuntimeError> {
        self.request_shutdown();
        self.wait_for_shutdown().await
    }

    /// Request shutdown without consuming the handle or waiting for teardown.
    pub fn request_shutdown(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }

    /// Await the terminal result once. A canceled wait can be retried.
    pub async fn wait_for_shutdown(&mut self) -> Result<(), RuntimeError> {
        (&mut self.done).await.map_err(|_| RuntimeError::Closed)?
    }
}

/// A cloneable command and event interface for a running node.
#[derive(Clone)]
pub struct NodeHandle {
    peer_ip_cursor: Arc<AtomicU64>,
    queues: Arc<RuntimeQueueStats>,
    tx_gate: Arc<worker::TxGate>,
    id: NodeId,
    memberships: watch::Receiver<BTreeSet<u64>>,
    commands: mpsc::Sender<Command>,
    events: Arc<broadcast::Receiver<RuntimeEvent>>,
}

/// Per-node counters, retained across network and port changes. These measure
/// local queue boundaries, not peer reception or end-to-end packet loss.
#[derive(Default, Debug)]
pub struct RuntimeQueueStats {
    tx_full: AtomicU64,
    tx_closed: AtomicU64,
    rx_full: AtomicU64,
    rx_closed: AtomicU64,
    fragment_rejections: AtomicU64,
    transmit_errors: AtomicU64,
}

impl RuntimeQueueStats {
    /// Wire callbacks refused for lack of queue space.
    pub fn tx_full(&self) -> u64 {
        self.tx_full.load(Ordering::Relaxed)
    }

    /// Wire callbacks refused because the transmit queue was closed.
    pub fn tx_closed(&self) -> u64 {
        self.tx_closed.load(Ordering::Relaxed)
    }

    /// Authorized incoming Ethernet frames refused by a full port queue.
    pub fn rx_full(&self) -> u64 {
        self.rx_full.load(Ordering::Relaxed)
    }

    /// Authorized incoming Ethernet frames refused by a closed port queue.
    pub fn rx_closed(&self) -> u64 {
        self.rx_closed.load(Ordering::Relaxed)
    }

    /// Local fragmented packet groups discarded before transmission.
    /// These can overlap with callback refusals, so do not add the two counts.
    pub fn fragment_rejections(&self) -> u64 {
        self.fragment_rejections.load(Ordering::Relaxed)
    }

    /// Asynchronous transport failures after admission to the wire queue.
    pub fn transmit_errors(&self) -> u64 {
        self.transmit_errors.load(Ordering::Relaxed)
    }
}

/// Reserve a bounded round-robin batch across both peers and network IDs.
/// An unanswered request must not block another member or another shared network.
fn missing_peer_ip_batch(
    cursor: &AtomicU64,
    networks: &BTreeMap<u64, Vec<u64>>,
    addresses: &BTreeMap<u64, Vec<crate::PeerNetworkIp>>,
) -> Vec<(u64, u64)> {
    const BATCH: usize = 8;
    let missing = networks.iter().flat_map(|(&peer, networks)| {
        let known = addresses.get(&peer);
        networks.iter().filter_map(move |&network| {
            let present = known.is_some_and(|ips| ips.iter().any(|ip| ip.network_id == network));
            (!present).then_some((peer, network))
        })
    });
    let count = missing.clone().count();
    if count <= BATCH {
        return missing.collect();
    }
    let offset = cursor.fetch_add(BATCH as u64, Ordering::Relaxed) as usize % count;
    missing.cycle().skip(offset).take(BATCH).collect()
}

impl NodeHandle {
    /// Read counters without polling the node or adding work to its command queue.
    pub fn queue_stats(&self) -> Arc<RuntimeQueueStats> {
        self.queues.clone()
    }

    /// Return the local node address captured during startup.
    pub fn id(&self) -> NodeId {
        self.id
    }

    /// Subscribe to new runtime events. A slow subscriber can lag behind the bounded event buffer.
    pub fn events(&self) -> broadcast::Receiver<RuntimeEvent> {
        self.events.resubscribe()
    }

    /// Wait until the runtime stops accepting commands. The owner can then
    /// call [`NodeRuntime::shutdown`] to retrieve the reason for stopping.
    pub async fn wait_for_stop(&self) {
        self.commands.closed().await;
    }

    /// Observe the current set of joined networks, including restored memberships.
    pub fn memberships(&self) -> watch::Receiver<BTreeSet<u64>> {
        self.memberships.clone()
    }

    /// Read whether the native engine considers the node online.
    pub async fn is_online(&self) -> Result<bool, RuntimeError> {
        self.request(Command::Online).await
    }

    /// Read an owned snapshot of the local identity and connectivity.
    pub async fn status(&self) -> Result<NodeStatus, RuntimeError> {
        self.request(Command::Status).await
    }

    /// Read the active Planet and observed underlay endpoints.
    pub async fn topology_status(&self) -> Result<TopologyStatus, RuntimeError> {
        self.request(Command::TopologyStatus).await
    }

    /// Publish the host's current local transport endpoints for peer discovery.
    /// Any unadvertisable endpoint rejects the entire batch. An empty list clears it.
    pub async fn set_local_endpoints(
        &self,
        endpoints: Vec<SocketAddr>,
    ) -> Result<(), RuntimeError> {
        self.request(|reply| Command::LocalEndpoints {
            endpoints,
            retired: Vec::new(),
            require_all: true,
            reply,
        })
        .await
    }

    /// Update a transport's bound endpoints and retire closed or disallowed paths on the node owner thread.
    /// Endpoints such as loopback addresses are used to track available socket families only.
    /// Call this with the same endpoints when the host's path policy changes.
    pub async fn update_wire_endpoints(
        &self,
        endpoints: Vec<SocketAddr>,
        retired_sockets: Vec<i64>,
    ) -> Result<(), RuntimeError> {
        self.request(|reply| Command::LocalEndpoints {
            endpoints,
            retired: retired_sockets,
            require_all: false,
            reply,
        })
        .await
    }

    /// Replace the bonding configuration with a single default policy.
    pub async fn set_bonding_policy(&self, policy: BondPolicy) -> Result<(), RuntimeError> {
        self.request(|reply| Command::BondingPolicy(policy, reply))
            .await
    }

    /// Replace the node's profiles and per-peer selections, retaining unaffected bonds.
    pub async fn configure_bonding(&self, config: BondConfig) -> Result<(), RuntimeError> {
        self.request(|reply| Command::ConfigureBonding(config, reply))
            .await
    }

    /// Request rotation of an active-backup bond to another eligible path.
    pub async fn rotate_bond(&self, peer: u64) -> Result<bool, RuntimeError> {
        self.request(|reply| Command::RotateBond(peer, reply)).await
    }

    /// Update the wire MTU for matching bonded paths.
    pub async fn set_bond_mtu(
        &self,
        mtu: u16,
        interface: String,
        remote: IpAddr,
    ) -> Result<bool, RuntimeError> {
        self.request(|reply| Command::BondMtu(mtu, interface, remote, reply))
            .await
    }

    /// Read owned snapshots of peers and their physical paths.
    pub async fn peers(&self) -> Result<Vec<PeerInfo>, RuntimeError> {
        self.request(Command::Peers).await
    }

    /// Read a single peer and its current paths.
    pub async fn peer(&self, id: u64) -> Result<Option<PeerInfo>, RuntimeError> {
        self.request(|reply| Command::Peer(id, reply)).await
    }

    /// Queue a reverse-mapped hosted service reply without blocking the caller.
    #[cfg(feature = "hosted-service-ports")]
    pub fn try_service_reply(
        &self,
        reply: crate::hosted_service_ports::ServiceReply,
    ) -> io::Result<()> {
        self.commands
            .try_send(Command::ServiceReply(reply))
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => io::ErrorKind::WouldBlock.into(),
                mpsc::error::TrySendError::Closed(_) => io::ErrorKind::BrokenPipe.into(),
            })
    }

    /// Look up a peer's controller-certified private IPv4 address for an authorized network revision.
    /// Must be called from outside the node owner thread.
    #[cfg(feature = "hosted-sdk")]
    pub fn hosted_peer_ipv4(
        &self,
        member: u64,
        network: u64,
        revision: u64,
    ) -> Option<std::net::Ipv4Addr> {
        if member == 0 || member >> 40 != 0 || network >> 24 == 0 || revision == 0 {
            return None;
        }
        let (reply, rx) = std::sync::mpsc::sync_channel(1);
        let command = Command::HostedPeerIpv4 {
            member,
            network,
            revision,
            reply,
        };
        let sent = if tokio::runtime::Handle::try_current().is_ok() {
            self.commands.try_send(command).is_ok()
        } else {
            self.commands.blocking_send(command).is_ok()
        };
        if !sent {
            return None;
        }
        rx.recv_timeout(std::time::Duration::from_secs(2))
            .ok()
            .flatten()
    }

    /// Read controller-certified addresses already learned for the requested peers.
    pub async fn peer_network_ips(
        &self,
        peers: Vec<u64>,
    ) -> Result<BTreeMap<u64, Vec<crate::PeerNetworkIp>>, RuntimeError> {
        self.request(|reply| Command::PeerNetworkIps(peers, reply))
            .await
    }

    /// Best-effort refresh of up to eight missing peer addresses per call.
    ///
    /// Supply shared, already verified network IDs and the address snapshot for
    /// those peers. Cloned handles share a cursor. Requests only ask the peer
    /// for signed credentials. Check a later [`Self::peer_network_ips`] snapshot
    /// to see newly learned addresses.
    pub async fn request_missing_peer_network_ips(
        &self,
        networks: &BTreeMap<u64, Vec<u64>>,
        addresses: &BTreeMap<u64, Vec<crate::PeerNetworkIp>>,
    ) {
        for (peer, network) in missing_peer_ip_batch(&self.peer_ip_cursor, networks, addresses) {
            let _ = self.request_peer_network_credentials(peer, network).await;
        }
    }

    /// Request signed credentials for a known peer on one active local network.
    /// A successful request does not imply the peer owns a controller-certified IP.
    pub async fn request_peer_network_credentials(
        &self,
        peer: u64,
        network: u64,
    ) -> Result<bool, RuntimeError> {
        self.request(|reply| Command::RequestPeerNetworkCredentials(peer, network, reply))
            .await
    }

    /// List locally verified speed-test networks for the requested peers.
    /// The peer still needs to confirm support before measurement traffic starts.
    #[cfg(feature = "peer-speed-test")]
    pub async fn peer_speed_test_networks(
        &self,
        peers: Vec<u64>,
    ) -> Result<BTreeMap<u64, Vec<u64>>, RuntimeError> {
        self.request(|reply| Command::PeerSpeedTestNetworks(peers, reply))
            .await
    }

    /// Select the lowest shared network ID already verified for this peer.
    /// With no verified membership, use the only locally authorized network
    /// if one exists, so the test can request the peer's credentials.
    #[cfg(feature = "peer-speed-test")]
    pub async fn select_peer_speed_test_network(
        &self,
        peer: u64,
    ) -> Result<Option<u64>, RuntimeError> {
        let networks = self.peer_speed_test_networks(vec![peer]).await?;
        if let Some(known) = networks
            .get(&peer)
            .and_then(|ids| ids.iter().copied().min())
        {
            return Ok(Some(known));
        }
        let networks = self.networks().await?;
        let mut eligible = networks
            .iter()
            .filter(|network| network.status == crate::NetworkStatus::Ok);
        let first = eligible.next();
        Ok(first
            .filter(|_| eligible.next().is_none())
            .map(|network| network.id))
    }

    /// Measure application throughput in both directions over the current peer path.
    ///
    /// Both nodes must verify each other's credentials for the selected network.
    /// The native core may change routes during the test.
    /// Dropping the returned future cancels the run.
    #[cfg(feature = "peer-speed-test")]
    pub async fn peer_speed_test(
        &self,
        peer_id: u64,
        network_id: u64,
        options: crate::PeerSpeedTestOptions,
    ) -> Result<crate::PeerSpeedTestResult, crate::PeerSpeedTestError> {
        self.peer_speed_test_with_progress(peer_id, network_id, options, None)
            .await
    }

    /// Run the same test with optional best-effort local telemetry.
    ///
    /// A full channel drops progress samples without delaying network traffic.
    #[cfg(feature = "peer-speed-test")]
    pub async fn peer_speed_test_with_progress(
        &self,
        peer_id: u64,
        network_id: u64,
        options: crate::PeerSpeedTestOptions,
        progress: Option<mpsc::Sender<crate::PeerSpeedTestProgress>>,
    ) -> Result<crate::PeerSpeedTestResult, crate::PeerSpeedTestError> {
        if peer_id == self.id.as_u64() {
            return Err(crate::PeerSpeedTestError::InvalidOptions);
        }
        let options = options.validate()?;
        self.ensure_speed_test_credentials(peer_id, network_id)
            .await?;
        let (reply, result) = oneshot::channel();
        self.commands
            .send(Command::StartPeerSpeedTest {
                peer_id,
                network_id,
                options,
                progress,
                reply,
            })
            .await
            .map_err(|_| RuntimeError::Closed)?;
        result.await.map_err(|_| RuntimeError::Closed)?
    }

    /// Measure an independent authenticated operation, or compose the suite locally without legacy fallback.
    #[cfg(feature = "peer-speed-test")]
    pub async fn peer_measurement_with_progress(
        &self,
        peer_id: u64,
        network_id: u64,
        options: crate::PeerSpeedTestOptions,
        mode: crate::PeerMeasurementMode,
        progress: Option<mpsc::Sender<crate::PeerSpeedTestProgress>>,
    ) -> Result<crate::PeerMeasurementResult, crate::PeerSpeedTestError> {
        self.peer_measurement_with_observer(
            peer_id,
            network_id,
            options,
            mode,
            crate::PeerMeasurementObserver {
                progress,
                confirmed: None,
            },
        )
        .await
    }

    /// Measure with best-effort live samples and a separately retained confirmed phase result.
    #[cfg(feature = "peer-speed-test")]
    pub async fn peer_measurement_with_observer(
        &self,
        peer_id: u64,
        network_id: u64,
        options: crate::PeerSpeedTestOptions,
        mode: crate::PeerMeasurementMode,
        observer: crate::PeerMeasurementObserver,
    ) -> Result<crate::PeerMeasurementResult, crate::PeerSpeedTestError> {
        if peer_id == self.id.as_u64() {
            return Err(crate::PeerSpeedTestError::InvalidOptions);
        }
        let options = options.validate_measurement()?;
        self.ensure_speed_test_credentials(peer_id, network_id)
            .await?;
        let (reply, result) = oneshot::channel();
        self.commands
            .send(Command::StartPeerMeasurement {
                peer_id,
                network_id,
                options,
                mode,
                observer,
                reply,
            })
            .await
            .map_err(|_| RuntimeError::Closed)?;
        result.await.map_err(|_| RuntimeError::Closed)?
    }

    /// Check whether an authorized peer can respond to a speed test.
    ///
    /// The check exchanges only small authenticated capability messages and
    /// can run while a measurement is active. A missing response is
    /// [crate::PeerSpeedTestSupport::Unconfirmed]. Check again to retry.
    #[cfg(feature = "peer-speed-test")]
    pub async fn peer_speed_test_support(
        &self,
        peer_id: u64,
        network_id: u64,
    ) -> Result<crate::PeerSpeedTestSupport, crate::PeerSpeedTestError> {
        if peer_id == self.id.as_u64() {
            return Err(crate::PeerSpeedTestError::InvalidOptions);
        }
        let (reply, result) = oneshot::channel();
        self.commands
            .send(Command::CheckPeerSpeedTestSupport {
                peer_id,
                network_id,
                reply,
            })
            .await
            .map_err(|_| RuntimeError::Closed)?;
        result.await.map_err(|_| RuntimeError::Closed)?
    }

    #[cfg(feature = "peer-speed-test")]
    async fn ensure_speed_test_credentials(
        &self,
        peer: u64,
        network: u64,
    ) -> Result<(), crate::PeerSpeedTestError> {
        let verified = || async {
            Ok::<_, RuntimeError>(
                self.peer_speed_test_networks(vec![peer])
                    .await?
                    .get(&peer)
                    .is_some_and(|memberships| memberships.contains(&network)),
            )
        };
        if !verified().await? {
            self.peer_speed_test_support(peer, network).await?;
            if !verified().await? {
                return Err(crate::PeerSpeedTestError::Unauthorized);
            }
        }
        Ok(())
    }

    /// Measure both directions on a specific physical Moon address and transport.
    ///
    /// The endpoint must belong to a locally installed Moon root, and both nodes
    /// need to verify each other's credentials on `network_id`. The test
    /// stays on its authenticated physical socket. Dropping the future cancels it.
    #[cfg(all(feature = "moon-endpoints", feature = "peer-speed-test"))]
    pub async fn moon_speed_test(
        &self,
        endpoint: crate::ResolvedMoonEndpoint,
        network_id: u64,
        options: crate::PeerSpeedTestOptions,
    ) -> Result<crate::MoonSpeedTestResult, crate::PeerSpeedTestError> {
        self.moon_speed_test_with_progress(endpoint, network_id, options, None)
            .await
    }

    /// Run the same test with optional best-effort local telemetry.
    ///
    /// A full channel drops progress samples without delaying network traffic.
    #[cfg(all(feature = "moon-endpoints", feature = "peer-speed-test"))]
    pub async fn moon_speed_test_with_progress(
        &self,
        endpoint: crate::ResolvedMoonEndpoint,
        network_id: u64,
        options: crate::PeerSpeedTestOptions,
        progress: Option<mpsc::Sender<crate::PeerSpeedTestProgress>>,
    ) -> Result<crate::MoonSpeedTestResult, crate::PeerSpeedTestError> {
        if endpoint.root == self.id.as_u64() || endpoint.world == 0 || endpoint.address.port() == 0
        {
            return Err(crate::PeerSpeedTestError::InvalidOptions);
        }
        let options = options.validate()?;
        self.ensure_speed_test_credentials(endpoint.root, network_id)
            .await?;
        let (reply, result) = oneshot::channel();
        self.commands
            .send(Command::StartMoonSpeedTest {
                endpoint,
                network_id,
                options,
                progress,
                reply,
            })
            .await
            .map_err(|_| RuntimeError::Closed)?;
        result.await.map_err(|_| RuntimeError::Closed)?
    }

    /// Measure an independent authenticated operation, or compose the suite locally without legacy fallback.
    #[cfg(all(feature = "moon-endpoints", feature = "peer-speed-test"))]
    pub async fn moon_measurement_with_progress(
        &self,
        endpoint: crate::ResolvedMoonEndpoint,
        network_id: u64,
        options: crate::PeerSpeedTestOptions,
        mode: crate::PeerMeasurementMode,
        progress: Option<mpsc::Sender<crate::PeerSpeedTestProgress>>,
    ) -> Result<crate::MoonMeasurementResult, crate::PeerSpeedTestError> {
        self.moon_measurement_with_observer(
            endpoint,
            network_id,
            options,
            mode,
            crate::PeerMeasurementObserver {
                progress,
                confirmed: None,
            },
        )
        .await
    }

    /// Measure with best-effort live samples and a separately retained confirmed phase result.
    #[cfg(all(feature = "moon-endpoints", feature = "peer-speed-test"))]
    pub async fn moon_measurement_with_observer(
        &self,
        endpoint: crate::ResolvedMoonEndpoint,
        network_id: u64,
        options: crate::PeerSpeedTestOptions,
        mode: crate::PeerMeasurementMode,
        observer: crate::PeerMeasurementObserver,
    ) -> Result<crate::MoonMeasurementResult, crate::PeerSpeedTestError> {
        self.moon_measurement_inner(
            endpoint,
            network_id,
            options,
            mode,
            observer,
            #[cfg(test)]
            None,
        )
        .await
    }

    #[cfg(all(feature = "moon-endpoints", feature = "peer-speed-test"))]
    pub(crate) async fn moon_measurement_inner(
        &self,
        endpoint: crate::ResolvedMoonEndpoint,
        network_id: u64,
        options: crate::PeerSpeedTestOptions,
        mode: crate::PeerMeasurementMode,
        observer: crate::PeerMeasurementObserver,
        #[cfg(test)] attempt: Option<crate::peer_speed_test::OpeningAttempt>,
    ) -> Result<crate::MoonMeasurementResult, crate::PeerSpeedTestError> {
        if endpoint.root == self.id.as_u64() || endpoint.world == 0 || endpoint.address.port() == 0
        {
            return Err(crate::PeerSpeedTestError::InvalidOptions);
        }
        let options = options.validate_measurement()?;
        self.ensure_speed_test_credentials(endpoint.root, network_id)
            .await?;
        let (reply, result) = oneshot::channel();
        self.commands
            .send(Command::StartMoonMeasurement {
                endpoint,
                network_id,
                options,
                mode,
                observer,
                #[cfg(test)]
                attempt,
                reply,
            })
            .await
            .map_err(|_| RuntimeError::Closed)?;
        result.await.map_err(|_| RuntimeError::Closed)?
    }

    /// Enable or disable serving authorized peer speed tests on this running node.
    ///
    /// The responder is enabled at startup, checks shared network authorization
    /// before sending a test train, and occupies at most one active measurement session.
    #[cfg(feature = "peer-speed-test")]
    pub async fn set_peer_speed_test_responder(&self, enabled: bool) -> Result<(), RuntimeError> {
        self.request(|reply| Command::SetPeerSpeedTestResponder(enabled, reply))
            .await
    }

    /// Apply peer aliases and set the display name this node reports on request.
    #[cfg(feature = "peer-display-names")]
    pub async fn configure_peer_display_names(
        &self,
        config: crate::PeerDisplayNameConfig,
    ) -> Result<(), RuntimeError> {
        self.request(|reply| Command::ConfigurePeerDisplayNames(config, reply))
            .await
    }

    /// Read the current runtime naming preferences for host-owned persistence.
    #[cfg(feature = "peer-display-names")]
    pub async fn peer_name_settings(&self) -> Result<crate::PeerDisplayNameConfig, RuntimeError> {
        self.request(Command::PeerNameSettings).await
    }

    /// Change the name reported to authenticated RustTier peers. Use `None` to clear it.
    #[cfg(feature = "peer-display-names")]
    pub async fn set_display_name(&self, name: Option<String>) -> Result<(), RuntimeError> {
        self.request(|reply| Command::SetDisplayName(name, reply))
            .await
    }

    /// Change a private label for one peer. Use `None` to clear it.
    #[cfg(feature = "peer-display-names")]
    pub async fn set_peer_alias(
        &self,
        peer: u64,
        name: Option<String>,
    ) -> Result<(), RuntimeError> {
        self.request(|reply| Command::SetPeerAlias(peer, name, reply))
            .await
    }

    /// Look up cached display names and asynchronously query known peers for missing or stale records.
    #[cfg(feature = "peer-display-names")]
    pub async fn peer_display_names(
        &self,
        peers: Vec<NodeId>,
    ) -> Result<std::collections::BTreeMap<u64, crate::DisplayedPeerName>, RuntimeError> {
        self.request(|reply| Command::PeerDisplayNames(peers, reply))
            .await
    }

    /// Request a network membership. Authorization may still be pending.
    pub async fn join(&self, network: u64) -> Result<(), RuntimeError> {
        self.request(|reply| Command::Join(network, reply)).await
    }

    /// Leave the network and close its frame or IP port, including a port
    /// opened in advance of joining.
    pub async fn leave(&self, network: u64) -> Result<(), RuntimeError> {
        self.request(|reply| Command::Leave(network, reply)).await
    }

    /// Enable or pause a saved membership while keeping it in the local membership list.
    /// Pausing closes the network's existing frame and IP ports.
    pub async fn set_network_enabled(
        &self,
        network: u64,
        enabled: bool,
    ) -> Result<(), RuntimeError> {
        self.request(|reply| Command::SetNetworkEnabled(network, enabled, reply))
            .await
    }

    /// List active and paused local memberships.
    pub async fn network_memberships(&self) -> Result<Vec<NetworkMembership>, RuntimeError> {
        self.request(Command::NetworkMemberships).await
    }

    /// Submit a best-effort application message. Subscribe with [`Self::events`] to receive
    /// [`RuntimeEvent::UserMessage`] events. See
    /// [`Node::send_user_message`](crate::Node::send_user_message) for send semantics.
    pub async fn send_user_message(
        &self,
        destination: u64,
        type_id: u64,
        payload: Vec<u8>,
    ) -> Result<(), RuntimeError> {
        self.request(|reply| Command::SendUserMessage(destination, type_id, payload, reply))
            .await
    }

    /// Ask the controller of a joined network for fresh configuration.
    pub async fn request_network_configuration(&self, network: u64) -> Result<(), RuntimeError> {
        self.request(|reply| Command::RequestConfiguration(network, reply))
            .await
    }

    /// Apply node options and replace all configured physical paths on the owner thread.
    pub async fn configure_local(
        &self,
        options: NodeOptions,
        paths: Vec<(AddressPrefix, PhysicalPathConfig)>,
    ) -> Result<(), RuntimeError> {
        self.request(|reply| Command::ConfigureLocal(options, paths, reply))
            .await
    }

    /// Set or remove the native MTU and trust policy for a physical prefix.
    pub async fn set_physical_path(
        &self,
        prefix: AddressPrefix,
        config: Option<PhysicalPathConfig>,
    ) -> Result<(), RuntimeError> {
        self.request(|reply| Command::PhysicalPath(prefix, config, reply))
            .await
    }

    /// Return the current snapshot of a joined network, if known.
    pub async fn network(&self, network: u64) -> Result<Option<NetworkConfig>, RuntimeError> {
        self.request(|reply| Command::Network(network, reply)).await
    }

    /// Return the node's current virtual network snapshots.
    pub async fn networks(&self) -> Result<Vec<NetworkConfig>, RuntimeError> {
        self.request(Command::Networks).await
    }

    /// Save an approved `.moon` trust anchor for a subsequent call to [`Self::orbit`].
    /// Keep an existing definition for the ID, including authenticated updates.
    pub async fn install_moon(&self, world: u64, encoded: Vec<u8>) -> Result<(), RuntimeError> {
        self.request(|reply| Command::InstallMoon(world, encoded, reply))
            .await
    }

    /// Load a remembered Moon or request a definition through the supplied seed node.
    pub async fn orbit(&self, world: u64, seed: Option<u64>) -> Result<(), RuntimeError> {
        self.configure_moon(world, seed, None, None).await
    }

    /// Add a Moon through its seed or install a trusted signed definition.
    /// A supplied display name is local. Pass an empty name to clear an existing one.
    ///
    /// The signed definition is installed first. A later orbit metadata error can
    /// leave the signed definition active and persisted. The previous metadata
    /// stays live until a successful update. A storage error can leave newer
    /// metadata on disk. Read back the managed Moons and retry the local update.
    pub async fn configure_moon(
        &self,
        world: u64,
        seed: Option<u64>,
        name: Option<String>,
        encoded: Option<Vec<u8>>,
    ) -> Result<(), RuntimeError> {
        self.request(|reply| Command::Orbit {
            world,
            seed,
            name,
            encoded,
            reply,
        })
        .await
    }

    /// Return loaded Moon definitions and locally requested orbits that are still pending.
    pub async fn managed_moons(&self) -> Result<Vec<ManagedMoon>, RuntimeError> {
        self.request(Command::ManagedMoons).await
    }

    /// Reread a saved Moon file and install it if it is an authorized revision.
    pub async fn reload_moon(&self, world: u64) -> Result<(), RuntimeError> {
        self.request(|reply| Command::ReloadMoon(world, reply))
            .await
    }

    /// Ask directly connected trusted Moon roots for signed definition updates.
    pub async fn refresh_moons(&self) -> Result<(), RuntimeError> {
        self.request(Command::RefreshMoons).await
    }

    /// Replace endpoint candidates for installed Moons without changing their signed definitions.
    #[cfg(feature = "moon-endpoints")]
    pub async fn replace_moon_endpoints(
        &self,
        endpoints: Vec<crate::ResolvedMoonEndpoint>,
    ) -> Result<(), RuntimeError> {
        self.request(|reply| Command::ReplaceMoonEndpoints(endpoints, reply))
            .await
    }

    /// Request an authenticated probe on one of the installed Moon endpoint candidates.
    #[cfg(feature = "moon-endpoints")]
    pub async fn probe_moon_endpoint(
        &self,
        endpoint: crate::ResolvedMoonEndpoint,
    ) -> Result<(), RuntimeError> {
        self.request(|reply| Command::ProbeMoonEndpoint(endpoint, reply))
            .await
    }

    /// Send a one-shot HELLO to a root in a trusted Moon without promoting the path.
    /// The reply is matched by packet ID, root identity and physical endpoint.
    #[cfg(feature = "moon-endpoints")]
    pub async fn start_moon_diagnostic(
        &self,
        endpoint: crate::ResolvedMoonEndpoint,
    ) -> Result<Option<u64>, RuntimeError> {
        self.request(|reply| Command::StartMoonDiagnostic(endpoint, reply))
            .await
    }

    /// Read and consume the round-trip time of a completed Moon diagnostic.
    #[cfg(feature = "moon-endpoints")]
    pub async fn moon_diagnostic_latency(&self, id: u64) -> Result<Option<u64>, RuntimeError> {
        self.request(|reply| Command::MoonDiagnosticLatency(id, reply))
            .await
    }

    /// Wait for a particular diagnostic reply until the caller cancels or the node stops.
    #[cfg(feature = "moon-endpoints")]
    pub async fn wait_for_moon_diagnostic(&self, id: u64) -> Result<u64, RuntimeError> {
        loop {
            if let Some(latency) = self.moon_diagnostic_latency(id).await? {
                return Ok(latency);
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    }

    /// Retire paths that used detached TCP streams without changing advertised UDP endpoints.
    /// An empty list rechecks path policy if individual stream IDs are unknown.
    #[cfg(feature = "moon-endpoints")]
    pub async fn retire_moon_streams(&self, sockets: Vec<i64>) -> Result<(), RuntimeError> {
        self.request(|reply| Command::RetireMoonStreams(sockets, reply))
            .await
    }

    /// Return the Moon definitions currently loaded by the core.
    pub async fn moons(&self) -> Result<Vec<Moon>, RuntimeError> {
        self.request(Command::Moons).await
    }

    /// Return the revision and trusted `(world, root)` IDs. Pass zero for the
    /// initial snapshot. When the revision is unchanged, the returned list is empty.
    #[cfg(feature = "moon-endpoints")]
    pub async fn moon_roots(&self, revision: u64) -> Result<(u64, Vec<(u64, u64)>), RuntimeError> {
        self.request(|reply| Command::MoonRoots(revision, reply))
            .await
    }

    /// Remove the Moon and its stored definition.
    pub async fn deorbit(&self, world: u64) -> Result<(), RuntimeError> {
        self.request(|reply| Command::Deorbit(world, reply)).await
    }

    /// Open this network's sole Ethernet frame port.
    /// The host can open it before joining and observe authorization through its configuration receiver.
    pub async fn frame_port(&self, network: u64) -> Result<FramePort, RuntimeError> {
        let channels = self
            .request(|reply| Command::OpenPort(network, reply))
            .await?;
        Ok(channels.bind(self.clone(), network))
    }

    /// Open an IP port for a caller-owned L3 device or userspace stack.
    pub async fn ip_port(&self, network: u64) -> Result<IpPort, RuntimeError> {
        Ok(IpPort::from_frame_port(self.frame_port(network).await?))
    }

    /// Open an IP port with host-owned neighbor addresses from its first packet.
    /// Pass an empty list until the host has installed its accepted addresses.
    pub async fn ip_port_with_local_addresses(
        &self,
        network: u64,
        addresses: Vec<AddressPrefix>,
    ) -> Result<IpPort, RuntimeError> {
        crate::ip::validate_local_addresses(&addresses).map_err(RuntimeError::Io)?;
        Ok(IpPort::with_initial_addresses(
            self.frame_port(network).await?,
            Some(addresses),
        ))
    }

    /// Update an application subscription independent of the current packet port.
    /// It lasts until this method unsubscribes or the node leaves the network.
    pub async fn multicast(
        &self,
        network: u64,
        mac: [u8; 6],
        adi: u32,
        subscribe: bool,
    ) -> Result<(), RuntimeError> {
        self.request(|reply| Command::Multicast(network, None, mac, adi, subscribe, reply))
            .await
    }

    pub(crate) async fn wait_tx_ready(
        &self,
        network: u64,
        token: &PortToken,
    ) -> Result<(), RuntimeError> {
        // notify_waiters wakes notifications created before retirement, even
        // before their first poll. Subscribe before reading the generation.
        let retired = token.retired.notified();
        if token.is_retired() {
            return Err(RuntimeError::PortClosed(network));
        }
        if !self.tx_gate.is_congested() {
            return Ok(());
        }
        tokio::select! {
            biased;
            () = retired => Err(RuntimeError::PortClosed(network)),
            () = self.wait_for_stop() => Err(RuntimeError::Closed),
            () = self.tx_gate.wait_ready() => Ok(()),
        }
    }

    async fn request<T>(&self, make: impl FnOnce(Reply<T>) -> Command) -> Result<T, RuntimeError> {
        let (reply, result) = oneshot::channel();
        self.commands
            .send(make(reply))
            .await
            .map_err(|_| RuntimeError::Closed)?;
        result.await.map_err(|_| RuntimeError::Closed)?
    }
}

struct RuntimeReady {
    queues: Arc<RuntimeQueueStats>,
    tx_gate: Arc<worker::TxGate>,
    id: NodeId,
    memberships: watch::Receiver<BTreeSet<u64>>,
}
