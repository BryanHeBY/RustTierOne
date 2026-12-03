use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::ffi::CStr;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::{Notify, broadcast, mpsc, oneshot, watch};

use crate::{
    AddressPrefix, BondConfig, BondPolicy, Error, EthernetFrame, Host, IpPort, Moon, NetworkConfig,
    NetworkStatus, Node, NodeEvent, NodeId, NodeOptions, NodeStatus, OutgoingPacket, PathFamily,
    PeerInfo, PhysicalPathConfig, PortOperation, RemoteTrace, SocketInfo, StateStore,
    TopologyStatus, UserMessage, WirePacket, WireTransport,
};

const COMMAND_CAPACITY: usize = 64;
const PACKET_CAPACITY: usize = 256;
const EVENT_CAPACITY: usize = 64;
const DATAGRAM_BUFFER: usize = 65_536;

#[derive(Debug)]
pub enum RuntimeError {
    Node(Error),
    Io(io::Error),
    Closed,
    PortInUse(u64),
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

#[derive(Clone, Debug)]
pub enum RuntimeEvent {
    Node(NodeEvent),
    /// A local diagnostic from a trace-enabled native core.
    Trace(String),
    /// Trace data received from a peer. Treat the bytes as untrusted input.
    RemoteTrace {
        origin: NodeId,
        payload: Vec<u8>,
    },
    /// An application message from another ZeroTier node.
    UserMessage {
        origin: NodeId,
        type_id: u64,
        payload: Vec<u8>,
    },
    TransmitFailed {
        remote: SocketAddr,
        kind: io::ErrorKind,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnedFrame {
    pub source: [u8; 6],
    pub destination: [u8; 6],
    pub ether_type: u16,
    pub vlan_id: u16,
    pub payload: Vec<u8>,
}

impl OwnedFrame {
    fn from_borrowed(frame: EthernetFrame<'_>) -> Self {
        Self {
            source: frame.source,
            destination: frame.destination,
            ether_type: frame.ether_type,
            vlan_id: frame.vlan_id,
            payload: frame.payload.to_vec(),
        }
    }

    fn as_borrowed(&self) -> EthernetFrame<'_> {
        EthernetFrame {
            source: self.source,
            destination: self.destination,
            ether_type: self.ether_type,
            vlan_id: self.vlan_id,
            payload: &self.payload,
        }
    }
}

/// The lifetime of one asynchronous ZeroTier node. Dropping the runtime
/// requests shutdown. Use shutdown to await destruction of the native node.
pub struct NodeRuntime {
    handle: NodeHandle,
    stop: oneshot::Sender<()>,
    done: oneshot::Receiver<Result<(), RuntimeError>>,
}

impl NodeRuntime {
    pub async fn start(
        store: impl StateStore + Send + 'static,
        transport: impl WireTransport,
        options: NodeOptions,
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
                        store, transport, options, requests, stopped, ready, events,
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
                memberships: ready.memberships,
                commands,
                events: Arc::new(event_receiver),
            },
            stop,
            done,
        })
    }

    pub fn handle(&self) -> NodeHandle {
        self.handle.clone()
    }

    pub async fn shutdown(self) -> Result<(), RuntimeError> {
        let _ = self.stop.send(());
        self.done.await.map_err(|_| RuntimeError::Closed)?
    }
}

#[derive(Clone)]
pub struct NodeHandle {
    id: NodeId,
    memberships: watch::Receiver<BTreeSet<u64>>,
    commands: mpsc::Sender<Command>,
    events: Arc<broadcast::Receiver<RuntimeEvent>>,
}

impl NodeHandle {
    pub fn id(&self) -> NodeId {
        self.id
    }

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

    pub async fn is_online(&self) -> Result<bool, RuntimeError> {
        self.request(Command::Online).await
    }

    pub async fn status(&self) -> Result<NodeStatus, RuntimeError> {
        self.request(Command::Status).await
    }

    pub async fn topology_status(&self) -> Result<TopologyStatus, RuntimeError> {
        self.request(Command::TopologyStatus).await
    }

    pub async fn set_local_endpoints(
        &self,
        endpoints: Vec<SocketAddr>,
    ) -> Result<(), RuntimeError> {
        self.update_wire_endpoints(endpoints, Vec::new()).await
    }

    /// Publish current endpoints and retire closed or disallowed paths on the node owner thread.
    /// Call this with the same endpoints when the host's path policy changes.
    pub async fn update_wire_endpoints(
        &self,
        endpoints: Vec<SocketAddr>,
        retired_sockets: Vec<i64>,
    ) -> Result<(), RuntimeError> {
        self.request(|reply| Command::LocalEndpoints(endpoints, retired_sockets, reply))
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

    pub async fn rotate_bond(&self, peer: u64) -> Result<bool, RuntimeError> {
        self.request(|reply| Command::RotateBond(peer, reply)).await
    }

    pub async fn set_bond_mtu(
        &self,
        mtu: u16,
        interface: String,
        remote: IpAddr,
    ) -> Result<bool, RuntimeError> {
        self.request(|reply| Command::BondMtu(mtu, interface, remote, reply))
            .await
    }

    pub async fn peers(&self) -> Result<Vec<PeerInfo>, RuntimeError> {
        self.request(Command::Peers).await
    }

    pub async fn join(&self, network: u64) -> Result<(), RuntimeError> {
        self.request(|reply| Command::Join(network, reply)).await
    }

    /// Leave the network and close its frame or IP port, including a port
    /// opened in advance of joining.
    pub async fn leave(&self, network: u64) -> Result<(), RuntimeError> {
        self.request(|reply| Command::Leave(network, reply)).await
    }

    /// Submit a best-effort application message. Subscribe with [`Self::events`] to receive
    /// [`RuntimeEvent::UserMessage`] events. See [`Node::send_user_message`] for send semantics.
    pub async fn send_user_message(
        &self,
        destination: u64,
        type_id: u64,
        payload: Vec<u8>,
    ) -> Result<(), RuntimeError> {
        self.request(|reply| Command::SendUserMessage(destination, type_id, payload, reply))
            .await
    }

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

    pub async fn network(&self, network: u64) -> Result<Option<NetworkConfig>, RuntimeError> {
        self.request(|reply| Command::Network(network, reply)).await
    }

    pub async fn networks(&self) -> Result<Vec<NetworkConfig>, RuntimeError> {
        self.request(Command::Networks).await
    }

    /// Save an approved `.moon` trust anchor for a subsequent call to [`Self::orbit`].
    /// Keep an existing definition for the ID, including authenticated updates.
    pub async fn install_moon(&self, world: u64, encoded: Vec<u8>) -> Result<(), RuntimeError> {
        self.request(|reply| Command::InstallMoon(world, encoded, reply))
            .await
    }

    pub async fn orbit(&self, world: u64, seed: Option<u64>) -> Result<(), RuntimeError> {
        self.request(|reply| Command::Orbit(world, seed, reply))
            .await
    }

    pub async fn moons(&self) -> Result<Vec<Moon>, RuntimeError> {
        self.request(Command::Moons).await
    }

    pub async fn deorbit(&self, world: u64) -> Result<(), RuntimeError> {
        self.request(|reply| Command::Deorbit(world, reply)).await
    }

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

    async fn request<T>(&self, make: impl FnOnce(Reply<T>) -> Command) -> Result<T, RuntimeError> {
        let (reply, result) = oneshot::channel();
        self.commands
            .send(make(reply))
            .await
            .map_err(|_| RuntimeError::Closed)?;
        result.await.map_err(|_| RuntimeError::Closed)?
    }
}

pub struct FramePort {
    sender: FrameSender,
    frames: FrameQueue,
    configuration: watch::Receiver<Option<NetworkConfig>>,
}

impl FramePort {
    pub fn configuration(&self) -> watch::Receiver<Option<NetworkConfig>> {
        self.configuration.clone()
    }

    /// Receive an Ethernet frame from the current authorized session.
    pub async fn receive(&mut self) -> Option<OwnedFrame> {
        self.receive_authorized().await.map(|packet| packet.payload)
    }

    /// Receive a frame whose authorization can be checked again after queuing
    /// it or waiting for a host device to become writable.
    pub async fn receive_guarded(&mut self) -> Option<ReceivedFrame> {
        let packet = self.receive_authorized().await?;
        Some(ReceivedFrame {
            frame: packet.payload,
            delivery: PacketDelivery::new(
                packet.authorization,
                &self.sender.token,
                &self.configuration,
            ),
        })
    }

    pub async fn send(&self, frame: OwnedFrame) -> Result<(), RuntimeError> {
        self.sender.send(frame).await
    }

    pub(crate) fn token(&self) -> Arc<PortToken> {
        self.sender.token.clone()
    }

    pub(crate) fn authorization(&self) -> Option<u64> {
        self.sender.token.authorization()
    }

    pub(crate) async fn receive_authorized(&mut self) -> Option<AuthorizedPacket<OwnedFrame>> {
        receive_authorized(&mut self.frames.receiver, &self.sender.token).await
    }

    pub(crate) async fn send_ip_frame(
        &self,
        frame: OwnedFrame,
        authorization: Option<u64>,
    ) -> Result<(), RuntimeError> {
        self.sender
            .send_authorized(frame, authorization, true)
            .await
    }

    /// Create an independent send handle for this port's existing binding.
    pub fn sender(&self) -> FrameSender {
        self.sender.clone()
    }

    /// Update a subscription owned by this port. Dropping it releases its
    /// subscriptions while preserving groups requested through [`NodeHandle::multicast`].
    pub async fn multicast(
        &self,
        mac: [u8; 6],
        adi: u32,
        subscribe: bool,
    ) -> Result<(), RuntimeError> {
        self.sender
            .node
            .request(|reply| {
                Command::Multicast(
                    self.sender.network,
                    Some(self.sender.token.clone()),
                    mac,
                    adi,
                    subscribe,
                    reply,
                )
            })
            .await
    }
}

/// An Ethernet frame tagged with the authorization that allowed its delivery.
pub struct ReceivedFrame {
    frame: OwnedFrame,
    delivery: PacketDelivery,
}

impl ReceivedFrame {
    pub fn frame(&self) -> &OwnedFrame {
        &self.frame
    }

    /// Check just before submitting the frame to a host device. A subsequent
    /// grant cannot make a frame valid again after its authorization expires.
    pub fn is_authorized(&self) -> bool {
        self.delivery.is_valid(None)
    }

    /// Wait for this frame to expire or its runtime port to close.
    pub async fn authorization_lost(&self) {
        self.delivery.invalidated(None).await;
    }
}

pub(crate) struct PacketDelivery {
    generation: u64,
    token: Arc<PortToken>,
    configuration: watch::Receiver<Option<NetworkConfig>>,
}

impl PacketDelivery {
    pub(crate) fn new(
        generation: u64,
        token: &Arc<PortToken>,
        configuration: &watch::Receiver<Option<NetworkConfig>>,
    ) -> Self {
        Self {
            generation,
            token: token.clone(),
            configuration: configuration.clone(),
        }
    }

    pub(crate) fn is_valid(&self, ip_length: Option<usize>) -> bool {
        self.configuration.has_changed().is_ok()
            && ip_length
                .is_none_or(|length| ip_mtu_allows(self.configuration.borrow().as_ref(), length))
            && self.token.authorization() == Some(self.generation)
    }

    pub(crate) async fn invalidated(&self, ip_length: Option<usize>) {
        let mut configuration = self.configuration.clone();
        tokio::select! {
            () = self.token.retired.notified() => {},
            () = async {
                while self.is_valid(ip_length) && configuration.changed().await.is_ok() {}
            } => {},
        }
    }
}

struct FrameQueue {
    receiver: mpsc::Receiver<AuthorizedPacket<OwnedFrame>>,
    token: Arc<PortToken>,
    retired_ports: Arc<Notify>,
}

impl Drop for FrameQueue {
    fn drop(&mut self) {
        self.receiver.close();
        self.token.retire();
        self.retired_ports.notify_one();
    }
}

/// A cloneable Ethernet frame sender tied to the lifetime of its frame port.
#[derive(Clone)]
pub struct FrameSender {
    node: NodeHandle,
    network: u64,
    token: Arc<PortToken>,
}

impl FrameSender {
    /// Send a frame while the network is authorized. A frame queued before a
    /// change to authorization is discarded if that authorization has expired.
    pub async fn send(&self, frame: OwnedFrame) -> Result<(), RuntimeError> {
        self.send_authorized(frame, self.token.authorization(), false)
            .await
    }

    async fn send_authorized(
        &self,
        frame: OwnedFrame,
        authorization: Option<u64>,
        limit_to_mtu: bool,
    ) -> Result<(), RuntimeError> {
        self.node
            .request(|reply| Command::Frame {
                network: self.network,
                token: self.token.clone(),
                authorization,
                frame,
                limit_to_mtu,
                reply,
            })
            .await
    }
}

type Reply<T> = oneshot::Sender<Result<T, RuntimeError>>;

enum Command {
    Online(Reply<bool>),
    Status(Reply<NodeStatus>),
    TopologyStatus(Reply<TopologyStatus>),
    LocalEndpoints(Vec<SocketAddr>, Vec<i64>, Reply<()>),
    BondingPolicy(BondPolicy, Reply<()>),
    ConfigureBonding(BondConfig, Reply<()>),
    RotateBond(u64, Reply<bool>),
    BondMtu(u16, String, IpAddr, Reply<bool>),
    Peers(Reply<Vec<PeerInfo>>),
    Join(u64, Reply<()>),
    Leave(u64, Reply<()>),
    SendUserMessage(u64, u64, Vec<u8>, Reply<()>),
    RequestConfiguration(u64, Reply<()>),
    ConfigureLocal(
        NodeOptions,
        Vec<(AddressPrefix, PhysicalPathConfig)>,
        Reply<()>,
    ),
    PhysicalPath(AddressPrefix, Option<PhysicalPathConfig>, Reply<()>),
    Network(u64, Reply<Option<NetworkConfig>>),
    Networks(Reply<Vec<NetworkConfig>>),
    Moons(Reply<Vec<Moon>>),
    InstallMoon(u64, Vec<u8>, Reply<()>),
    Orbit(u64, Option<u64>, Reply<()>),
    Deorbit(u64, Reply<()>),
    OpenPort(u64, Reply<PortChannels>),
    Multicast(u64, Option<Arc<PortToken>>, [u8; 6], u32, bool, Reply<()>),
    Frame {
        network: u64,
        token: Arc<PortToken>,
        authorization: Option<u64>,
        frame: OwnedFrame,
        limit_to_mtu: bool,
        reply: Reply<()>,
    },
}

pub(crate) struct PortToken {
    generation: AtomicU64,
    retired: Notify,
}

impl PortToken {
    // This even generation permanently retires the port without authorizing delivery.
    const RETIRED: u64 = u64::MAX - 1;

    fn new(authorized: bool) -> Self {
        Self {
            generation: AtomicU64::new(u64::from(authorized)),
            retired: Notify::new(),
        }
    }

    pub(crate) fn authorization(&self) -> Option<u64> {
        // Odd generations authorize delivery. A revoke and subsequent grant
        // advance the generation so frames queued before the revoke expire.
        let generation = self.generation.load(Ordering::Acquire);
        (generation & 1 != 0).then_some(generation)
    }

    fn advance_authorization(&self) {
        let generation = self.generation.load(Ordering::Relaxed);
        if generation != Self::RETIRED {
            // Only the runtime advances this value. A concurrent retirement
            // can win the exchange and must remain permanent.
            let _ = self.generation.compare_exchange(
                generation,
                generation + 1,
                Ordering::Release,
                Ordering::Relaxed,
            );
        }
    }

    pub(crate) fn retire(&self) {
        if self.generation.swap(Self::RETIRED, Ordering::AcqRel) != Self::RETIRED {
            self.retired.notify_waiters();
        }
    }
}

pub(crate) struct AuthorizedPacket<T> {
    pub(crate) authorization: u64,
    pub(crate) payload: T,
}

struct PortChannels {
    token: Arc<PortToken>,
    frames: FrameQueue,
    configuration: watch::Receiver<Option<NetworkConfig>>,
}

impl PortChannels {
    fn bind(self, node: NodeHandle, network: u64) -> FramePort {
        FramePort {
            sender: FrameSender {
                node,
                network,
                token: self.token,
            },
            frames: self.frames,
            configuration: self.configuration,
        }
    }
}

struct PortBinding {
    token: Arc<PortToken>,
    frames: mpsc::Sender<AuthorizedPacket<OwnedFrame>>,
    configuration: watch::Sender<Option<NetworkConfig>>,
}

impl PortBinding {
    fn is_owned_by(&self, token: &Arc<PortToken>) -> bool {
        !self.frames.is_closed() && Arc::ptr_eq(token, &self.token)
    }
}

type Ports = Rc<RefCell<HashMap<u64, PortBinding>>>;

struct RuntimeReady {
    id: NodeId,
    memberships: watch::Receiver<BTreeSet<u64>>,
}

type MulticastGroup = ([u8; 6], u32);

#[derive(Default)]
struct MulticastOwners {
    application: BTreeSet<MulticastGroup>,
    port: BTreeSet<MulticastGroup>,
}

impl MulticastOwners {
    fn owned_mut(&mut self, port_scoped: bool) -> &mut BTreeSet<MulticastGroup> {
        if port_scoped {
            &mut self.port
        } else {
            &mut self.application
        }
    }

    fn is_empty(&self) -> bool {
        self.application.is_empty() && self.port.is_empty()
    }
}

type MulticastOwnersByNetwork = HashMap<u64, MulticastOwners>;

struct RuntimeHost<T> {
    ports: Ports,
    outgoing: mpsc::Sender<OutgoingPacket>,
    events: broadcast::Sender<RuntimeEvent>,
    transport: Arc<T>,
}

impl<T: WireTransport> Host for RuntimeHost<T> {
    fn send_wire(&mut self, packet: WirePacket<'_>) -> io::Result<()> {
        let slot = self.outgoing.try_reserve().map_err(|error| match error {
            mpsc::error::TrySendError::Full(()) => io::ErrorKind::WouldBlock,
            mpsc::error::TrySendError::Closed(()) => io::ErrorKind::BrokenPipe,
        })?;
        slot.send(OutgoingPacket {
            socket: packet.socket,
            remote: packet.remote,
            ttl: packet.ttl,
            payload: packet.payload.to_vec(),
        });
        Ok(())
    }

    fn deliver_frame(&mut self, network: u64, frame: EthernetFrame<'_>) {
        if let Some(port) = self.ports.borrow().get(&network)
            && let Some(authorization) = port.token.authorization()
            && let Ok(slot) = port.frames.try_reserve()
        {
            slot.send(AuthorizedPacket {
                authorization,
                payload: OwnedFrame::from_borrowed(frame),
            });
        }
    }

    fn configure_port(
        &mut self,
        operation: PortOperation,
        config: NetworkConfig,
    ) -> io::Result<()> {
        match operation {
            PortOperation::Up | PortOperation::Update => {
                if let Some(port) = self.ports.borrow().get(&config.id) {
                    update_configuration(port, Some(config));
                }
            }
            PortOperation::Down | PortOperation::Destroy => {
                close_port(&self.ports, config.id);
            }
        }
        Ok(())
    }

    fn on_event(&mut self, event: NodeEvent) {
        let _ = self.events.send(RuntimeEvent::Node(event));
    }

    fn on_user_message(&mut self, message: UserMessage<'_>) {
        let _ = self.events.send(RuntimeEvent::UserMessage {
            origin: message.origin,
            type_id: message.type_id,
            payload: message.payload.to_vec(),
        });
    }

    fn on_trace(&mut self, message: &CStr) {
        let _ = self
            .events
            .send(RuntimeEvent::Trace(message.to_string_lossy().into_owned()));
    }

    fn on_remote_trace(&mut self, trace: RemoteTrace<'_>) {
        let _ = self.events.send(RuntimeEvent::RemoteTrace {
            origin: trace.origin,
            payload: trace.payload.to_vec(),
        });
    }

    fn allow_path(&mut self, peer: Option<NodeId>, socket: i64, remote: SocketAddr) -> bool {
        self.transport.allow_path(peer, socket, remote)
    }

    fn path_hint(&mut self, peer: NodeId, family: PathFamily) -> Option<SocketAddr> {
        self.transport.path_hint(peer, family)
    }

    fn socket_info(&mut self, socket: u64) -> Option<SocketInfo> {
        self.transport.socket_info(socket)
    }
}

async fn run(
    mut store: impl StateStore,
    transport: impl WireTransport,
    options: NodeOptions,
    requests: mpsc::Receiver<Command>,
    stopped: oneshot::Receiver<()>,
    ready: oneshot::Sender<RuntimeReady>,
    events: broadcast::Sender<RuntimeEvent>,
) -> Result<(), RuntimeError> {
    let ports = Ports::default();
    let transport = Arc::new(transport);
    let (outgoing, packets) = mpsc::channel(PACKET_CAPACITY);
    let host = RuntimeHost {
        ports: ports.clone(),
        outgoing,
        events: events.clone(),
        transport: transport.clone(),
    };
    let networks = store.remembered_networks()?;
    let moons = store.remembered_moons()?;
    let mut node = Node::with_host(store, host, options, unix_ms()?)?;
    for &network in &networks {
        node.join(network)?;
    }
    for moon in moons {
        node.orbit(moon, None)?;
    }
    let (memberships, current) = watch::channel(networks.into_iter().collect());
    let retired_ports = Arc::new(Notify::new());
    if ready
        .send(RuntimeReady {
            id: node.id(),
            memberships: current,
        })
        .is_err()
    {
        return Ok(());
    }
    tokio::select! {
        result = drive(node, transport.as_ref(), requests, ports, memberships, retired_ports) => result,
        () = send_packets(transport.as_ref(), packets, events) => Ok(()),
        _ = stopped => Ok(()),
    }
}

async fn send_packets(
    transport: &impl WireTransport,
    mut packets: mpsc::Receiver<OutgoingPacket>,
    events: broadcast::Sender<RuntimeEvent>,
) {
    while let Some(packet) = packets.recv().await {
        let remote = packet.remote;
        if let Err(error) = transport.send(packet).await {
            let _ = events.send(RuntimeEvent::TransmitFailed {
                remote,
                kind: error.kind(),
            });
        }
    }
}

async fn drive(
    mut node: Node<impl StateStore>,
    transport: &impl WireTransport,
    mut requests: mpsc::Receiver<Command>,
    ports: Ports,
    memberships: watch::Sender<BTreeSet<u64>>,
    retired_ports: Arc<Notify>,
) -> Result<(), RuntimeError> {
    let mut deadline = unix_ms()?;
    let mut buffer = vec![0; DATAGRAM_BUFFER];
    let mut multicast = MulticastOwnersByNetwork::new();

    loop {
        let now = unix_ms()?;
        if now >= deadline {
            deadline = node.background_tasks(now)?;
            // A controller can change status without a port config callback.
            for (&network, port) in ports.borrow().iter() {
                update_configuration(port, node.network(network));
            }
        }
        let delay = Duration::from_millis(deadline.saturating_sub(now).max(0) as u64);
        tokio::select! {
            request = requests.recv() => {
                let Some(request) = request else { return Ok(()) };
                handle_command(request, &mut node, &ports, &memberships, &mut multicast, &retired_ports, &mut deadline)?;
            }
            packet = transport.receive(&mut buffer) => {
                let packet = packet?;
                let payload = buffer
                    .get(..packet.length)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad wire packet length"))?;
                node.receive_wire(unix_ms()?, packet.socket, packet.remote, payload, &mut deadline)?;
            }
            _ = retired_ports.notified() => reap_closed_ports(&mut node, &ports, &mut multicast)?,
            _ = tokio::time::sleep(delay) => {}
        }
    }
}

fn handle_command(
    request: Command,
    node: &mut Node<impl StateStore>,
    ports: &Ports,
    memberships: &watch::Sender<BTreeSet<u64>>,
    multicast: &mut MulticastOwnersByNetwork,
    retired_ports: &Arc<Notify>,
    deadline: &mut i64,
) -> Result<(), RuntimeError> {
    match request {
        Command::Online(reply) => {
            let _ = reply.send(Ok(node.is_online()));
        }
        Command::Status(reply) => {
            let _ = reply.send(Ok(node.status()));
        }
        Command::TopologyStatus(reply) => {
            let _ = reply.send(node.topology_status().map_err(Into::into));
        }
        Command::LocalEndpoints(endpoints, retired, reply) => {
            let now = unix_ms()?;
            let result = node
                .set_local_endpoints(&endpoints)
                .and_then(|()| node.refresh_wire_paths(&retired, &endpoints, now));
            let _ = reply.send(result.map_err(Into::into));
        }
        Command::BondingPolicy(policy, reply) => {
            let _ = reply.send(node.set_bonding_policy(policy).map_err(Into::into));
        }
        Command::ConfigureBonding(config, reply) => {
            let _ = reply.send(node.configure_bonding(&config).map_err(Into::into));
        }
        Command::RotateBond(peer, reply) => {
            let _ = reply.send(node.rotate_bond(peer).map_err(Into::into));
        }
        Command::BondMtu(mtu, interface, remote, reply) => {
            let _ = reply.send(
                node.set_bond_mtu(mtu, &interface, remote)
                    .map_err(Into::into),
            );
        }
        Command::Peers(reply) => {
            let _ = reply.send(node.peers().map_err(Into::into));
        }
        Command::Join(network, reply) => {
            let result = node.join(network);
            if result.is_ok() {
                memberships.send_if_modified(|members| members.insert(network));
            }
            let _ = reply.send(result.map_err(Into::into));
        }
        Command::Leave(network, reply) => {
            let result = node.leave(network);
            if result.is_ok() {
                // There may be a host port even when the native node had no
                // membership and left without issuing a destroy callback.
                close_port(ports, network);
                memberships.send_if_modified(|members| members.remove(&network));
                multicast.remove(&network);
            }
            let _ = reply.send(result.map_err(Into::into));
        }
        Command::SendUserMessage(destination, type_id, payload, reply) => {
            let _ = reply.send(
                node.send_user_message(destination, type_id, &payload)
                    .map_err(Into::into),
            );
        }
        Command::Network(network, reply) => {
            let _ = reply.send(Ok(node.network(network)));
        }
        Command::RequestConfiguration(network, reply) => {
            let _ = reply.send(
                node.request_network_configuration(network)
                    .map_err(Into::into),
            );
        }
        Command::ConfigureLocal(options, paths, reply) => {
            let _ = reply.send(node.configure_local(options, &paths).map_err(Into::into));
        }
        Command::PhysicalPath(prefix, config, reply) => {
            let _ = reply.send(node.set_physical_path(prefix, config).map_err(Into::into));
        }
        Command::Networks(reply) => {
            let _ = reply.send(node.networks().map_err(Into::into));
        }
        Command::InstallMoon(world, encoded, reply) => {
            let _ = reply.send(node.install_moon(world, &encoded).map_err(Into::into));
        }
        Command::Orbit(world, seed, reply) => {
            let _ = reply.send(node.orbit(world, seed).map_err(Into::into));
        }
        Command::Moons(reply) => {
            let _ = reply.send(node.moons().map_err(Into::into));
        }
        Command::Deorbit(world, reply) => {
            let _ = reply.send(node.deorbit(world).map_err(Into::into));
        }
        Command::OpenPort(network, reply) => {
            reap_closed_ports(node, ports, multicast)?;
            let _ = reply.send(open_port(
                network,
                &mut ports.borrow_mut(),
                node.network(network),
                retired_ports.clone(),
            ));
        }
        Command::Multicast(network, token, mac, adi, subscribe, reply) => {
            let result = if token
                .as_ref()
                .is_some_and(|token| !port_owns_network(ports, network, token))
            {
                Err(RuntimeError::PortClosed(network))
            } else {
                update_multicast(
                    node,
                    multicast,
                    network,
                    token.is_some(),
                    (mac, adi),
                    subscribe,
                )
                .map_err(Into::into)
            };
            let _ = reply.send(result);
        }
        Command::Frame {
            network,
            token,
            authorization,
            frame,
            limit_to_mtu,
            reply,
        } => {
            let result = validate_frame_sender(
                ports,
                network,
                &token,
                authorization,
                limit_to_mtu.then_some(frame.payload.len()),
            )
            .and_then(|()| {
                node.send_frame(unix_ms()?, network, frame.as_borrowed(), deadline)
                    .map_err(Into::into)
            });
            let _ = reply.send(result);
        }
    }
    if node.halted() {
        return Err(Error::Halted.into());
    }
    Ok(())
}

fn update_multicast(
    node: &mut Node<impl StateStore>,
    multicast: &mut MulticastOwnersByNetwork,
    network: u64,
    port_scoped: bool,
    group @ (mac, adi): MulticastGroup,
    subscribe: bool,
) -> Result<(), Error> {
    let group_is_shared = multicast
        .get_mut(&network)
        .is_some_and(|groups| groups.owned_mut(!port_scoped).contains(&group));
    if !group_is_shared {
        if subscribe {
            node.subscribe_multicast(network, mac, adi)?;
        } else {
            node.unsubscribe_multicast(network, mac, adi)?;
        }
    }
    if subscribe {
        multicast
            .entry(network)
            .or_default()
            .owned_mut(port_scoped)
            .insert(group);
    } else if let Some(groups) = multicast.get_mut(&network) {
        groups.owned_mut(port_scoped).remove(&group);
        if groups.is_empty() {
            multicast.remove(&network);
        }
    }
    Ok(())
}

fn reap_closed_ports(
    node: &mut Node<impl StateStore>,
    ports: &Ports,
    multicast: &mut MulticastOwnersByNetwork,
) -> Result<(), Error> {
    let mut closed = Vec::new();
    ports.borrow_mut().retain(|&network, port| {
        let retired = port.frames.is_closed();
        if retired {
            closed.push(network);
        }
        !retired
    });
    for network in closed {
        if let Some(groups) = multicast.get_mut(&network) {
            for &(mac, adi) in groups.port.difference(&groups.application) {
                node.unsubscribe_multicast(network, mac, adi)?;
            }
            groups.port.clear();
            if groups.is_empty() {
                multicast.remove(&network);
            }
        }
    }
    Ok(())
}

pub(crate) async fn receive_authorized<T>(
    frames: &mut mpsc::Receiver<AuthorizedPacket<T>>,
    token: &PortToken,
) -> Option<AuthorizedPacket<T>> {
    while let Some(frame) = frames.recv().await {
        if token.authorization() == Some(frame.authorization) {
            return Some(frame);
        }
    }
    None
}

fn port_owns_network(ports: &Ports, network: u64, token: &Arc<PortToken>) -> bool {
    ports
        .borrow()
        .get(&network)
        .is_some_and(|port| port.is_owned_by(token))
}

fn validate_frame_sender(
    ports: &Ports,
    network: u64,
    token: &Arc<PortToken>,
    authorization: Option<u64>,
    ip_packet_length: Option<usize>,
) -> Result<(), RuntimeError> {
    let ports = ports.borrow();
    let Some(port) = ports.get(&network).filter(|port| port.is_owned_by(token)) else {
        return Err(RuntimeError::PortClosed(network));
    };
    if authorization.is_none() || token.authorization() != authorization {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "frame authorization is unavailable",
        )
        .into());
    }
    if let Some(length) = ip_packet_length
        && !ip_mtu_allows(port.configuration.borrow().as_ref(), length)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "packet exceeds the current IP MTU",
        )
        .into());
    }
    Ok(())
}

pub(crate) fn ip_mtu_allows(config: Option<&NetworkConfig>, length: usize) -> bool {
    config.is_some_and(|config| config.status == NetworkStatus::Ok && length <= config.mtu as usize)
}

fn is_authorized(config: Option<&NetworkConfig>) -> bool {
    config.is_some_and(|config| config.status == NetworkStatus::Ok)
}

fn open_port(
    network: u64,
    ports: &mut HashMap<u64, PortBinding>,
    config: Option<NetworkConfig>,
    retired_ports: Arc<Notify>,
) -> Result<PortChannels, RuntimeError> {
    // Closed ports are reaped before opening another, including their groups.
    if ports.contains_key(&network) {
        return Err(RuntimeError::PortInUse(network));
    }
    let token = Arc::new(PortToken::new(is_authorized(config.as_ref())));
    let (frames_tx, frames) = mpsc::channel(PACKET_CAPACITY);
    let (config_tx, configuration) = watch::channel(config);
    ports.insert(
        network,
        PortBinding {
            token: token.clone(),
            frames: frames_tx,
            configuration: config_tx,
        },
    );
    Ok(PortChannels {
        token: token.clone(),
        frames: FrameQueue {
            receiver: frames,
            token,
            retired_ports,
        },
        configuration,
    })
}

fn update_configuration(port: &PortBinding, next: Option<NetworkConfig>) {
    port.configuration.send_if_modified(|current| {
        if *current == next {
            return false;
        }
        if is_authorized(current.as_ref()) != is_authorized(next.as_ref()) {
            port.token.advance_authorization();
        }
        *current = next;
        true
    });
}

fn close_port(ports: &Ports, network: u64) {
    if let Some(port) = ports.borrow_mut().remove(&network) {
        update_configuration(&port, None);
    }
}

fn unix_ms() -> io::Result<i64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_millis()
        .try_into()
        .map_err(io::Error::other)
}

#[cfg(test)]
mod wire_tests;

#[cfg(test)]
mod tests {
    use std::future::pending;

    use super::*;
    use crate::{IncomingPacket, ManagedDns};

    struct NoWire;

    impl WireTransport for NoWire {
        async fn receive(&self, _: &mut [u8]) -> io::Result<IncomingPacket> {
            pending().await
        }

        async fn send(&self, _: OutgoingPacket) -> io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn imported_moon_preserves_cached_updates_and_can_be_retired_before_orbit() {
        use crate::{
            DirectoryStateStore, Identity, MoonRoot, WorldSigningKey, WorldType, moon_id,
            sign_world,
        };

        let directory = tempfile::tempdir().unwrap();
        let root = Identity::generate(None).unwrap();
        let world = root.address().as_u64();
        let roots = [MoonRoot {
            public_identity: root.public_string().unwrap(),
            stable_endpoints: vec!["192.0.2.9:9993".parse().unwrap()],
        }];
        let initial = WorldSigningKey::generate().unwrap();
        let next = WorldSigningKey::generate().unwrap();
        let original = sign_world(
            WorldType::Moon,
            world,
            1,
            &initial,
            next.public_key(),
            &roots,
        )
        .unwrap();
        let updated =
            sign_world(WorldType::Moon, world, 2, &next, next.public_key(), &roots).unwrap();
        let planet = sign_world(
            WorldType::Planet,
            world,
            2,
            &next,
            next.public_key(),
            &roots,
        )
        .unwrap();
        let mut trailing = original.clone();
        trailing.push(0);
        assert!(moon_id(&trailing).is_err());
        assert!(moon_id(&original[..original.len() - 1]).is_err());
        assert!(moon_id(&planet).is_err());
        assert_eq!(moon_id(&original).unwrap(), world);

        let runtime = NodeRuntime::start(
            DirectoryStateStore::open(directory.path()).unwrap(),
            NoWire,
            NodeOptions::default(),
        )
        .await
        .unwrap();
        let node = runtime.handle();
        assert!(
            node.install_moon(world ^ 1, original.clone())
                .await
                .is_err()
        );
        node.install_moon(world, updated.clone()).await.unwrap();
        node.install_moon(world, original.clone()).await.unwrap();
        let cache = directory
            .path()
            .join("moons.d")
            .join(format!("{world:016x}.moon"));
        assert_eq!(std::fs::read(&cache).unwrap(), updated);
        assert!(node.moons().await.unwrap().is_empty());
        node.orbit(world, None).await.unwrap();
        assert_eq!(node.moons().await.unwrap()[0].timestamp, 2);
        node.install_moon(world, original.clone()).await.unwrap();
        runtime.shutdown().await.unwrap();

        let runtime = NodeRuntime::start(
            DirectoryStateStore::open(directory.path()).unwrap(),
            NoWire,
            NodeOptions::default(),
        )
        .await
        .unwrap();
        let node = runtime.handle();
        assert_eq!(node.moons().await.unwrap()[0].timestamp, 2);
        node.deorbit(world).await.unwrap();
        node.install_moon(world, original).await.unwrap();
        assert!(cache.is_file());
        assert!(node.moons().await.unwrap().is_empty());
        node.deorbit(world).await.unwrap();
        assert!(!cache.exists());
        runtime.shutdown().await.unwrap();
    }

    fn network_config(network: u64) -> NetworkConfig {
        NetworkConfig {
            id: network,
            mac: [2, 0, 0, 0, 0, 1],
            name: String::new(),
            status: NetworkStatus::Ok,
            public: false,
            mtu: 1500,
            dhcp: false,
            bridge: false,
            broadcast_enabled: false,
            port_error: 0,
            revision: 1,
            assigned_addresses: Vec::new(),
            routes: Vec::new(),
            multicast_subscriptions: Vec::new(),
            dns: ManagedDns {
                domain: String::new(),
                servers: Vec::new(),
            },
            authentication_url: String::new(),
            sso: None,
        }
    }

    fn host() -> RuntimeHost<NoWire> {
        let (outgoing, _) = mpsc::channel(1);
        let (events, _) = broadcast::channel(1);
        RuntimeHost {
            ports: Rc::new(RefCell::new(HashMap::new())),
            outgoing,
            events,
            transport: Arc::new(NoWire),
        }
    }

    #[tokio::test]
    async fn frame_ports_discard_frames_when_authorization_changes() {
        let network = 0x123456789a000005;
        let config = network_config(network);
        let mut host = host();
        let mut port = open_port(
            network,
            &mut host.ports.borrow_mut(),
            None,
            Arc::new(Notify::new()),
        )
        .unwrap();
        let denied = |status| matches!(status, Err(RuntimeError::Io(error)) if error.kind() == io::ErrorKind::PermissionDenied);
        assert!(denied(validate_frame_sender(
            &host.ports,
            network,
            &port.token,
            None,
            None,
        )));

        host.configure_port(PortOperation::Up, config.clone())
            .unwrap();
        let old = port.token.authorization();
        assert!(validate_frame_sender(&host.ports, network, &port.token, old, None).is_ok());
        let mut updated = config.clone();
        updated.mtu = 1800;
        host.configure_port(PortOperation::Update, updated.clone())
            .unwrap();
        assert_eq!(port.token.authorization(), old);

        let frame = |payload| EthernetFrame {
            source: [2, 0, 0, 0, 0, 2],
            destination: config.mac,
            ether_type: 0x800,
            vlan_id: 0,
            payload,
        };
        host.deliver_frame(network, frame(b"before"));
        updated.status = NetworkStatus::AccessDenied;
        host.configure_port(PortOperation::Update, updated).unwrap();
        host.deliver_frame(network, frame(b"denied"));
        assert_eq!(port.frames.receiver.len(), 1);
        assert!(denied(validate_frame_sender(
            &host.ports,
            network,
            &port.token,
            old,
            None,
        )));

        host.configure_port(PortOperation::Update, config.clone())
            .unwrap();
        assert!(denied(validate_frame_sender(
            &host.ports,
            network,
            &port.token,
            old,
            None,
        )));
        assert!(
            validate_frame_sender(
                &host.ports,
                network,
                &port.token,
                port.token.authorization(),
                None,
            )
            .is_ok()
        );
        host.deliver_frame(network, frame(b"after"));
        let received = tokio::time::timeout(
            Duration::from_secs(1),
            receive_authorized(&mut port.frames.receiver, &port.token),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(received.payload.payload, b"after");

        host.deliver_frame(network, frame(b"before shutdown"));
        host.configure_port(PortOperation::Down, config).unwrap();
        assert!(
            receive_authorized(&mut port.frames.receiver, &port.token)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn guarded_frames_expire_even_if_authorization_is_restored_before_delivery() {
        let network = 0x123456789a000007;
        let config = network_config(network);
        let mut host = host();
        let channels = open_port(
            network,
            &mut host.ports.borrow_mut(),
            Some(config.clone()),
            Arc::new(Notify::new()),
        )
        .unwrap();
        let (_memberships, memberships) = watch::channel(BTreeSet::from([network]));
        let (commands, _requests) = mpsc::channel(1);
        let node = NodeHandle {
            id: NodeId(0x123456789a),
            memberships,
            commands,
            events: Arc::new(host.events.subscribe()),
        };
        let mut port = channels.bind(node.clone(), network);
        let mac = config.mac;
        let frame = |payload| EthernetFrame {
            source: [2, 0, 0, 0, 0, 2],
            destination: mac,
            ether_type: 0x800,
            vlan_id: 0,
            payload,
        };
        host.deliver_frame(network, frame(b"queued before revocation"));
        let before = port.receive_guarded().await.unwrap();
        let wait = before.authorization_lost();
        tokio::pin!(wait);
        tokio::select! {
            biased;
            () = &mut wait => panic!("active frame expired"),
            () = std::future::ready(()) => {}
        }
        let mut denied = config.clone();
        denied.status = NetworkStatus::AccessDenied;
        host.configure_port(PortOperation::Update, denied).unwrap();
        assert!(!before.is_authorized());
        host.configure_port(PortOperation::Update, config.clone())
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), &mut wait)
            .await
            .unwrap();
        assert!(!before.is_authorized());

        host.deliver_frame(network, frame(b"queued after grant"));
        let after = port.receive_guarded().await.unwrap();
        let mut updated = config;
        updated.mtu -= 100;
        host.configure_port(PortOperation::Update, updated.clone())
            .unwrap();
        assert!(after.is_authorized());
        assert_eq!(after.frame().payload, b"queued after grant");

        let waiting = after.authorization_lost();
        tokio::pin!(waiting);
        tokio::select! {
            biased;
            () = &mut waiting => panic!("active frame expired"),
            () = std::future::ready(()) => {}
        }
        drop(port);
        // The native owner has not had a chance to reap the closed host port.
        assert!(host.ports.borrow().contains_key(&network));
        assert!(!after.is_authorized());
        tokio::time::timeout(Duration::from_secs(1), &mut waiting)
            .await
            .unwrap();
        host.ports.borrow_mut().clear();
        let mut replacement = open_port(
            network,
            &mut host.ports.borrow_mut(),
            Some(updated),
            Arc::new(Notify::new()),
        )
        .unwrap()
        .bind(node, network);
        host.deliver_frame(network, frame(b"new port"));
        let current = replacement.receive_guarded().await.unwrap();
        assert!(current.is_authorized());
        assert!(!after.is_authorized());

        // Closing the runtime drops the configuration publisher.
        host.ports.borrow_mut().clear();
        assert!(!current.is_authorized());
        assert!(replacement.receive_guarded().await.is_none());
    }

    #[tokio::test]
    async fn ip_port_rechecks_packets_in_runtime_and_host_queues() {
        let network = 0x123456789a000006;
        let mut config = network_config(network);
        config.mtu = 1800;
        let mut host = host();
        let PortChannels {
            token,
            frames,
            configuration,
        } = open_port(
            network,
            &mut host.ports.borrow_mut(),
            Some(config.clone()),
            Arc::new(Notify::new()),
        )
        .unwrap();
        let (_, memberships) = watch::channel(BTreeSet::from([network]));
        let (_, events) = broadcast::channel(1);
        let (commands, mut requests) = mpsc::channel(COMMAND_CAPACITY);
        let responder = tokio::spawn(async move {
            while let Some(request) = requests.recv().await {
                let Command::Multicast(_, _, _, _, _, reply) = request else {
                    panic!("unexpected request from the IP port");
                };
                let _ = reply.send(Ok(()));
            }
        });
        let node = NodeHandle {
            id: NodeId(0x123456789a),
            memberships,
            commands,
            events: Arc::new(events),
        };
        let mut port = IpPort::from_frame_port(FramePort {
            sender: FrameSender {
                node,
                network,
                token: token.clone(),
            },
            frames,
            configuration,
        });
        let deliver = |host: &mut RuntimeHost<NoWire>, size: u16| {
            let mut packet = vec![0; usize::from(size)];
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&size.to_be_bytes());
            packet[12..20].copy_from_slice(&[192, 0, 2, 1, 192, 0, 2, 2]);
            host.deliver_frame(
                network,
                EthernetFrame {
                    source: [2, 0, 0, 0, 0, 2],
                    destination: config.mac,
                    ether_type: 0x0800,
                    vlan_id: 0,
                    payload: &packet,
                },
            );
        };
        deliver(&mut host, 1800);
        deliver(&mut host, 64);
        let (large, small) = tokio::time::timeout(Duration::from_secs(1), async {
            (
                port.receive_guarded().await.unwrap(),
                port.receive_guarded().await.unwrap(),
            )
        })
        .await
        .unwrap();
        assert_eq!(large.packet().len(), 1800);
        assert!(large.is_deliverable());
        let waiting = large.invalidated();
        tokio::pin!(waiting);
        tokio::select! {
            biased;
            () = &mut waiting => panic!("packet already invalid"),
            () = std::future::ready(()) => {}
        }

        deliver(&mut host, 1800);
        deliver(&mut host, 64);
        // These two frames have been decoded, while the caller has not read them.
        tokio::time::timeout(Duration::from_secs(1), async {
            while host.ports.borrow()[&network].frames.capacity() != PACKET_CAPACITY {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let authorization = token.authorization();
        assert!(
            validate_frame_sender(&host.ports, network, &token, authorization, Some(1800)).is_ok()
        );
        config.mtu = 1280;
        host.configure_port(PortOperation::Update, config.clone())
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), &mut waiting)
            .await
            .unwrap();
        assert!(!large.is_deliverable());
        assert!(small.is_deliverable());
        assert!(matches!(
            validate_frame_sender(&host.ports, network, &token, authorization, Some(1800)),
            Err(RuntimeError::Io(error)) if error.kind() == io::ErrorKind::InvalidData
        ));
        assert!(
            validate_frame_sender(&host.ports, network, &token, authorization, Some(64)).is_ok()
        );
        assert!(validate_frame_sender(&host.ports, network, &token, authorization, None).is_ok());
        let packet = tokio::time::timeout(Duration::from_secs(1), port.receive())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(packet.len(), 64);

        let mut denied = config.clone();
        denied.status = NetworkStatus::AccessDenied;
        host.configure_port(PortOperation::Update, denied).unwrap();
        host.configure_port(PortOperation::Update, config.clone())
            .unwrap();
        assert!(!small.is_deliverable());

        // Wait for the adapter to consume the new authorization before delivery.
        port.set_local_addresses(None).await.unwrap();
        deliver(&mut host, 64);
        let fresh = tokio::time::timeout(Duration::from_secs(1), port.receive_guarded())
            .await
            .unwrap()
            .unwrap();
        assert!(fresh.is_deliverable());
        // Dropping the IP port must invalidate the packet synchronously.
        // Its adapter still owns the frame receiver until it is polled again.
        drop(port);
        assert!(!host.ports.borrow()[&network].frames.is_closed());
        assert!(!fresh.is_deliverable());
        tokio::time::timeout(Duration::from_secs(1), fresh.invalidated())
            .await
            .unwrap();
        let mut denied = config.clone();
        denied.status = NetworkStatus::AccessDenied;
        host.configure_port(PortOperation::Update, denied).unwrap();
        host.configure_port(PortOperation::Update, config).unwrap();
        assert!(!fresh.is_deliverable());
        assert!(token.authorization().is_none());
        tokio::time::timeout(Duration::from_secs(1), responder)
            .await
            .unwrap()
            .unwrap();
    }
}
