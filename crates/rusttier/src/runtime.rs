use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::{broadcast, mpsc, oneshot, watch};

use crate::{
    AddressPrefix, BondConfig, BondPolicy, Error, EthernetFrame, Host, IpPort, Moon, NetworkConfig,
    Node, NodeEvent, NodeId, NodeOptions, NodeStatus, OutgoingPacket, PathFamily, PeerInfo,
    PhysicalPathConfig, PortOperation, SocketInfo, StateStore, TopologyStatus, WirePacket,
    WireTransport,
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

    /// Publish current endpoints and retire closed socket IDs on the node owner thread.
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

    pub async fn leave(&self, network: u64) -> Result<(), RuntimeError> {
        self.request(|reply| Command::Leave(network, reply)).await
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
        let PortChannels {
            token,
            frames,
            configuration,
        } = self
            .request(|reply| Command::OpenPort(network, reply))
            .await?;
        Ok(FramePort {
            sender: FrameSender {
                node: self.clone(),
                network,
                token,
            },
            frames,
            configuration,
        })
    }

    /// Open an IP port for a caller-owned L3 device or userspace stack.
    pub async fn ip_port(&self, network: u64) -> Result<IpPort, RuntimeError> {
        Ok(IpPort::from_frame_port(self.frame_port(network).await?))
    }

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
    frames: mpsc::Receiver<OwnedFrame>,
    configuration: watch::Receiver<Option<NetworkConfig>>,
}

impl FramePort {
    pub fn configuration(&self) -> watch::Receiver<Option<NetworkConfig>> {
        self.configuration.clone()
    }

    pub async fn receive(&mut self) -> Option<OwnedFrame> {
        self.frames.recv().await
    }

    pub async fn send(&self, frame: OwnedFrame) -> Result<(), RuntimeError> {
        self.sender.send(frame).await
    }

    /// Create an independent send handle for this port's existing binding.
    pub fn sender(&self) -> FrameSender {
        self.sender.clone()
    }

    /// Update a subscription only while this port still owns the network binding.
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

/// A cloneable Ethernet frame sender tied to the lifetime of its frame port.
#[derive(Clone)]
pub struct FrameSender {
    node: NodeHandle,
    network: u64,
    token: Arc<()>,
}

impl FrameSender {
    pub async fn send(&self, frame: OwnedFrame) -> Result<(), RuntimeError> {
        self.node
            .request(|reply| Command::Frame(self.network, self.token.clone(), frame, reply))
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
    Orbit(u64, Option<u64>, Reply<()>),
    Deorbit(u64, Reply<()>),
    OpenPort(u64, Reply<PortChannels>),
    Multicast(u64, Option<Arc<()>>, [u8; 6], u32, bool, Reply<()>),
    Frame(u64, Arc<()>, OwnedFrame, Reply<()>),
}

struct PortChannels {
    token: Arc<()>,
    frames: mpsc::Receiver<OwnedFrame>,
    configuration: watch::Receiver<Option<NetworkConfig>>,
}

struct PortBinding {
    token: Arc<()>,
    frames: mpsc::Sender<OwnedFrame>,
    configuration: watch::Sender<Option<NetworkConfig>>,
}

type Ports = Rc<RefCell<HashMap<u64, PortBinding>>>;

struct RuntimeReady {
    id: NodeId,
    memberships: watch::Receiver<BTreeSet<u64>>,
}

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
            && let Ok(slot) = port.frames.try_reserve()
        {
            slot.send(OwnedFrame::from_borrowed(frame));
        }
    }

    fn configure_port(
        &mut self,
        operation: PortOperation,
        config: NetworkConfig,
    ) -> io::Result<()> {
        let mut ports = self.ports.borrow_mut();
        match operation {
            PortOperation::Up | PortOperation::Update => {
                if let Some(port) = ports.get(&config.id) {
                    update_configuration(port, Some(config));
                }
            }
            PortOperation::Down | PortOperation::Destroy => {
                if let Some(port) = ports.remove(&config.id) {
                    update_configuration(&port, None);
                }
            }
        }
        Ok(())
    }

    fn on_event(&mut self, event: NodeEvent) {
        let _ = self.events.send(RuntimeEvent::Node(event));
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
        result = drive(node, transport.as_ref(), requests, ports, memberships) => result,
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
) -> Result<(), RuntimeError> {
    let mut deadline = unix_ms()?;
    let mut buffer = vec![0; DATAGRAM_BUFFER];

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
                handle_command(request, &mut node, &ports, &memberships, &mut deadline)?;
            }
            packet = transport.receive(&mut buffer) => {
                let packet = packet?;
                let payload = buffer
                    .get(..packet.length)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad wire packet length"))?;
                node.receive_wire(unix_ms()?, packet.socket, packet.remote, payload, &mut deadline)?;
            }
            _ = tokio::time::sleep(delay) => {}
        }
    }
}

fn handle_command(
    request: Command,
    node: &mut Node<impl StateStore>,
    ports: &Ports,
    memberships: &watch::Sender<BTreeSet<u64>>,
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
                memberships.send_if_modified(|members| members.remove(&network));
            }
            let _ = reply.send(result.map_err(Into::into));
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
            let _ = reply.send(open_port(
                network,
                &mut ports.borrow_mut(),
                node.network(network),
            ));
        }
        Command::Multicast(network, token, mac, adi, subscribe, reply) => {
            let result = if token.is_some_and(|token| !port_owns_network(ports, network, &token)) {
                Err(RuntimeError::PortClosed(network))
            } else if subscribe {
                node.subscribe_multicast(network, mac, adi)
                    .map_err(Into::into)
            } else {
                node.unsubscribe_multicast(network, mac, adi)
                    .map_err(Into::into)
            };
            let _ = reply.send(result);
        }
        Command::Frame(network, token, frame, reply) => {
            let result = if port_owns_network(ports, network, &token) {
                node.send_frame(unix_ms()?, network, frame.as_borrowed(), deadline)
                    .map_err(Into::into)
            } else {
                Err(RuntimeError::PortClosed(network))
            };
            let _ = reply.send(result);
        }
    }
    if node.halted() {
        return Err(Error::Halted.into());
    }
    Ok(())
}

fn port_owns_network(ports: &Ports, network: u64, token: &Arc<()>) -> bool {
    ports
        .borrow()
        .get(&network)
        .is_some_and(|port| !port.frames.is_closed() && Arc::ptr_eq(token, &port.token))
}

fn open_port(
    network: u64,
    ports: &mut HashMap<u64, PortBinding>,
    config: Option<NetworkConfig>,
) -> Result<PortChannels, RuntimeError> {
    if ports
        .get(&network)
        .is_some_and(|port| !port.frames.is_closed())
    {
        return Err(RuntimeError::PortInUse(network));
    }
    let token = Arc::new(());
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
        token,
        frames,
        configuration,
    })
}

fn update_configuration(port: &PortBinding, next: Option<NetworkConfig>) {
    port.configuration.send_if_modified(|current| {
        if *current == next {
            return false;
        }
        *current = next;
        true
    });
}

fn unix_ms() -> io::Result<i64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_millis()
        .try_into()
        .map_err(io::Error::other)
}
