//! Node owner loop, command dispatch, and native event and transport callbacks.
//!
//! Native calls run to completion on the owner thread. Inbound datagrams and
//! queued transmit futures are polled independently so a blocked send cannot
//! prevent membership changes or shutdown.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CStr;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::{Notify, broadcast, mpsc, oneshot, watch};

use crate::{
    AddressPrefix, BondConfig, BondPolicy, Error, EthernetFrame, Host, ManagedMoon, Moon,
    NetworkConfig, Node, NodeEvent, NodeId, NodeOptions, NodeStatus, OutgoingPacket, PathFamily,
    PeerInfo, PhysicalPathConfig, PortOperation, RemoteTrace, SocketInfo, StateStore,
    TopologyStatus, UserMessage, WirePacket, WireTransport,
};

use super::multicast::MulticastSubscriptions;
use super::port::{PortChannels, PortRegistry, PortToken};
use super::{OwnedFrame, RuntimeError, RuntimeEvent, RuntimeReady};

const DATAGRAM_BUFFER: usize = 65_536;
const OUTGOING_PACKET_CAPACITY: usize = 256;
const TX_HIGH_WATER: usize = 192;
const TX_LOW_WATER: usize = 128;
const MTU_HINT_CAPACITY: usize = 32;

/// Coordinates host frame backpressure with the decoupled egress queue.
#[derive(Default)]
pub(super) struct TxGate {
    queued: AtomicUsize,
    notify: Notify,
}

impl TxGate {
    pub(super) fn add(&self, count: usize) {
        if count > 0 {
            self.queued.fetch_add(count, Ordering::Release);
        }
    }

    pub(super) fn remove(&self, count: usize) {
        if count == 0 {
            return;
        }
        let prev = self.queued.fetch_sub(count, Ordering::AcqRel);
        let next = prev.saturating_sub(count);
        if (prev >= TX_HIGH_WATER && next < TX_HIGH_WATER)
            || (prev > TX_LOW_WATER && next <= TX_LOW_WATER)
            || next == 0
        {
            self.notify.notify_waiters();
        }
    }

    pub(super) fn is_congested(&self) -> bool {
        self.queued.load(Ordering::Acquire) >= TX_HIGH_WATER
    }

    pub(super) async fn wait_ready(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !self.is_congested() {
                return;
            }
            notified.await;
        }
    }
}

type MtuHint = (i64, SocketAddr, usize);

// Constants.hpp caps a native packet at seven fragments per path.
const MAX_PACKET_FRAGMENTS: usize = 7;

// Allow a 32-datagram ordinary burst even when the last bulk message expands
// to seven datagrams on one path. This is an admission threshold: fan-out,
// retries and control messages can still consume slots. An idle queue still
// fits a full 128-message unfragmented burst. Stream queues budget separately.
#[cfg(feature = "peer-speed-test")]
const ORDINARY_RESERVE: usize = 32 + MAX_PACKET_FRAGMENTS - 1;

#[cfg(feature = "peer-speed-test")]
const SPEED_CONTROL_RESERVE: usize = 8;
#[cfg(feature = "peer-speed-test")]
const SPEED_INCOMING_CAPACITY: usize = 64 + SPEED_CONTROL_RESERVE;

#[cfg(feature = "peer-speed-test")]
fn queue_speed_message<T>(
    queue: &mpsc::Sender<T>,
    payload: &[u8],
    wrap: impl FnOnce(Vec<u8>) -> T,
) {
    use crate::peer_speed_test::MAX_MESSAGE;

    // Only the two fixed-size data frames reach MAX_MESSAGE in this protocol.
    // Keep one FIFO: a separate priority queue could process Done before data
    // already admitted to the receiver. Reserve capacity without copying drops.
    if payload.len() > MAX_MESSAGE
        || (payload.len() == MAX_MESSAGE && queue.capacity() <= SPEED_CONTROL_RESERVE)
    {
        return;
    }
    if let Ok(slot) = queue.try_reserve() {
        slot.send(wrap(payload.to_vec()));
    }
}

pub(super) type Reply<T> = oneshot::Sender<Result<T, RuntimeError>>;

pub(super) enum Command {
    Online(Reply<bool>),
    Status(Reply<NodeStatus>),
    TopologyStatus(Reply<TopologyStatus>),
    LocalEndpoints {
        endpoints: Vec<SocketAddr>,
        retired: Vec<i64>,
        require_all: bool,
        reply: Reply<()>,
    },
    BondingPolicy(BondPolicy, Reply<()>),
    ConfigureBonding(BondConfig, Reply<()>),
    RotateBond(u64, Reply<bool>),
    BondMtu(u16, String, IpAddr, Reply<bool>),
    Peers(Reply<Vec<PeerInfo>>),
    Peer(u64, Reply<Option<PeerInfo>>),
    PeerNetworkIps(Vec<u64>, Reply<BTreeMap<u64, Vec<crate::PeerNetworkIp>>>),
    RequestPeerNetworkCredentials(u64, u64, Reply<bool>),
    #[cfg(feature = "hosted-sdk")]
    HostedPeerIpv4 {
        member: u64,
        network: u64,
        revision: u64,
        reply: std::sync::mpsc::SyncSender<Option<std::net::Ipv4Addr>>,
    },
    #[cfg(feature = "hosted-service-ports")]
    ServiceReply(crate::hosted_service_ports::ServiceReply),
    #[cfg(feature = "peer-speed-test")]
    PeerSpeedTestNetworks(Vec<u64>, Reply<BTreeMap<u64, Vec<u64>>>),
    #[cfg(feature = "peer-speed-test")]
    StartPeerMeasurement {
        peer_id: u64,
        network_id: u64,
        options: crate::PeerSpeedTestOptions,
        mode: crate::PeerMeasurementMode,
        observer: crate::PeerMeasurementObserver,
        reply: crate::peer_speed_test::MeasurementReply,
    },
    #[cfg(feature = "peer-speed-test")]
    StartPeerSpeedTest {
        peer_id: u64,
        network_id: u64,
        options: crate::PeerSpeedTestOptions,
        progress: crate::peer_speed_test::ProgressSender,
        reply: crate::peer_speed_test::PeerReply,
    },
    #[cfg(feature = "peer-speed-test")]
    CheckPeerSpeedTestSupport {
        peer_id: u64,
        network_id: u64,
        reply: crate::peer_speed_test::SupportReply,
    },
    #[cfg(all(feature = "moon-endpoints", feature = "peer-speed-test"))]
    StartMoonMeasurement {
        endpoint: crate::ResolvedMoonEndpoint,
        network_id: u64,
        options: crate::PeerSpeedTestOptions,
        mode: crate::PeerMeasurementMode,
        observer: crate::PeerMeasurementObserver,
        #[cfg(test)]
        attempt: Option<crate::peer_speed_test::OpeningAttempt>,
        reply: crate::peer_speed_test::MoonMeasurementReply,
    },
    #[cfg(all(feature = "moon-endpoints", feature = "peer-speed-test"))]
    StartMoonSpeedTest {
        endpoint: crate::ResolvedMoonEndpoint,
        network_id: u64,
        options: crate::PeerSpeedTestOptions,
        progress: crate::peer_speed_test::ProgressSender,
        reply: crate::peer_speed_test::MoonReply,
    },
    #[cfg(feature = "peer-speed-test")]
    SetPeerSpeedTestResponder(bool, Reply<()>),
    #[cfg(feature = "peer-display-names")]
    ConfigurePeerDisplayNames(crate::PeerDisplayNameConfig, Reply<()>),
    #[cfg(feature = "peer-display-names")]
    PeerNameSettings(Reply<crate::PeerDisplayNameConfig>),
    #[cfg(feature = "peer-display-names")]
    SetDisplayName(Option<String>, Reply<()>),
    #[cfg(feature = "peer-display-names")]
    SetPeerAlias(u64, Option<String>, Reply<()>),
    #[cfg(feature = "peer-display-names")]
    PeerDisplayNames(
        Vec<NodeId>,
        Reply<std::collections::BTreeMap<u64, crate::DisplayedPeerName>>,
    ),
    Join(u64, Reply<()>),
    Leave(u64, Reply<()>),
    SetNetworkEnabled(u64, bool, Reply<()>),
    NetworkMemberships(Reply<Vec<crate::NetworkMembership>>),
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
    ManagedMoons(Reply<Vec<ManagedMoon>>),
    ReloadMoon(u64, Reply<()>),
    RefreshMoons(Reply<()>),
    #[cfg(feature = "moon-endpoints")]
    MoonRoots(u64, Reply<(u64, Vec<(u64, u64)>)>),
    InstallMoon(u64, Vec<u8>, Reply<()>),
    Orbit {
        world: u64,
        seed: Option<u64>,
        name: Option<String>,
        encoded: Option<Vec<u8>>,
        reply: Reply<()>,
    },
    #[cfg(feature = "moon-endpoints")]
    ReplaceMoonEndpoints(Vec<crate::ResolvedMoonEndpoint>, Reply<()>),
    #[cfg(feature = "moon-endpoints")]
    ProbeMoonEndpoint(crate::ResolvedMoonEndpoint, Reply<()>),
    #[cfg(feature = "moon-endpoints")]
    StartMoonDiagnostic(crate::ResolvedMoonEndpoint, Reply<Option<u64>>),
    #[cfg(feature = "moon-endpoints")]
    MoonDiagnosticLatency(u64, Reply<Option<u64>>),
    #[cfg(feature = "moon-endpoints")]
    RetireMoonStreams(Vec<i64>, Reply<()>),
    Deorbit(u64, Reply<()>),
    OpenPort(u64, Reply<PortChannels>),
    Multicast(u64, Option<Arc<PortToken>>, [u8; 6], u32, bool, Reply<()>),
    Frame {
        network: u64,
        token: Arc<PortToken>,
        authorization: Option<u64>,
        frame: OwnedFrame,
        limit_to_mtu: bool,
        mtu_budget: Option<super::port::IpMtu>,
        reply: Option<Reply<()>>,
    },
}

#[derive(Default)]
struct RuntimeState {
    multicast: MulticastSubscriptions,
    #[cfg(feature = "peer-display-names")]
    names: crate::peer_display_names::PeerNames,
    #[cfg(feature = "peer-speed-test")]
    speed: crate::peer_speed_test::Engine,
}

#[cfg(any(feature = "peer-display-names", feature = "peer-speed-test"))]
type PrivateMessage = (NodeId, Vec<u8>);

#[cfg(feature = "peer-speed-test")]
enum SpeedMessage {
    Peer(PrivateMessage),
    #[cfg(feature = "moon-endpoints")]
    Direct(crate::DirectUserMessagePath, Vec<u8>),
}

struct PrivateMessages {
    #[cfg(feature = "peer-display-names")]
    names: mpsc::Receiver<PrivateMessage>,
    #[cfg(feature = "peer-speed-test")]
    speed: mpsc::Receiver<SpeedMessage>,
    #[cfg(feature = "peer-speed-test")]
    speed_respondent: bool,
}

enum WireEgress {
    Ordinary,
    Direct,
    #[cfg(feature = "hosted-service-ports")]
    Service(Arc<crate::ServiceReplyAuthority>),
}

type QueuedPacket = (OutgoingPacket, WireEgress, u8);

struct RuntimeHost<T> {
    ports: PortRegistry,
    outgoing: mpsc::Sender<QueuedPacket>,
    tx_gate: Arc<TxGate>,
    events: broadcast::Sender<RuntimeEvent>,
    transport: Arc<T>,
    #[cfg(feature = "hosted-sdk")]
    owned_ingress: Option<Arc<super::owned_ingress::OwnedIpInbox>>,
    #[cfg(feature = "peer-display-names")]
    names: mpsc::Sender<PrivateMessage>,
    #[cfg(feature = "peer-speed-test")]
    speed: mpsc::Sender<SpeedMessage>,
}

fn owned_packet(packet: WirePacket<'_>) -> OutgoingPacket {
    OutgoingPacket {
        socket: packet.socket,
        remote: packet.remote,
        ttl: packet.ttl,
        payload: packet.payload.to_vec(),
    }
}

// Switch::_sendViaPaths emits all heads, then the corresponding continuations.
// A successful head alone wastes a wire slot and cannot be reassembled. Stage
// only locally submitted fragments, bounded by ZT_MAX_PEER_NETWORK_PATHS and
// ZT_MAX_PACKET_FRAGMENTS. Never hold a relay packet waiting for a later call.
#[derive(Default)]
pub(super) struct LocalFragments {
    active: bool,
    groups: Vec<FragmentGroup>,
}

struct FragmentGroup {
    head: OutgoingPacket,
    // The common two-piece split needs no additional staging allocation.
    middle: Vec<OutgoingPacket>,
}

type QueueError = mpsc::error::TrySendError<()>;

impl LocalFragments {
    fn finish(&mut self, stats: &super::RuntimeQueueStats) {
        self.active = false;
        if !self.groups.is_empty() {
            // An interrupted fan-out (e.g. revoked authorization) must not
            // leave a head for a different frame or generation to complete.
            stats
                .fragment_rejections
                .fetch_add(self.groups.len() as u64, Ordering::Relaxed);
            self.groups.clear();
        }
    }

    fn enqueue(
        &mut self,
        packet: WirePacket<'_>,
        queue: &mpsc::Sender<QueuedPacket>,
        tx_gate: &TxGate,
    ) -> Option<Result<(), QueueError>> {
        // Packet.hpp: the first 13 bytes are packet ID + destination. At
        // offset 13, 0xff is reserved for a continuation. Head flags are at
        // offset 18, and the continuation carries total/index in byte 14.
        let data = packet.payload;
        if !self.active || data.len() < 16 {
            return None;
        }
        if data[13] != 0xff {
            if data.len() < 28 || data[18] & 0x40 == 0 {
                return None;
            }
            // A cheap rejection before copying. Only the final reservation
            // decides admission, since a different path may finish first.
            if queue.is_closed() {
                return Some(Err(QueueError::Closed(())));
            }
            if self.groups.len() >= 64 || queue.capacity() < 2 {
                return Some(Err(QueueError::Full(())));
            }
            self.groups.push(FragmentGroup {
                head: owned_packet(packet),
                middle: Vec::new(),
            });
            return Some(Ok(()));
        }

        let total = usize::from(data[14] >> 4);
        let index = usize::from(data[14] & 0xf);
        let Some(position) = self.groups.iter().position(|group| {
            let head = &group.head;
            head.socket == packet.socket
                && head.remote == packet.remote
                && head.payload[..13] == data[..13]
                && group.middle.len() + 1 == index
        }) else {
            // No locally staged head. Do not capture forwarded fragments.
            return None;
        };
        if !(2..=MAX_PACKET_FRAGMENTS).contains(&total) || index >= total {
            self.groups.swap_remove(position);
            return Some(Err(QueueError::Full(())));
        }
        if index + 1 < total {
            self.groups[position].middle.push(owned_packet(packet));
            return Some(Ok(()));
        }

        let group = self.groups.swap_remove(position);
        // No await or native call between the reservation and publication.
        // This guarantees local queue admission, not transport delivery.
        Some(queue.try_reserve_many(total).map(|slots| {
            tx_gate.add(total);
            let parts = std::iter::once(group.head)
                .chain(group.middle)
                .chain(std::iter::once(owned_packet(packet)));
            for (index, (slot, part)) in slots.zip(parts).enumerate() {
                let group_size = if index == 0 { total as u8 } else { 0 };
                slot.send((part, WireEgress::Ordinary, group_size));
            }
        }))
    }
}

impl<T> RuntimeHost<T> {
    fn queue_wire(&self, packet: WirePacket<'_>, egress: WireEgress) -> io::Result<()> {
        let stats = &self.ports.queues;
        let grouped = matches!(egress, WireEgress::Ordinary)
            .then(|| {
                self.ports
                    .fragments
                    .borrow_mut()
                    .enqueue(packet, &self.outgoing, &self.tx_gate)
            })
            .flatten();
        let result = match grouped {
            Some(result) => {
                if result.is_err() {
                    stats.fragment_rejections.fetch_add(1, Ordering::Relaxed);
                }
                result
            }
            None => self.outgoing.try_reserve().map(|slot| {
                self.tx_gate.add(1);
                slot.send((owned_packet(packet), egress, 1));
            }),
        };
        result.map_err(|error| match error {
            QueueError::Full(()) => {
                stats.tx_full.fetch_add(1, Ordering::Relaxed);
                io::ErrorKind::WouldBlock.into()
            }
            QueueError::Closed(()) => {
                stats.tx_closed.fetch_add(1, Ordering::Relaxed);
                io::ErrorKind::BrokenPipe.into()
            }
        })
    }
}

impl<T: WireTransport> Host for RuntimeHost<T> {
    fn send_wire(&mut self, packet: WirePacket<'_>) -> io::Result<()> {
        #[cfg(feature = "hosted-service-ports")]
        if let Some(authority) = crate::hosted_service_ports::direct_egress() {
            return self.queue_wire(packet, WireEgress::Service(authority));
        }
        self.queue_wire(packet, WireEgress::Ordinary)
    }

    #[cfg(feature = "peer-speed-test")]
    fn speed_test_egress_ready(&self) -> bool {
        self.outgoing.capacity() > ORDINARY_RESERVE
    }

    fn send_direct_wire(&mut self, packet: WirePacket<'_>) -> io::Result<()> {
        self.transport
            .try_enqueue_direct(packet)
            .unwrap_or_else(|| self.queue_wire(packet, WireEgress::Direct))
    }

    fn deliver_frame(&mut self, network: u64, frame: EthernetFrame<'_>) {
        #[cfg(feature = "hosted-sdk")]
        if self
            .owned_ingress
            .as_ref()
            .is_some_and(|inbox| inbox.claims_frame(network, &frame))
        {
            return;
        }
        self.ports.deliver_frame(network, frame);
    }

    #[cfg(feature = "hosted-sdk")]
    fn deliver_owned_ip(&mut self, frame: crate::OwnedIpFrame) -> bool {
        self.owned_ingress
            .as_ref()
            .is_some_and(|inbox| inbox.deliver(frame))
    }

    fn configure_port(
        &mut self,
        operation: PortOperation,
        config: NetworkConfig,
    ) -> io::Result<()> {
        match operation {
            PortOperation::Up | PortOperation::Update => self.ports.update(config),
            PortOperation::Down | PortOperation::Destroy => self.ports.close(config.id),
        }
        Ok(())
    }

    fn on_event(&mut self, event: NodeEvent) {
        let _ = self.events.send(RuntimeEvent::Node(event));
    }

    fn on_user_message(&mut self, message: UserMessage<'_>) {
        #[cfg(feature = "peer-display-names")]
        if message.type_id == crate::peer_display_names::TYPE_ID {
            if message.payload.len() <= crate::peer_display_names::MAX_MESSAGE {
                let _ = self
                    .names
                    .try_send((message.origin, message.payload.to_vec()));
            }
            return;
        }
        #[cfg(feature = "peer-speed-test")]
        if message.type_id == crate::peer_speed_test::TYPE_ID {
            queue_speed_message(&self.speed, message.payload, |payload| {
                SpeedMessage::Peer((message.origin, payload))
            });
            return;
        }
        let _ = self.events.send(RuntimeEvent::UserMessage {
            origin: message.origin,
            type_id: message.type_id,
            payload: message.payload.to_vec(),
        });
    }

    #[cfg(all(feature = "moon-endpoints", feature = "peer-speed-test"))]
    fn on_direct_user_message(&mut self, message: crate::DirectUserMessage<'_>) {
        queue_speed_message(&self.speed, message.payload, |payload| {
            SpeedMessage::Direct(message.path, payload)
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

#[cfg(feature = "hosted-sdk")]
struct CloseOwnedInbox(Option<Arc<super::owned_ingress::OwnedIpInbox>>);

#[cfg(feature = "hosted-sdk")]
impl Drop for CloseOwnedInbox {
    fn drop(&mut self) {
        if let Some(inbox) = self.0.take() {
            inbox.close();
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run(
    mut store: impl StateStore,
    transport: impl WireTransport,
    options: NodeOptions,
    requests: mpsc::Receiver<Command>,
    stopped: oneshot::Receiver<()>,
    ready: oneshot::Sender<RuntimeReady>,
    events: broadcast::Sender<RuntimeEvent>,
    #[cfg(feature = "hosted-sdk")] owned_ingress: Option<Arc<super::owned_ingress::OwnedIpInbox>>,
) -> Result<(), RuntimeError> {
    #[cfg(feature = "hosted-sdk")]
    let _close_owned = CloseOwnedInbox(owned_ingress.clone());
    let ports = PortRegistry::default();
    let transport = Arc::new(transport);
    let (outgoing, packets) = mpsc::channel(OUTGOING_PACKET_CAPACITY);
    let tx_gate = Arc::new(TxGate::default());
    let (mtu_hint_tx, mtu_hints) = mpsc::channel(MTU_HINT_CAPACITY);
    #[cfg(feature = "peer-display-names")]
    let (names, name_messages) = mpsc::channel(64);
    #[cfg(feature = "peer-speed-test")]
    let (speed, speed_messages) = mpsc::channel(SPEED_INCOMING_CAPACITY);
    let host = RuntimeHost {
        ports: ports.clone(),
        outgoing,
        tx_gate: tx_gate.clone(),
        events: events.clone(),
        transport: transport.clone(),
        #[cfg(feature = "hosted-sdk")]
        owned_ingress: owned_ingress.clone(),
        #[cfg(feature = "peer-display-names")]
        names,
        #[cfg(feature = "peer-speed-test")]
        speed,
    };
    let networks = store.remembered_networks()?;
    let moons = store.remembered_moons()?;
    let mut node = Node::with_host(store, host, options, unix_ms()?)?;
    #[cfg(feature = "hosted-sdk")]
    if owned_ingress.is_some() {
        node.enable_owned_ip_ingress()?;
    }
    node.load_paused_networks()?;
    let mut joined = BTreeSet::new();
    for network in networks {
        if node.restore_network(network)? {
            joined.insert(network);
        }
    }
    for moon in moons {
        node.orbit(moon, None)?;
    }
    node.restore_moon_orbits()?;
    let (memberships, current) = watch::channel(joined);
    let retired_ports = Arc::new(Notify::new());
    let queues = ports.queues.clone();
    if ready
        .send(RuntimeReady {
            id: node.id(),
            queues: queues.clone(),
            tx_gate: tx_gate.clone(),
            memberships: current,
        })
        .is_err()
    {
        return Ok(());
    }
    // Decouple transport writes from drive()'s tokio::select! task so a saturated
    // TX command loop exhausting Tokio's cooperative budget cannot starve egress.
    let transport_tx = transport.clone();
    let sender = tokio::spawn(async move {
        send_packets(
            transport_tx.as_ref(),
            packets,
            tx_gate,
            mtu_hint_tx,
            events,
            queues,
        )
        .await;
    });
    let result = tokio::select! {
        result = drive(
            node,
            transport.as_ref(),
            requests,
            mtu_hints,
            ports,
            memberships,
            retired_ports,
            #[cfg(feature = "hosted-sdk")]
            owned_ingress,
            PrivateMessages {
                #[cfg(feature = "peer-display-names")]
                names: name_messages,
                #[cfg(feature = "peer-speed-test")]
                speed: speed_messages,
                #[cfg(feature = "peer-speed-test")]
                speed_respondent: options.peer_speed_test_responder,
            },
        ) => result,
        _ = stopped => Ok(()),
    };
    sender.abort();
    result
}

async fn send_packets(
    transport: &impl WireTransport,
    mut packets: mpsc::Receiver<QueuedPacket>,
    tx_gate: Arc<TxGate>,
    mtu_hints: mpsc::Sender<MtuHint>,
    events: broadcast::Sender<RuntimeEvent>,
    queues: Arc<super::RuntimeQueueStats>,
) {
    while let Some((packet, egress, group_size)) = packets.recv().await {
        let remote = packet.remote;
        let socket = packet.socket;
        let mut max_len = packet.payload.len();
        let (count, result) = if group_size > 1 && matches!(egress, WireEgress::Ordinary) {
            let mut group = Vec::with_capacity(usize::from(group_size));
            group.push(packet);
            while group.len() < usize::from(group_size) {
                let Some((next, _, _)) = packets.recv().await else {
                    break;
                };
                max_len = max_len.max(next.payload.len());
                group.push(next);
            }
            let count = group.len();
            (count, transport.send_group(group).await)
        } else {
            let result = match egress {
                WireEgress::Ordinary => transport.send(packet).await,
                WireEgress::Direct => transport.send_direct(packet).await,
                #[cfg(feature = "hosted-service-ports")]
                WireEgress::Service(authority) => transport.send_service(packet, authority).await,
            };
            (1, result)
        };
        tx_gate.remove(count);
        if let Err(error) = result {
            #[cfg(unix)]
            if error.raw_os_error() == Some(libc::EMSGSIZE) {
                let _ = mtu_hints.try_send((socket, remote, max_len));
            }
            #[cfg(not(unix))]
            let _ = (&mtu_hints, socket, max_len);
            queues.transmit_errors.fetch_add(1, Ordering::Relaxed);
            let _ = events.send(RuntimeEvent::TransmitFailed {
                remote,
                kind: error.kind(),
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn drive(
    mut node: Node<impl StateStore>,
    transport: &impl WireTransport,
    mut requests: mpsc::Receiver<Command>,
    mut mtu_hints: mpsc::Receiver<MtuHint>,
    ports: PortRegistry,
    memberships: watch::Sender<BTreeSet<u64>>,
    retired_ports: Arc<Notify>,
    #[cfg(feature = "hosted-sdk")] owned_ingress: Option<Arc<super::owned_ingress::OwnedIpInbox>>,
    private: PrivateMessages,
) -> Result<(), RuntimeError> {
    #[cfg(any(feature = "peer-display-names", feature = "peer-speed-test"))]
    let mut private = private;
    #[cfg(not(any(feature = "peer-display-names", feature = "peer-speed-test")))]
    let _ = private;
    let wall = unix_ms()?;
    let mut clock = CoreClock {
        wall,
        realtime: wall,
        tick: Instant::now(),
    };
    let mut deadline = clock.wall;
    let mut buffer = vec![0; DATAGRAM_BUFFER];
    #[cfg(not(feature = "peer-speed-test"))]
    let mut state = RuntimeState::default();
    #[cfg(feature = "peer-speed-test")]
    let mut state = RuntimeState {
        speed: crate::peer_speed_test::Engine::with_respondent(private.speed_respondent),
        ..RuntimeState::default()
    };

    loop {
        let now = clock.now()?;
        if now >= deadline {
            deadline = node.background_tasks(now)?;
            // A controller can change status without a port config callback.
            ports.refresh(
                |network| node.network_snapshot_revision(network),
                |network| node.network(network),
            );
        }
        #[cfg(feature = "peer-display-names")]
        while let Ok((origin, message)) = private.names.try_recv() {
            state.names.receive(&mut node, origin, &message)?;
        }
        #[cfg(feature = "peer-speed-test")]
        {
            while let Ok(message) = private.speed.try_recv() {
                match message {
                    SpeedMessage::Peer((origin, payload)) => {
                        state
                            .speed
                            .receive(&mut node, origin, &payload, Instant::now());
                    }
                    #[cfg(feature = "moon-endpoints")]
                    SpeedMessage::Direct(path, payload) => {
                        state
                            .speed
                            .receive_direct(&mut node, path, &payload, Instant::now());
                    }
                }
            }
            state.speed.tick(&mut node, Instant::now());
        }
        let delay = Duration::from_millis(deadline.saturating_sub(now).clamp(0, 1000) as u64);
        #[cfg(feature = "peer-speed-test")]
        let delay = delay.min(state.speed.delay(Instant::now()).unwrap_or(delay));
        tokio::select! {
            request = requests.recv() => {
                let Some(request) = request else { return Ok(()) };
                let now = clock.now()?;
                handle_command(request, &mut node, &ports, &memberships, &mut state, &retired_ports, (now, clock.realtime, &mut deadline))?;
            }
            Some((socket, remote, length)) = mtu_hints.recv() => {
                node.note_path_mtu_exceeded(socket, remote, length);
            }
            packet = transport.receive(&mut buffer) => {
                let packet = packet?;
                if !transport.accepts_received(&packet) {
                    continue;
                }
                let payload = buffer
                    .get(..packet.length)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad wire packet length"))?;
                #[cfg(feature = "hosted-sdk")]
                let _dispatch = owned_ingress.as_ref().map(|inbox| inbox.enter_wire());
                node.receive_wire(clock.now()?, packet.socket, packet.remote, payload, &mut deadline)?;
            }
            _ = retired_ports.notified() => state.multicast.release_ports(&mut node, ports.reap_closed())?,
            _ = async {
                if delay.is_zero() {
                    tokio::task::yield_now().await;
                } else {
                    tokio::time::sleep(delay).await;
                }
            } => {}
        }
    }
}

fn handle_command(
    request: Command,
    node: &mut Node<impl StateStore>,
    ports: &PortRegistry,
    memberships: &watch::Sender<BTreeSet<u64>>,
    state: &mut RuntimeState,
    retired_ports: &Arc<Notify>,
    (now, realtime, deadline): (i64, i64, &mut i64),
) -> Result<(), RuntimeError> {
    let multicast = &mut state.multicast;
    match request {
        #[cfg(feature = "peer-display-names")]
        Command::ConfigurePeerDisplayNames(config, reply) => {
            state.names.configure(config);
            let _ = reply.send(Ok(()));
        }
        #[cfg(feature = "peer-display-names")]
        Command::PeerNameSettings(reply) => {
            let _ = reply.send(Ok(state.names.config().clone()));
        }
        #[cfg(feature = "peer-display-names")]
        Command::SetDisplayName(name, reply) => {
            let _ = reply.send(
                state
                    .names
                    .config()
                    .set_display_name(name)
                    .map_err(Into::into),
            );
        }
        #[cfg(feature = "peer-display-names")]
        Command::SetPeerAlias(peer, name, reply) => {
            let _ = reply.send(
                state
                    .names
                    .config()
                    .set_alias(peer, name)
                    .map_err(Into::into),
            );
        }
        #[cfg(feature = "peer-display-names")]
        Command::PeerDisplayNames(peers, reply) => {
            let _ = reply.send(state.names.lookup(node, peers).map_err(Into::into));
        }
        Command::Online(reply) => {
            let _ = reply.send(Ok(node.is_online()));
        }
        Command::Status(reply) => {
            let _ = reply.send(Ok(node.status()));
        }
        Command::TopologyStatus(reply) => {
            let _ = reply.send(node.topology_status().map_err(Into::into));
        }
        Command::LocalEndpoints {
            endpoints,
            retired,
            require_all,
            reply,
        } => {
            let result = node
                .replace_local_endpoints(&endpoints, require_all)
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
            let _ = reply.send(
                node.peers()
                    .map(|mut peers| {
                        for peer in &mut peers {
                            peer_wall_times(peer, now, realtime);
                        }
                        peers
                    })
                    .map_err(Into::into),
            );
        }
        Command::Peer(id, reply) => {
            let _ = reply.send(
                node.peer(id)
                    .map(|peer| {
                        peer.map(|mut peer| {
                            peer_wall_times(&mut peer, now, realtime);
                            peer
                        })
                    })
                    .map_err(Into::into),
            );
        }
        Command::PeerNetworkIps(peers, reply) => {
            let _ = reply.send(node.peer_network_ips(&peers).map_err(Into::into));
        }
        Command::RequestPeerNetworkCredentials(peer, network, reply) => {
            let _ = reply.send(
                node.request_peer_network_credentials(peer, network)
                    .map_err(Into::into),
            );
        }
        #[cfg(feature = "hosted-sdk")]
        Command::HostedPeerIpv4 {
            member,
            network,
            revision,
            reply,
        } => {
            let address = node
                .network(network)
                .filter(|config| {
                    config.status == crate::NetworkStatus::Ok
                        && !config.public
                        && config.revision == revision
                })
                .and_then(|_| {
                    node.peer_network_ips(&[member]).ok().and_then(|mut map| {
                        let ips = map.remove(&member)?;
                        let mut matches = ips.into_iter().filter_map(|entry| {
                            if entry.network_id != network {
                                return None;
                            }
                            match entry.address {
                                IpAddr::V4(ip) if ip.is_private() => Some(ip),
                                _ => None,
                            }
                        });
                        let first = matches.next()?;
                        if matches.next().is_some() {
                            None
                        } else {
                            Some(first)
                        }
                    })
                });
            let _ = reply.send(address);
        }
        #[cfg(feature = "hosted-service-ports")]
        Command::ServiceReply(reply_packet) => {
            crate::hosted_service_ports::submit_native(node, reply_packet);
        }
        #[cfg(feature = "peer-speed-test")]
        Command::PeerSpeedTestNetworks(peers, reply) => {
            let result = node.networks().map(|networks| {
                peers
                    .into_iter()
                    .map(|peer| {
                        let shared = networks
                            .iter()
                            .map(|network| network.id)
                            .filter(|network| node.peer_has_network_credentials(peer, *network))
                            .collect();
                        (peer, shared)
                    })
                    .collect()
            });
            let _ = reply.send(result.map_err(Into::into));
        }
        #[cfg(feature = "peer-speed-test")]
        Command::StartPeerMeasurement {
            peer_id,
            network_id,
            options,
            mode,
            observer,
            reply,
        } => {
            state.speed.measure(
                node,
                peer_id,
                network_id,
                (options, mode),
                (reply, observer),
                Instant::now(),
            );
        }
        #[cfg(feature = "peer-speed-test")]
        Command::StartPeerSpeedTest {
            peer_id,
            network_id,
            options,
            progress,
            reply,
        } => {
            state.speed.start(
                node,
                peer_id,
                network_id,
                options,
                (reply, progress),
                Instant::now(),
            );
        }
        #[cfg(feature = "peer-speed-test")]
        Command::CheckPeerSpeedTestSupport {
            peer_id,
            network_id,
            reply,
        } => {
            state
                .speed
                .check_support(node, peer_id, network_id, reply, Instant::now());
        }
        #[cfg(all(feature = "moon-endpoints", feature = "peer-speed-test"))]
        Command::StartMoonMeasurement {
            endpoint,
            network_id,
            options,
            mode,
            observer,
            #[cfg(test)]
            attempt,
            reply,
        } => {
            #[cfg(test)]
            state.speed.measure_moon_inner(
                node,
                endpoint,
                network_id,
                (options, mode),
                (reply, observer),
                attempt,
                Instant::now(),
            );
            #[cfg(not(test))]
            state.speed.measure_moon(
                node,
                endpoint,
                network_id,
                (options, mode),
                (reply, observer),
                Instant::now(),
            );
        }
        #[cfg(all(feature = "moon-endpoints", feature = "peer-speed-test"))]
        Command::StartMoonSpeedTest {
            endpoint,
            network_id,
            options,
            progress,
            reply,
        } => {
            state.speed.start_moon(
                node,
                endpoint,
                network_id,
                options,
                (reply, progress),
                Instant::now(),
            );
        }
        #[cfg(feature = "peer-speed-test")]
        Command::SetPeerSpeedTestResponder(enabled, reply) => {
            state.speed.set_respondent(node, enabled, Instant::now());
            let _ = reply.send(Ok(()));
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
                ports.close(network);
                memberships.send_if_modified(|members| members.remove(&network));
                multicast.forget_network(network);
            }
            let _ = reply.send(result.map_err(Into::into));
        }
        Command::SetNetworkEnabled(network, enabled, reply) => {
            let result = node.set_network_enabled(network, enabled);
            if result.is_ok() {
                if enabled {
                    memberships.send_if_modified(|members| members.insert(network));
                } else {
                    ports.close(network);
                    memberships.send_if_modified(|members| members.remove(&network));
                    multicast.forget_network(network);
                }
            }
            let _ = reply.send(result.map_err(Into::into));
        }
        Command::NetworkMemberships(reply) => {
            let _ = reply.send(node.network_memberships().map_err(Into::into));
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
        Command::Orbit {
            world,
            seed,
            name,
            encoded,
            reply,
        } => {
            let _ = reply.send(
                node.configure_moon(world, seed, name, encoded.as_deref())
                    .map_err(Into::into),
            );
        }
        #[cfg(feature = "moon-endpoints")]
        Command::ReplaceMoonEndpoints(endpoints, reply) => {
            let _ = reply.send(node.replace_moon_endpoints(&endpoints).map_err(Into::into));
        }
        #[cfg(feature = "moon-endpoints")]
        Command::ProbeMoonEndpoint(endpoint, reply) => {
            let _ = reply.send(node.probe_moon_endpoint(endpoint).map_err(Into::into));
        }
        #[cfg(feature = "moon-endpoints")]
        Command::StartMoonDiagnostic(endpoint, reply) => {
            let _ = reply.send(node.start_moon_diagnostic(endpoint).map_err(Into::into));
        }
        #[cfg(feature = "moon-endpoints")]
        Command::MoonDiagnosticLatency(id, reply) => {
            let _ = reply.send(Ok(node.moon_diagnostic_latency(id)));
        }
        #[cfg(feature = "moon-endpoints")]
        Command::RetireMoonStreams(sockets, reply) => {
            let result = if sockets.is_empty() {
                // A lagged close receiver has lost individual IDs; recheck the host policy.
                node.refresh_wire_paths(&[], &[], now)
            } else {
                node.retire_local_sockets(&sockets, now)
            };
            let _ = reply.send(result.map_err(Into::into));
        }
        Command::Moons(reply) => {
            let _ = reply.send(node.moons().map_err(Into::into));
        }
        Command::ManagedMoons(reply) => {
            let _ = reply.send(node.managed_moons().map_err(Into::into));
        }
        Command::ReloadMoon(id, reply) => {
            let _ = reply.send(node.reload_moon(id).map_err(Into::into));
        }
        Command::RefreshMoons(reply) => {
            let _ = reply.send(node.refresh_moons().map_err(Into::into));
        }
        #[cfg(feature = "moon-endpoints")]
        Command::MoonRoots(revision, reply) => {
            let _ = reply.send(Ok(node.moon_roots(revision)));
        }
        Command::Deorbit(world, reply) => {
            let _ = reply.send(node.remove_managed_moon(world).map_err(Into::into));
        }
        Command::OpenPort(network, reply) => {
            multicast.release_ports(node, ports.reap_closed())?;
            let _ = reply.send(ports.open(network, node.network(network), retired_ports.clone()));
        }
        Command::Multicast(network, token, mac, adi, subscribe, reply) => {
            let result = if token
                .as_ref()
                .is_some_and(|token| !ports.owns(network, token))
            {
                Err(RuntimeError::PortClosed(network))
            } else {
                multicast
                    .update(node, network, token.is_some(), (mac, adi), subscribe)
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
            mtu_budget,
            reply,
        } => {
            let result = ports
                .validate_sender(
                    network,
                    &token,
                    authorization,
                    limit_to_mtu.then_some(frame.payload.len()),
                )
                .and_then(|()| {
                    if mtu_budget.is_some_and(|budget| !budget.allows(frame.payload.len())) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "IP MTU decreased while the packet was queued",
                        )
                        .into());
                    }
                    // The node owns all callbacks synchronously. Keep the scope
                    // narrower than the event loop so relay traffic is untouched.
                    ports.fragments.borrow_mut().active = true;
                    let result = node.send_frame(now, network, frame.as_borrowed(), deadline);
                    ports.fragments.borrow_mut().finish(&ports.queues);
                    result.map_err(Into::into)
                });
            if let Some(reply) = reply {
                let _ = reply.send(result);
            }
        }
    }
    if node.halted() {
        return Err(Error::Halted.into());
    }
    Ok(())
}

pub(super) fn unix_ms() -> io::Result<i64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_millis()
        .try_into()
        .map_err(io::Error::other)
}

struct CoreClock {
    wall: i64,
    realtime: i64,
    tick: Instant,
}

impl CoreClock {
    fn now(&mut self) -> io::Result<i64> {
        Ok(self.sample(unix_ms()?, Instant::now()))
    }

    fn sample(&mut self, wall: i64, tick: Instant) -> i64 {
        let elapsed = tick
            .duration_since(self.tick)
            .as_millis()
            .try_into()
            .unwrap_or(i64::MAX);
        self.wall = wall.max(self.wall.saturating_add(elapsed));
        self.realtime = wall;
        // Account for sub-millisecond portions on busy owner loops.
        self.tick += Duration::from_millis(elapsed as u64);
        self.wall
    }
}

fn peer_wall_times(peer: &mut PeerInfo, now: i64, realtime: i64) {
    let offset = now.saturating_sub(realtime).max(0) as u64;
    for path in &mut peer.paths {
        path.last_send = path.last_send.saturating_sub(offset);
        path.last_receive = path.last_receive.saturating_sub(offset);
    }
}

#[cfg(test)]
#[test]
fn native_clock_advances_during_realtime_rollback() {
    let start = Instant::now();
    let mut clock = CoreClock {
        wall: 50_000,
        realtime: 50_000,
        tick: start,
    };
    assert_eq!(clock.sample(100, start + Duration::from_millis(25)), 50_025);
    assert_eq!(clock.sample(200, start + Duration::from_millis(50)), 50_050);
    let mut peer = PeerInfo {
        id: NodeId(1),
        version: None,
        latency_ms: None,
        role: crate::PeerRole::Leaf,
        bonded: false,
        bond_policy: None,
        bond_details: None,
        alive_links: 0,
        total_links: 0,
        paths: vec![crate::PeerPath {
            remote: "192.0.2.1:9993".parse().unwrap(),
            last_send: 0,
            last_receive: 50_025,
            local_socket: 1,
            local_port: 9993,
            trusted_path_id: 0,
            preferred: true,
            expired: false,
            interface: String::new(),
            bonded: false,
            eligible: false,
            metrics: None,
        }],
    };
    peer_wall_times(&mut peer, clock.wall, clock.realtime);
    assert_eq!(peer.paths[0].last_receive, 175);
    assert_eq!(peer.paths[0].last_send, 0);
    assert_eq!(
        clock.sample(70_000, start + Duration::from_millis(100)),
        70_000
    );
}

#[cfg(all(test, feature = "peer-speed-test"))]
mod speed_queue_tests {
    use super::*;

    #[test]
    fn bulk_speed_frames_leave_room_for_control_in_fifo_order() {
        let (tx, mut rx) = mpsc::channel(SPEED_INCOMING_CAPACITY);
        let bulk = [0; crate::peer_speed_test::MAX_MESSAGE];
        let done = [1; 26];
        let received_bulk = SPEED_INCOMING_CAPACITY - SPEED_CONTROL_RESERVE;

        for _ in 0..SPEED_INCOMING_CAPACITY {
            queue_speed_message(&tx, &bulk, |payload| payload);
        }
        assert_eq!(tx.capacity(), SPEED_CONTROL_RESERVE);
        for _ in 0..SPEED_CONTROL_RESERVE {
            queue_speed_message(&tx, &done, |payload| payload);
        }
        assert_eq!(tx.capacity(), 0);
        queue_speed_message(&tx, &done, |_| {
            panic!("a full queue must not copy the payload")
        });

        for _ in 0..received_bulk {
            assert_eq!(rx.try_recv().unwrap().as_slice(), bulk);
        }
        for _ in 0..SPEED_CONTROL_RESERVE {
            assert_eq!(rx.try_recv().unwrap().as_slice(), done);
        }
        assert!(rx.try_recv().is_err());
    }
}

#[cfg(test)]
mod wire_queue_tests {
    use super::*;

    struct Disconnected;

    impl WireTransport for Disconnected {
        async fn receive(&self, _: &mut [u8]) -> io::Result<crate::IncomingPacket> {
            std::future::pending().await
        }

        async fn send(&self, _: OutgoingPacket) -> io::Result<()> {
            Err(io::ErrorKind::NotConnected.into())
        }
    }

    fn host(capacity: usize) -> (RuntimeHost<Disconnected>, mpsc::Receiver<QueuedPacket>) {
        let (outgoing, packets) = mpsc::channel(capacity);
        (
            RuntimeHost {
                ports: PortRegistry::default(),
                outgoing,
                tx_gate: Arc::new(TxGate::default()),
                events: broadcast::channel(1).0,
                transport: Arc::new(Disconnected),
                #[cfg(feature = "hosted-sdk")]
                owned_ingress: None,
                #[cfg(feature = "peer-display-names")]
                names: mpsc::channel(1).0,
                #[cfg(feature = "peer-speed-test")]
                speed: mpsc::channel(1).0,
            },
            packets,
        )
    }

    fn packet(data: &[u8]) -> WirePacket<'_> {
        WirePacket {
            socket: 1,
            remote: "192.0.2.1:9993".parse().unwrap(),
            ttl: 0,
            payload: data,
        }
    }

    #[cfg(feature = "peer-speed-test")]
    #[test]
    fn bulk_yields_to_an_ordinary_burst_under_pressure() {
        let (mut host, mut packets) = host(OUTGOING_PACKET_CAPACITY);
        for _ in 0..128 {
            assert!(host.speed_test_egress_ready());
            host.send_wire(packet(b"bulk")).unwrap();
        }
        for _ in 128..220 {
            host.send_wire(packet(b"queued")).unwrap();
        }
        assert!(!host.speed_test_egress_ready());
        for _ in 0..32 {
            host.send_wire(packet(b"ordinary")).unwrap();
        }
        assert_eq!(packets.len(), 252);
        while packets.try_recv().is_ok() {}

        for _ in 0..217 {
            host.send_wire(packet(b"queued")).unwrap();
        }
        assert!(host.speed_test_egress_ready());
        for _ in 0..MAX_PACKET_FRAGMENTS {
            host.send_wire(packet(b"fragment")).unwrap();
        }
        assert!(!host.speed_test_egress_ready());
        for _ in 0..32 {
            host.send_wire(packet(b"ordinary")).unwrap();
        }
        assert_eq!(host.ports.queues.tx_full(), 0);
        assert_eq!(
            host.send_wire(packet(b"overflow")).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(host.ports.queues.tx_full(), 1);
        while packets.try_recv().is_ok() {}
        assert!(host.speed_test_egress_ready());
    }

    #[test]
    fn local_fragment_groups_commit_together_or_release_every_slot() {
        let mut head = [0; 28];
        head[18] = 0x40;
        let mut tail = [0; 17];
        tail[13] = 0xff;
        tail[14] = 0x31;
        let (mut host, mut packets) = host(3);
        host.ports.fragments.borrow_mut().active = true;
        host.send_wire(packet(b"control")).unwrap();
        host.send_wire(packet(&head)).unwrap();
        host.send_wire(packet(&tail)).unwrap();
        tail[14] = 0x32;
        assert_eq!(
            host.send_wire(packet(&tail)).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(packets.try_recv().unwrap().0.payload, b"control");
        assert_eq!(packets.len(), 0);
        assert_eq!(host.ports.queues.fragment_rejections(), 1);
        host.send_wire(packet(&head)).unwrap();
        tail[14] = 0x31;
        host.send_wire(packet(&tail)).unwrap();
        assert_eq!(packets.len(), 0);
        tail[14] = 0x32;
        host.send_wire(packet(&tail)).unwrap();
        assert_eq!(packets.try_recv().unwrap().0.payload, head);
        assert_eq!(
            host.send_wire(packet(&head)).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(packets.try_recv().unwrap().0.payload[14], 0x31);
        assert_eq!(packets.try_recv().unwrap().0.payload[14], 0x32);
        assert_eq!(host.ports.queues.fragment_rejections(), 2);
        host.send_wire(packet(&head)).unwrap();
        host.ports.fragments.borrow_mut().finish(&host.ports.queues);
        assert_eq!(host.ports.queues.fragment_rejections(), 3);
        // Outside a local submission, even a fragmented head may be a relay.
        host.send_wire(packet(&head)).unwrap();
        assert_eq!(packets.try_recv().unwrap().0.payload, head);
        drop(packets);
        assert_eq!(
            host.send_wire(packet(b"closed")).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(host.ports.queues.tx_closed(), 1);
    }

    #[test]
    fn interleaved_paths_cannot_consume_each_others_fragments() {
        let mut head = [0; 28];
        head[18] = 0x40;
        let mut tail = [0; 17];
        tail[13] = 0xff;
        tail[14] = 0x21;
        // Same remote and packet ID, distinct physical sockets. Only one
        // complete replica fits, even though both heads alone would fit.
        let (mut host, mut packets) = host(3);
        host.ports.fragments.borrow_mut().active = true;
        host.send_wire(packet(&head)).unwrap();
        host.send_wire(WirePacket {
            socket: 2,
            ..packet(&head)
        })
        .unwrap();
        host.send_wire(WirePacket {
            socket: 2,
            ..packet(&tail)
        })
        .unwrap();
        assert_eq!(
            host.send_wire(packet(&tail)).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(packets.len(), 2);
        for expected in [&head[..], &tail[..]] {
            let sent = packets.try_recv().unwrap().0;
            assert_eq!(sent.socket, 2);
            assert_eq!(sent.payload, expected);
        }
        assert_eq!(host.ports.queues.fragment_rejections(), 1);
    }

    #[tokio::test]
    async fn transport_errors_are_distinct_from_queue_pressure() {
        let (mut host, packets) = host(1);
        host.send_wire(packet(b"accepted")).unwrap();
        let stats = host.ports.queues.clone();
        let tx_gate = host.tx_gate.clone();
        let (mtu_hint_tx, _mtu_hints) = mpsc::channel(MTU_HINT_CAPACITY);
        drop(host);
        send_packets(
            &Disconnected,
            packets,
            tx_gate.clone(),
            mtu_hint_tx,
            broadcast::channel(1).0,
            stats.clone(),
        )
        .await;
        assert_eq!(stats.transmit_errors(), 1);
        assert_eq!(stats.tx_full(), 0);
        assert_eq!(tx_gate.queued.load(Ordering::Acquire), 0);
    }
}
