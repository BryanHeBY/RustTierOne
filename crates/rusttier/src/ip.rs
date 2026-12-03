mod neighbor;

use std::collections::{BTreeSet, HashMap};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior};

use crate::runtime::{AuthorizedPacket, PacketDelivery, PortToken, ip_mtu_allows};
use crate::{AddressPrefix, FramePort, NetworkConfig, NetworkStatus, OwnedFrame, RuntimeError};
use neighbor::{
    ALL_NODES, ARP, ArpMessage, BROADCAST, Discovery, IPV6, IpHeader, Mac, advertise, discovery,
    frame, link_local, multicast_mac, resolution_group, solicit, unicast_mac,
};

const QUEUE_CAPACITY: usize = 64;
const PER_NEIGHBOR_CAPACITY: usize = 8;
const NEIGHBOR_CAPACITY: usize = 1024;
const NEIGHBOR_LIFETIME: Duration = Duration::from_secs(120);
const PROBE_INTERVAL: Duration = Duration::from_secs(1);
const MAX_PROBES: u8 = 6;
type Group = (Mac, u32);
type Reply = oneshot::Sender<io::Result<()>>;

/// An IP packet endpoint for a caller-owned TUN or userspace IP stack.
///
/// The port handles Ethernet neighbor discovery and leaves route selection,
/// device configuration, and underlay sockets with the caller.
pub struct IpPort {
    sender: IpSender,
    incoming: mpsc::Receiver<AuthorizedPacket<Vec<u8>>>,
    configuration: watch::Receiver<Option<NetworkConfig>>,
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<Result<(), RuntimeError>>,
}

impl IpPort {
    /// Return the addresses used for neighbor discovery without a host override.
    /// A caller that manages a TUN can assign these addresses to the device.
    /// The port derives a link-local IPv6 address from the virtual MAC if the
    /// controller supplies none.
    pub fn default_local_addresses(config: &NetworkConfig) -> Vec<AddressPrefix> {
        let mut addresses = config.assigned_addresses.clone();
        if !addresses
            .iter()
            .any(|addr| matches!(addr.address, IpAddr::V6(ip) if ip.is_unicast_link_local()))
        {
            addresses.push(AddressPrefix {
                address: link_local(config.mac).into(),
                prefix_len: 64,
            });
        }
        addresses
    }

    /// Take ownership of a network's frame port and start it on the current Tokio runtime.
    pub fn from_frame_port(port: FramePort) -> Self {
        let configuration = port.configuration();
        let token = port.token();
        let (outgoing, requests) = mpsc::channel(QUEUE_CAPACITY);
        let (received, incoming) = mpsc::channel(QUEUE_CAPACITY);
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(run(port, requests, received, stopped));
        Self {
            sender: IpSender { outgoing, token },
            incoming,
            configuration,
            stop: Some(stop),
            task,
        }
    }

    pub fn sender(&self) -> IpSender {
        self.sender.clone()
    }

    pub fn configuration(&self) -> watch::Receiver<Option<NetworkConfig>> {
        self.configuration.clone()
    }

    /// Set the neighbor discovery addresses. See [`IpSender::set_local_addresses`].
    pub async fn set_local_addresses(
        &self,
        addresses: Option<Vec<AddressPrefix>>,
    ) -> io::Result<()> {
        self.sender.set_local_addresses(addresses).await
    }

    /// Read the next bare IPv4 or IPv6 packet. This can be canceled safely.
    /// Packets still queued after an MTU reduction must fit the current MTU.
    /// Leaving the network closes this port. Open a new port to reuse the TUN
    /// after joining again.
    pub async fn receive(&mut self) -> Option<Vec<u8>> {
        self.receive_authorized().await.map(|packet| packet.payload)
    }

    /// Read a bare IP packet for a caller-owned write queue or device.
    /// Recheck delivery with [`ReceivedIpPacket::is_deliverable`] after waiting
    /// for the host writer. This follows the same cancellation rules as
    /// [`Self::receive`].
    pub async fn receive_guarded(&mut self) -> Option<ReceivedIpPacket> {
        let packet = self.receive_authorized().await?;
        Some(ReceivedIpPacket {
            packet: packet.payload,
            delivery: PacketDelivery::new(
                packet.authorization,
                &self.sender.token,
                &self.configuration,
            ),
        })
    }

    async fn receive_authorized(&mut self) -> Option<AuthorizedPacket<Vec<u8>>> {
        while let Some(packet) = self.incoming.recv().await {
            if ip_mtu_allows(self.configuration.borrow().as_ref(), packet.payload.len())
                && self.sender.token.authorization() == Some(packet.authorization)
            {
                return Some(packet);
            }
        }
        None
    }

    /// Release the multicast subscriptions and its frame port. This also
    /// succeeds when leaving the network has already closed the port.
    pub async fn shutdown(mut self) -> Result<(), RuntimeError> {
        self.close();
        (&mut self.task).await.map_err(io::Error::other)?
    }

    fn close(&mut self) {
        if let Some(stop) = self.stop.take() {
            self.sender.token.retire();
            let _ = stop.send(());
        }
    }
}

impl Drop for IpPort {
    fn drop(&mut self) {
        self.close();
    }
}

/// A complete IPv4 or IPv6 packet with its overlay delivery authorization.
pub struct ReceivedIpPacket {
    packet: Vec<u8>,
    delivery: PacketDelivery,
}

impl ReceivedIpPacket {
    pub fn packet(&self) -> &[u8] {
        &self.packet
    }

    /// Check the original authorization and the current MTU immediately before
    /// submitting to the host device. Reauthorization does not revive old packets.
    pub fn is_deliverable(&self) -> bool {
        self.delivery.is_valid(Some(self.packet.len()))
    }

    /// Wait until authorization is lost, the packet exceeds the current MTU,
    /// or the runtime port closes. A host waiting for writable readiness can
    /// use this to discard the packet early.
    pub async fn invalidated(&self) {
        self.delivery.invalidated(Some(self.packet.len())).await;
    }
}

/// A cloneable handle for sending packets and configuring their IP port.
#[derive(Clone)]
pub struct IpSender {
    outgoing: mpsc::Sender<Command>,
    token: Arc<PortToken>,
}

impl IpSender {
    /// Send a complete IPv4 or IPv6 packet to an on-link destination.
    pub async fn send(&self, packet: Vec<u8>) -> io::Result<()> {
        self.request(|reply| {
            Command::Send(Packet {
                packet,
                via: None,
                authorization: self.token.authorization(),
                reply: Some(reply),
            })
        })
        .await
    }

    /// Send a routed IP packet through the caller-selected on-link gateway.
    pub async fn send_via(&self, packet: Vec<u8>, gateway: IpAddr) -> io::Result<()> {
        self.request(|reply| {
            Command::Send(Packet {
                packet,
                via: Some(gateway),
                authorization: self.token.authorization(),
                reply: Some(reply),
            })
        })
        .await
    }

    /// Offer a packet to the bounded queue without waiting for its neighbor.
    ///
    /// Use this in a TUN read loop so resolving one destination does not
    /// stop packets to other destinations. Invalid packets and packets that
    /// cannot be resolved are dropped. Use `send` or `send_via` for feedback.
    pub fn enqueue(&self, packet: Vec<u8>, gateway: Option<IpAddr>) -> io::Result<()> {
        self.outgoing
            .try_send(Command::Send(Packet {
                packet,
                via: gateway,
                authorization: self.token.authorization(),
                reply: None,
            }))
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => io::ErrorKind::WouldBlock.into(),
                mpsc::error::TrySendError::Closed(_) => io::ErrorKind::BrokenPipe.into(),
            })
    }

    /// Subscribe to or leave an IP multicast group on this network.
    pub async fn multicast(&self, address: IpAddr, subscribe: bool) -> io::Result<()> {
        if multicast_mac(address).is_none() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.request(|reply| Command::Multicast(address, subscribe, reply))
            .await
    }

    /// Replace the host's IPv4 and IPv6 multicast memberships for this port.
    ///
    /// A TUN host can call this with the current kernel socket memberships.
    /// Address resolution and other link subscriptions are managed separately.
    pub async fn set_multicast_groups(&self, groups: BTreeSet<IpAddr>) -> io::Result<()> {
        if groups.iter().any(|address| !address.is_multicast()) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.request(|reply| Command::MulticastGroups(groups, reply))
            .await
    }

    /// Use the addresses configured by the host for ARP and IPv6 neighbor discovery.
    ///
    /// `Some` replaces the port's address list, including its synthetic IPv6
    /// link-local address. `None` returns to the controller's assigned addresses
    /// and the synthetic link-local address. The host still manages the TUN and
    /// its routes. Call this from a configuration task while `IpPort::receive`
    /// is running. The reply arrives after the port applies the update.
    pub async fn set_local_addresses(
        &self,
        addresses: Option<Vec<AddressPrefix>>,
    ) -> io::Result<()> {
        if addresses.iter().flatten().any(|prefix| {
            let max_prefix = if prefix.address.is_ipv4() { 32 } else { 128 };
            prefix.prefix_len > max_prefix
                || prefix.address.is_unspecified()
                || prefix.address.is_multicast()
        }) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid local IP address or prefix",
            ));
        }
        self.request(|reply| Command::LocalAddresses(addresses, reply))
            .await
    }

    async fn request(&self, command: impl FnOnce(Reply) -> Command) -> io::Result<()> {
        let (reply, result) = oneshot::channel();
        self.outgoing
            .send(command(reply))
            .await
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        result.await.map_err(|_| io::ErrorKind::BrokenPipe)?
    }
}

enum Command {
    Send(Packet),
    Multicast(IpAddr, bool, Reply),
    MulticastGroups(BTreeSet<IpAddr>, Reply),
    LocalAddresses(Option<Vec<AddressPrefix>>, Reply),
}

struct Packet {
    packet: Vec<u8>,
    via: Option<IpAddr>,
    authorization: Option<u64>,
    reply: Option<Reply>,
}

impl Packet {
    fn canceled(&self) -> bool {
        self.reply.as_ref().is_some_and(Reply::is_closed)
    }
}

struct Pending {
    probe: OwnedFrame,
    retry_at: Instant,
    attempts: u8,
    packets: Vec<(Packet, u16)>,
}

#[derive(PartialEq, Eq)]
struct Link {
    mac: Mac,
    addresses: Vec<AddressPrefix>,
    mtu: usize,
    broadcast: bool,
}

impl Link {
    fn current(
        configuration: &mut watch::Receiver<Option<NetworkConfig>>,
        local: Option<&[AddressPrefix]>,
    ) -> Option<Self> {
        let snapshot = configuration.borrow_and_update();
        let config = snapshot.as_ref()?;
        if config.status != NetworkStatus::Ok {
            return None;
        }
        let addresses =
            local.map_or_else(|| IpPort::default_local_addresses(config), <[_]>::to_vec);
        Some(Self {
            mac: config.mac,
            addresses,
            mtu: config.mtu as usize,
            broadcast: config.broadcast_enabled,
        })
    }

    fn owns(&self, address: IpAddr) -> bool {
        self.addresses.iter().any(|entry| entry.address == address)
    }

    fn is_broadcast(&self, address: IpAddr) -> bool {
        let IpAddr::V4(address) = address else {
            return false;
        };
        if address == Ipv4Addr::BROADCAST {
            return true;
        }
        self.addresses.iter().any(|entry| {
            let IpAddr::V4(local) = entry.address else {
                return false;
            };
            if !(1..=30).contains(&entry.prefix_len) {
                return false;
            }
            let host_mask = u32::MAX >> entry.prefix_len;
            u32::from(address) == (u32::from(local) | host_mask)
        })
    }

    fn probe(&self, next: IpAddr, source: IpAddr) -> Option<OwnedFrame> {
        let source = if self.owns(source) {
            source
        } else {
            self.addresses
                .iter()
                .filter(|address| address.address.is_ipv4() == next.is_ipv4())
                .max_by_key(|address| matching_bits(address.address, next))?
                .address
        };
        match (source, next) {
            (IpAddr::V4(source_ip), IpAddr::V4(target_ip)) => Some(
                ArpMessage {
                    reply: false,
                    source_mac: self.mac,
                    source_ip,
                    target_mac: [0; 6],
                    target_ip,
                }
                .into_frame(),
            ),
            (IpAddr::V6(source), IpAddr::V6(next)) => Some(solicit(self.mac, source, next)),
            _ => None,
        }
    }
}

fn matching_bits(a: IpAddr, b: IpAddr) -> u32 {
    match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a) ^ u32::from(b)).leading_zeros(),
        (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a) ^ u128::from(b)).leading_zeros(),
        _ => 0,
    }
}

#[derive(Default)]
struct Adapter {
    link: Option<Link>,
    authorization: Option<u64>,
    neighbors: HashMap<IpAddr, (Mac, Instant)>,
    pending: HashMap<IpAddr, Pending>,
    groups: BTreeSet<IpAddr>,
    subscribed: BTreeSet<Group>,
}

async fn run(
    mut port: FramePort,
    mut requests: mpsc::Receiver<Command>,
    received: mpsc::Sender<AuthorizedPacket<Vec<u8>>>,
    mut stop: oneshot::Receiver<()>,
) -> Result<(), RuntimeError> {
    let mut adapter = Adapter::default();
    let mut configuration = port.configuration();
    let mut local: Option<Vec<AddressPrefix>> = None;
    let mut timer = tokio::time::interval(Duration::from_millis(250));
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let result = async {
        let initial = Link::current(&mut configuration, None);
        adapter.configure(initial, &port).await?;
        loop {
            tokio::select! {
                _ = &mut stop => return Ok(()),
                change = configuration.changed() => {
                    if change.is_err() { return Ok(()) }
                    let link = Link::current(&mut configuration, local.as_deref());
                    adapter.configure(link, &port).await?;
                }
                request = requests.recv() => match request {
                    Some(Command::Send(packet)) => adapter.send(packet, &port).await,
                    Some(Command::Multicast(address, subscribe, reply)) => {
                        if subscribe { adapter.groups.insert(address); } else { adapter.groups.remove(&address); }
                        let _ = reply.send(adapter.sync_groups(&port).await.map_err(runtime_io));
                    }
                    Some(Command::MulticastGroups(groups, reply)) => {
                        adapter.groups = groups;
                        let _ = reply.send(adapter.sync_groups(&port).await.map_err(runtime_io));
                    }
                    Some(Command::LocalAddresses(addresses, reply)) => {
                        local = addresses;
                        let link = Link::current(&mut configuration, local.as_deref());
                        if let Err(error) = adapter.configure(link, &port).await {
                            if !matches!(error, RuntimeError::PortClosed(_)) {
                                let _ = reply.send(Err(io::Error::other(error.to_string())));
                            }
                            return Err(error);
                        }
                        let _ = reply.send(Ok(()));
                    }
                    None => return Ok(()),
                },
                packet = port.receive_authorized() => {
                    let Some(packet) = packet else { return Ok(()) };
                    adapter.receive(packet, &port, &received).await?;
                }
                _ = timer.tick(), if !adapter.pending.is_empty() => adapter.retry(&port).await?,
            }
        }
    }.await;
    // Leaving the network retires the frame port and its subscriptions in
    // the node runtime. The adapter can first notice through an in-flight
    // operation or through the closed frame channel.
    if matches!(result, Err(RuntimeError::PortClosed(_))) {
        return Ok(());
    }
    for (mac, adi) in adapter.subscribed {
        if matches!(
            port.multicast(mac, adi, false).await,
            Err(RuntimeError::PortClosed(_))
        ) {
            break;
        }
    }
    result
}

impl Adapter {
    async fn configure(
        &mut self,
        link: Option<Link>,
        port: &FramePort,
    ) -> Result<(), RuntimeError> {
        let authorization = port.authorization();
        if self.link == link && self.authorization == authorization {
            return Ok(());
        }
        self.link = link;
        self.authorization = authorization;
        self.neighbors.clear();
        for (_, pending) in self.pending.drain() {
            fail_pending(pending, io::ErrorKind::NetworkUnreachable);
        }
        self.sync_groups(port).await
    }

    async fn sync_groups(&mut self, port: &FramePort) -> Result<(), RuntimeError> {
        let mut wanted = BTreeSet::new();
        if let Some(link) = &self.link {
            wanted.extend(
                link.addresses
                    .iter()
                    .map(|address| resolution_group(address.address)),
            );
            wanted.extend(
                self.groups
                    .iter()
                    .filter_map(|address| multicast_mac(*address).map(|mac| (mac, 0))),
            );
            wanted.insert((multicast_mac(ALL_NODES.into()).unwrap(), 0));
            if link.broadcast {
                wanted.insert((BROADCAST, 0));
            }
        }
        for (mac, adi) in self
            .subscribed
            .difference(&wanted)
            .copied()
            .collect::<Vec<_>>()
        {
            port.multicast(mac, adi, false).await?;
            self.subscribed.remove(&(mac, adi));
        }
        for (mac, adi) in wanted
            .difference(&self.subscribed)
            .copied()
            .collect::<Vec<_>>()
        {
            port.multicast(mac, adi, true).await?;
            self.subscribed.insert((mac, adi));
        }
        Ok(())
    }

    async fn send(&mut self, request: Packet, port: &FramePort) {
        let Some(link) = &self.link else {
            fail(request.reply, io::ErrorKind::NotConnected);
            return;
        };
        if request.authorization.is_none() || request.authorization != self.authorization {
            fail(request.reply, io::ErrorKind::PermissionDenied);
            return;
        }
        let Some(header) = IpHeader::parse(&request.packet) else {
            fail(request.reply, io::ErrorKind::InvalidData);
            return;
        };
        if header.length != request.packet.len() || header.length > link.mtu {
            fail(request.reply, io::ErrorKind::InvalidData);
            return;
        }
        let hop = request.via.unwrap_or(header.destination);
        if hop.is_ipv4() != header.destination.is_ipv4() || hop.is_unspecified() {
            fail(request.reply, io::ErrorKind::InvalidInput);
            return;
        }
        let broadcast = link.is_broadcast(header.destination);
        let destination = if broadcast {
            Some(BROADCAST)
        } else {
            multicast_mac(header.destination)
        };
        if request.via.is_some()
            && (destination.is_some() || multicast_mac(hop).is_some() || link.is_broadcast(hop))
        {
            fail(request.reply, io::ErrorKind::InvalidInput);
            return;
        }
        if broadcast && !link.broadcast {
            fail(request.reply, io::ErrorKind::PermissionDenied);
            return;
        }
        let now = Instant::now();
        let destination = destination.or_else(|| {
            self.neighbors
                .get(&hop)
                .filter(|(_, expiry)| *expiry > now)
                .map(|(mac, _)| *mac)
        });
        if let Some(mac) = destination {
            send_data(port, link.mac, mac, header.ether_type, request).await;
            return;
        }
        let count: usize = self
            .pending
            .values()
            .map(|pending| pending.packets.len())
            .sum();
        if count >= QUEUE_CAPACITY {
            fail(request.reply, io::ErrorKind::WouldBlock);
            return;
        }
        if let Some(pending) = self.pending.get_mut(&hop) {
            if pending.packets.len() < PER_NEIGHBOR_CAPACITY {
                pending.packets.push((request, header.ether_type));
            } else {
                fail(request.reply, io::ErrorKind::WouldBlock);
            }
            return;
        }
        let Some(probe) = link.probe(hop, header.source) else {
            fail(request.reply, io::ErrorKind::AddrNotAvailable);
            return;
        };
        if let Err(error) = port
            .send_ip_frame(probe.clone(), request.authorization)
            .await
        {
            fail(request.reply, runtime_io(error));
            return;
        }
        self.pending.insert(
            hop,
            Pending {
                probe,
                retry_at: now + PROBE_INTERVAL,
                attempts: 1,
                packets: vec![(request, header.ether_type)],
            },
        );
    }

    async fn retry(&mut self, port: &FramePort) -> Result<(), RuntimeError> {
        let now = Instant::now();
        let mut expired = Vec::new();
        for (address, pending) in &mut self.pending {
            pending.packets.retain(|(packet, _)| !packet.canceled());
            if pending.packets.is_empty() {
                expired.push(*address);
            } else if now >= pending.retry_at {
                if pending.attempts == MAX_PROBES {
                    expired.push(*address);
                } else {
                    send_control(port, pending.probe.clone(), self.authorization).await?;
                    pending.attempts += 1;
                    pending.retry_at = now + PROBE_INTERVAL;
                }
            }
        }
        for address in expired {
            if let Some(pending) = self.pending.remove(&address) {
                fail_pending(pending, io::ErrorKind::HostUnreachable);
            }
        }
        Ok(())
    }

    async fn receive(
        &mut self,
        packet: AuthorizedPacket<OwnedFrame>,
        port: &FramePort,
        received: &mpsc::Sender<AuthorizedPacket<Vec<u8>>>,
    ) -> Result<(), RuntimeError> {
        let AuthorizedPacket {
            authorization,
            payload: mut packet,
        } = packet;
        if self.authorization != Some(authorization) {
            return Ok(());
        }
        let Some(link) = &self.link else {
            return Ok(());
        };
        if packet.vlan_id != 0
            || packet.source == link.mac
            || !unicast_mac(packet.source)
            || (packet.destination != link.mac && packet.destination[0] & 1 == 0)
        {
            return Ok(());
        }
        let local = link.mac;
        if packet.ether_type == ARP {
            let Some(arp) = ArpMessage::parse(&packet.payload) else {
                return Ok(());
            };
            if arp.source_mac != packet.source {
                return Ok(());
            }
            if !link.owns(arp.target_ip.into()) {
                if packet.destination == BROADCAST && arp.source_ip == arp.target_ip {
                    self.invalidate_changed_neighbor(arp.source_ip.into(), arp.source_mac);
                }
                return Ok(());
            }
            if arp.reply {
                if arp.target_mac == local && self.pending.contains_key(&arp.source_ip.into()) {
                    self.resolved(arp.source_ip.into(), local, arp.source_mac, port)
                        .await;
                }
            } else {
                if !arp.source_ip.is_unspecified()
                    && !arp.source_ip.is_multicast()
                    && !link.is_broadcast(arp.source_ip.into())
                {
                    self.resolved(arp.source_ip.into(), local, arp.source_mac, port)
                        .await;
                }
                send_control(
                    port,
                    ArpMessage {
                        reply: true,
                        source_mac: local,
                        source_ip: arp.target_ip,
                        target_mac: arp.source_mac,
                        target_ip: arp.source_ip,
                    }
                    .into_frame(),
                    Some(authorization),
                )
                .await?;
            }
            return Ok(());
        }
        let Some(header) = IpHeader::parse(&packet.payload) else {
            return Ok(());
        };
        if header.ether_type != packet.ether_type || header.length > link.mtu {
            return Ok(());
        }
        packet.payload.truncate(header.length);
        if packet.ether_type == IPV6
            && let Some(message) = discovery(&packet.payload)
        {
            match message {
                Some(Discovery::Solicitation {
                    source,
                    target,
                    source_mac,
                }) if link.owns(target.into())
                    && source_mac.is_none_or(|mac| mac == packet.source) =>
                {
                    if !source.is_unspecified() && source_mac.is_some() {
                        self.resolved(source.into(), local, packet.source, port)
                            .await;
                    }
                    send_control(
                        port,
                        advertise(local, packet.source, target, source),
                        Some(authorization),
                    )
                    .await?;
                }
                Some(Discovery::Advertisement {
                    target,
                    target_mac,
                    solicited: true,
                    ..
                }) if target_mac == packet.source
                    && link.owns(header.destination)
                    && self.pending.contains_key(&target.into()) =>
                {
                    self.resolved(target.into(), local, target_mac, port).await;
                }
                Some(Discovery::Advertisement {
                    target,
                    target_mac,
                    solicited: false,
                    override_mac: true,
                }) if target_mac == packet.source
                    && header.destination == IpAddr::V6(ALL_NODES)
                    && multicast_mac(header.destination) == Some(packet.destination) =>
                {
                    self.invalidate_changed_neighbor(target.into(), target_mac);
                }
                _ => {}
            }
            return Ok(());
        }
        let _ = received.try_send(AuthorizedPacket {
            authorization,
            payload: packet.payload,
        });
        Ok(())
    }

    fn invalidate_changed_neighbor(&mut self, address: IpAddr, announced: Mac) {
        // An announcement can expire a mapping. The next packet still uses
        // address resolution to confirm the new Ethernet destination.
        if self
            .neighbors
            .get(&address)
            .is_some_and(|(cached, _)| *cached != announced)
        {
            self.neighbors.remove(&address);
        }
    }

    async fn resolved(&mut self, address: IpAddr, local: Mac, remote: Mac, port: &FramePort) {
        if self.neighbors.len() >= NEIGHBOR_CAPACITY
            && let Some(oldest) = self
                .neighbors
                .iter()
                .min_by_key(|(_, (_, expiry))| *expiry)
                .map(|(ip, _)| *ip)
        {
            self.neighbors.remove(&oldest);
        }
        self.neighbors
            .insert(address, (remote, Instant::now() + NEIGHBOR_LIFETIME));
        if let Some(pending) = self.pending.remove(&address) {
            for (packet, ether_type) in pending.packets {
                send_data(port, local, remote, ether_type, packet).await;
            }
        }
    }
}

async fn send_data(port: &FramePort, source: Mac, destination: Mac, protocol: u16, packet: Packet) {
    if !packet.canceled() {
        let result = port
            .send_ip_frame(
                frame(source, destination, protocol, packet.packet),
                packet.authorization,
            )
            .await;
        if let Some(reply) = packet.reply {
            let _ = reply.send(result.map_err(runtime_io));
        }
    }
}

async fn send_control(
    port: &FramePort,
    frame: OwnedFrame,
    authorization: Option<u64>,
) -> Result<(), RuntimeError> {
    match port.send_ip_frame(frame, authorization).await {
        Err(RuntimeError::Io(error)) if error.kind() == io::ErrorKind::PermissionDenied => Ok(()),
        result => result,
    }
}

fn runtime_io(error: RuntimeError) -> io::Error {
    match error {
        RuntimeError::Io(error) => error,
        RuntimeError::PortClosed(_) => io::Error::new(io::ErrorKind::BrokenPipe, error),
        other => io::Error::other(other),
    }
}

fn fail(reply: Option<Reply>, error: impl Into<io::Error>) {
    if let Some(reply) = reply {
        let _ = reply.send(Err(error.into()));
    }
}

fn fail_pending(pending: Pending, kind: io::ErrorKind) {
    for (packet, _) in pending.packets {
        fail(packet.reply, kind);
    }
}
