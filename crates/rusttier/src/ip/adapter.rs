//! Drive an IP port's frame conversion, neighbor cache, and multicast subscriptions.
//!
//! Each adapter task owns the queues for one virtual network. It rechecks link
//! authorization and MTU when delivering packets and while resolving neighbors.

use std::collections::{BTreeSet, HashMap};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{Instant, MissedTickBehavior};

use crate::runtime::AuthorizedPacket;
use crate::{AddressPrefix, FramePort, NetworkConfig, NetworkStatus, OwnedFrame, RuntimeError};

use super::neighbor::{
    ALL_NODES, ARP, ArpMessage, BROADCAST, Discovery, IPV6, IpHeader, Mac, advertise, discovery,
    frame, multicast_mac, resolution_group, solicit, unicast_mac,
};
use super::{Command, IpPort, Packet, QUEUE_CAPACITY, Reply};

const PER_NEIGHBOR_CAPACITY: usize = 8;
const NEIGHBOR_CAPACITY: usize = 1024;
const NEIGHBOR_LIFETIME: Duration = Duration::from_secs(120);
const PROBE_INTERVAL: Duration = Duration::from_secs(1);
const MAX_PROBES: u8 = 6;
type Group = (Mac, u32);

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

pub(super) async fn run(
    mut port: FramePort,
    mut requests: mpsc::Receiver<Command>,
    received: mpsc::Sender<AuthorizedPacket<Vec<u8>>>,
    mut stop: oneshot::Receiver<()>,
    mut local: Option<Vec<AddressPrefix>>,
) -> Result<(), RuntimeError> {
    let mut adapter = Adapter::default();
    let mut configuration = port.configuration();
    let mut timer = tokio::time::interval(Duration::from_millis(250));
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let result = async {
        let initial = Link::current(&mut configuration, local.as_deref());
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
                    Some(Command::Send(packet)) => {
                        if packet.authorization != adapter.authorization {
                            let link = Link::current(&mut configuration, local.as_deref());
                            adapter.configure(link, &port).await?;
                        }
                        adapter.send(packet, &port).await;
                    }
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
                    // A host device can change independently of controller
                    // configuration. Do not discard the first fresh packet.
                    if Some(packet.authorization) != adapter.authorization {
                        let link = Link::current(&mut configuration, local.as_deref());
                        adapter.configure(link, &port).await?;
                    }
                    adapter.receive(packet, &port, &received).await?;
                }
                _ = timer.tick(), if !adapter.pending.is_empty() => {
                    if port.authorization() != adapter.authorization {
                        let link = Link::current(&mut configuration, local.as_deref());
                        adapter.configure(link, &port).await?;
                    }
                    adapter.retry(&port).await?;
                }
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
            .send_ip_frame(probe.clone(), request.authorization, None)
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
            mtu_budget,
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
        let owns_destination = link.owns(header.destination);
        self.refresh_neighbor(
            owns_destination,
            packet.destination,
            local,
            header.source,
            packet.source,
            Instant::now(),
        );
        let _ = received.try_send(AuthorizedPacket {
            authorization,
            mtu_budget,
            payload: packet.payload,
        });
        Ok(())
    }

    fn refresh_neighbor(
        &mut self,
        owns_destination: bool,
        destination_mac: Mac,
        local_mac: Mac,
        source_ip: IpAddr,
        source_mac: Mac,
        now: Instant,
    ) {
        if owns_destination
            && destination_mac == local_mac
            && let Some((mac, expiry)) = self.neighbors.get_mut(&source_ip)
            && *mac == source_mac
            && *expiry > now
        {
            *expiry = now + NEIGHBOR_LIFETIME;
        }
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
            && !self.neighbors.contains_key(&address)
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
        let frame = frame(source, destination, protocol, packet.packet);
        if let Some(reply) = packet.reply {
            let result = port
                .send_ip_frame(frame, packet.authorization, Some(packet.mtu_budget))
                .await;
            let _ = reply.send(result.map_err(runtime_io));
        } else {
            let _ = port
                .enqueue_ip_frame(frame, packet.authorization, Some(packet.mtu_budget))
                .await;
        }
    }
}

async fn send_control(
    port: &FramePort,
    frame: OwnedFrame,
    authorization: Option<u64>,
) -> Result<(), RuntimeError> {
    match port.send_ip_frame(frame, authorization, None).await {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incoming_unicast_ip_refreshes_matching_live_neighbor_only() {
        let mut adapter = Adapter::default();
        let local_mac = [2, 0, 0, 0, 0, 1];
        let peer_mac = [2, 0, 0, 0, 0, 2];
        let other_mac = [2, 0, 0, 0, 0, 3];
        let peer_ip: IpAddr = "10.23.0.2".parse().unwrap();
        let now = Instant::now();
        let soon = now + Duration::from_secs(5);
        adapter.neighbors.insert(peer_ip, (peer_mac, soon));

        // Mismatched source MAC, non-local destination MAC, and non-owned destination IP must not refresh.
        adapter.refresh_neighbor(true, local_mac, local_mac, peer_ip, other_mac, now);
        assert_eq!(adapter.neighbors[&peer_ip].1, soon);
        adapter.refresh_neighbor(true, other_mac, local_mac, peer_ip, peer_mac, now);
        assert_eq!(adapter.neighbors[&peer_ip].1, soon);
        adapter.refresh_neighbor(false, local_mac, local_mac, peer_ip, peer_mac, now);
        assert_eq!(adapter.neighbors[&peer_ip].1, soon);

        // Matching live entry extends by NEIGHBOR_LIFETIME.
        adapter.refresh_neighbor(true, local_mac, local_mac, peer_ip, peer_mac, now);
        assert_eq!(adapter.neighbors[&peer_ip].1, now + NEIGHBOR_LIFETIME);

        // Expired entry must not be resurrected by unicast IP traffic.
        let past = now.checked_sub(Duration::from_secs(1)).unwrap_or(now);
        adapter.neighbors.insert(peer_ip, (peer_mac, past));
        adapter.refresh_neighbor(true, local_mac, local_mac, peer_ip, peer_mac, now);
        assert_eq!(adapter.neighbors[&peer_ip].1, past);
    }
}
