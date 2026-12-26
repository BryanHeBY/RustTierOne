//! Host-facing IP packet ports for caller-owned TUN devices and userspace stacks.

mod adapter;
mod neighbor;
pub(crate) use neighbor::{multicast_mac, resolution_group};

use std::collections::BTreeSet;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::runtime::{AuthorizedPacket, IpMtu, PacketDelivery, PortToken, ip_mtu_allows};
use crate::{AddressPrefix, FramePort, NetworkConfig, RuntimeError};
use neighbor::link_local;

const QUEUE_CAPACITY: usize = 256;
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
        Self::with_initial_addresses(port, None)
    }

    pub(crate) fn with_initial_addresses(
        port: FramePort,
        local: Option<Vec<AddressPrefix>>,
    ) -> Self {
        let configuration = port.configuration();
        let token = port.token();
        let (outgoing, requests) = mpsc::channel(QUEUE_CAPACITY);
        let (received, incoming) = mpsc::channel(QUEUE_CAPACITY);
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(adapter::run(port, requests, received, stopped, local));
        Self {
            sender: IpSender { outgoing, token },
            incoming,
            configuration,
            stop: Some(stop),
            task,
        }
    }

    /// Clone a sender that shares this port's outgoing queue and authorization.
    pub fn sender(&self) -> IpSender {
        self.sender.clone()
    }

    /// Subscribe to the live network configuration of this IP port.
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
        Some(self.guard(packet))
    }

    /// Attempt to read a guarded IP packet without waiting.
    /// Returns `WouldBlock` for an empty queue and `BrokenPipe` at EOF.
    pub fn try_receive_guarded(&mut self) -> io::Result<ReceivedIpPacket> {
        loop {
            let packet = self.incoming.try_recv().map_err(|error| match error {
                mpsc::error::TryRecvError::Empty => io::ErrorKind::WouldBlock,
                mpsc::error::TryRecvError::Disconnected => io::ErrorKind::BrokenPipe,
            })?;
            if self.can_receive(&packet) {
                return Ok(self.guard(packet));
            }
        }
    }

    fn guard(&self, packet: AuthorizedPacket<Vec<u8>>) -> ReceivedIpPacket {
        ReceivedIpPacket {
            packet: packet.payload,
            delivery: PacketDelivery::new(
                packet.authorization,
                &self.sender.token,
                &self.configuration,
                Some(packet.mtu_budget),
            ),
        }
    }

    async fn receive_authorized(&mut self) -> Option<AuthorizedPacket<Vec<u8>>> {
        while let Some(packet) = self.incoming.recv().await {
            if self.can_receive(&packet) {
                return Some(packet);
            }
        }
        None
    }

    fn can_receive(&self, packet: &AuthorizedPacket<Vec<u8>>) -> bool {
        ip_mtu_allows(self.configuration.borrow().as_ref(), packet.payload.len())
            && self.sender.token.authorization() == Some(packet.authorization)
            && packet.mtu_budget.allows(packet.payload.len())
    }

    /// Release the multicast subscriptions and its frame port. This also
    /// succeeds when leaving the network has already closed the port.
    pub async fn shutdown(mut self) -> Result<(), RuntimeError> {
        self.request_shutdown();
        self.wait_for_shutdown().await
    }

    /// Await the adapter's terminal result once. A canceled wait can be retried.
    pub async fn wait_for_shutdown(&mut self) -> Result<(), RuntimeError> {
        (&mut self.task).await.map_err(io::Error::other)?
    }

    /// Invalidate delivery immediately and request release of the frame port.
    pub fn request_shutdown(&mut self) {
        if let Some(stop) = self.stop.take() {
            self.sender.token.retire();
            let _ = stop.send(());
        }
    }
}

impl Drop for IpPort {
    fn drop(&mut self) {
        self.request_shutdown();
    }
}

/// A complete IPv4 or IPv6 packet with its overlay delivery authorization.
pub struct ReceivedIpPacket {
    packet: Vec<u8>,
    delivery: PacketDelivery,
}

impl ReceivedIpPacket {
    /// Borrow the complete IP packet.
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

/// A reserved slot in an [`IpPort`]'s outgoing queue for cancel-safe backpressure.
pub struct IpSendPermit<'a> {
    permit: mpsc::Permit<'a, Command>,
    token: &'a Arc<PortToken>,
}

impl IpSendPermit<'_> {
    /// Submit a packet into the reserved outgoing slot without blocking.
    pub fn send(self, packet: Vec<u8>, gateway: Option<IpAddr>) {
        self.permit.send(Command::Send(Packet {
            packet,
            via: gateway,
            authorization: self.token.authorization(),
            mtu_budget: self.token.mtu_budget(),
            reply: None,
        }));
    }
}

/// A cloneable handle for sending packets and configuring their IP port.
#[derive(Clone)]
pub struct IpSender {
    outgoing: mpsc::Sender<Command>,
    token: Arc<PortToken>,
}

impl IpSender {
    /// Invalidate packets queued for a previous host device, including guarded
    /// packets already held by its writer. Use this when replacing a TUN even
    /// if its overlay addresses stay the same. The port stays open, and its
    /// network authorization is unchanged. Packets already handed to the
    /// network or host cannot be recalled.
    pub fn invalidate_queued_packets(&self) {
        self.token.invalidate_queued_packets();
    }

    /// Send a complete IPv4 or IPv6 packet to an on-link destination.
    pub async fn send(&self, packet: Vec<u8>) -> io::Result<()> {
        self.request(|reply| {
            Command::Send(Packet {
                packet,
                via: None,
                authorization: self.token.authorization(),
                mtu_budget: self.token.mtu_budget(),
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
                mtu_budget: self.token.mtu_budget(),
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
        self.enqueue_with_authorization(packet, gateway, self.token.authorization())
    }

    /// Try to reserve one outgoing slot without waiting or taking packet ownership.
    ///
    /// On `WouldBlock`, a shared TUN can queue this packet locally and keep
    /// reading other networks. A closed port returns `BrokenPipe`.
    pub fn try_reserve_enqueue(&self) -> io::Result<IpSendPermit<'_>> {
        let permit = self.outgoing.try_reserve().map_err(|error| match error {
            mpsc::error::TrySendError::Full(_) => io::ErrorKind::WouldBlock,
            mpsc::error::TrySendError::Closed(_) => io::ErrorKind::BrokenPipe,
        })?;
        Ok(IpSendPermit {
            permit,
            token: &self.token,
        })
    }

    /// Reserve a slot in the outgoing queue so a caller can await backpressure
    /// inside `tokio::select!` without losing the packet on cancellation.
    pub async fn reserve_enqueue(&self) -> io::Result<IpSendPermit<'_>> {
        let permit = self
            .outgoing
            .reserve()
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        Ok(IpSendPermit {
            permit,
            token: &self.token,
        })
    }

    /// Offer a packet without waiting, rejecting a port that is already closed
    /// or unauthorized. Authorization can still expire after successful admission.
    pub fn try_enqueue_authorized(
        &self,
        packet: Vec<u8>,
        gateway: Option<IpAddr>,
    ) -> io::Result<()> {
        let authorization = self.token.authorization();
        if authorization.is_none() {
            return Err(if self.token.is_retired() || self.outgoing.is_closed() {
                io::ErrorKind::BrokenPipe
            } else {
                io::ErrorKind::PermissionDenied
            }
            .into());
        }
        self.enqueue_with_authorization(packet, gateway, authorization)
    }

    fn enqueue_with_authorization(
        &self,
        packet: Vec<u8>,
        gateway: Option<IpAddr>,
        authorization: Option<u64>,
    ) -> io::Result<()> {
        self.outgoing
            .try_send(Command::Send(Packet {
                packet,
                via: gateway,
                authorization,
                mtu_budget: self.token.mtu_budget(),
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
        validate_local_addresses(addresses.as_deref().unwrap_or_default())?;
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

pub(crate) fn validate_local_addresses(addresses: &[AddressPrefix]) -> io::Result<()> {
    if addresses.iter().any(|prefix| {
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
    Ok(())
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
    mtu_budget: IpMtu,
    reply: Option<Reply>,
}

impl Packet {
    fn canceled(&self) -> bool {
        self.reply.as_ref().is_some_and(Reply::is_closed)
    }
}

#[cfg(test)]
pub(crate) fn test_neighbor_probe(address: IpAddr) -> crate::OwnedFrame {
    let mac = [2, 0, 0, 0, 0, 9];
    match address {
        IpAddr::V4(target) => neighbor::ArpMessage {
            reply: false,
            source_mac: mac,
            source_ip: "10.23.0.9".parse().unwrap(),
            target_mac: [0; 6],
            target_ip: target,
        }
        .into_frame(),
        IpAddr::V6(target) => neighbor::solicit(mac, "fd23::9".parse().unwrap(), target),
    }
}
