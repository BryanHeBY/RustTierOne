//! Ethernet packet ports and the authorization state shared with the owner loop.
//!
//! A binding represents one host port for one network. The generation token
//! lets consumers discard packets if authorization changes while they wait.

#[cfg(test)]
mod tests;

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::io;
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, RwLock, Weak};

use tokio::sync::{Notify, mpsc, watch};

use crate::{EthernetFrame, NetworkConfig, NetworkStatus};

use super::{Command, NodeHandle, RuntimeError};

const FRAME_QUEUE_CAPACITY: usize = 256;

/// An owned Ethernet frame with the header represented as separate fields.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnedFrame {
    /// Source MAC address.
    pub source: [u8; 6],
    /// Destination MAC address.
    pub destination: [u8; 6],
    /// Ethernet protocol type in host byte order.
    pub ether_type: u16,
    /// Virtual LAN identifier. Zero denotes an untagged frame.
    pub vlan_id: u16,
    /// The data after the Ethernet header.
    pub payload: Vec<u8>,
}

impl OwnedFrame {
    /// Number of bytes in a raw Ethernet frame's base header.
    pub const ETHERNET_HEADER_LEN: usize = 14;

    /// Read a raw Ethernet frame, keeping any inline VLAN tag in the wire bytes.
    pub fn from_ethernet_bytes(bytes: &[u8]) -> Option<Self> {
        let (header, payload) = bytes.split_first_chunk::<{ Self::ETHERNET_HEADER_LEN }>()?;
        Some(Self {
            destination: header[..6].try_into().unwrap(),
            source: header[6..12].try_into().unwrap(),
            ether_type: u16::from_be_bytes([header[12], header[13]]),
            vlan_id: 0,
            payload: payload.to_vec(),
        })
    }

    /// Write the base Ethernet header, preserving the original byte order.
    pub fn ethernet_header(&self) -> [u8; Self::ETHERNET_HEADER_LEN] {
        let mut header = [0; Self::ETHERNET_HEADER_LEN];
        header[..6].copy_from_slice(&self.destination);
        header[6..12].copy_from_slice(&self.source);
        header[12..].copy_from_slice(&self.ether_type.to_be_bytes());
        header
    }

    fn from_borrowed(frame: EthernetFrame<'_>) -> Self {
        Self {
            source: frame.source,
            destination: frame.destination,
            ether_type: frame.ether_type,
            vlan_id: frame.vlan_id,
            payload: frame.payload.to_vec(),
        }
    }

    pub(super) fn as_borrowed(&self) -> EthernetFrame<'_> {
        EthernetFrame {
            source: self.source,
            destination: self.destination,
            ether_type: self.ether_type,
            vlan_id: self.vlan_id,
            payload: &self.payload,
        }
    }
}

/// The host's Ethernet endpoint for one virtual network.
///
/// Dropping this port invalidates queued frames and retires its cloneable
/// senders. The owner thread then releases any port-scoped subscriptions.
pub struct FramePort {
    sender: FrameSender,
    frames: FrameQueue,
    configuration: watch::Receiver<Option<NetworkConfig>>,
}

impl FramePort {
    /// Subscribe to the current network configuration and authorization changes.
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
                Some(packet.mtu_budget),
            ),
        })
    }

    /// Submit an authorized frame to the node. As with [`FrameSender::send`],
    /// success confirms local processing only.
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
        mtu_budget: Option<IpMtu>,
    ) -> Result<(), RuntimeError> {
        self.sender
            .send_authorized(frame, authorization, true, mtu_budget)
            .await
    }

    pub(crate) async fn enqueue_ip_frame(
        &self,
        frame: OwnedFrame,
        authorization: Option<u64>,
        mtu_budget: Option<IpMtu>,
    ) -> Result<(), RuntimeError> {
        self.sender
            .enqueue_authorized(frame, authorization, true, mtu_budget)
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
    /// Borrow the received frame before checking its delivery authorization.
    pub fn frame(&self) -> &OwnedFrame {
        &self.frame
    }

    /// Check just before submitting the frame to a host device. A subsequent
    /// grant cannot make a frame valid again after its authorization expires.
    pub fn is_authorized(&self) -> bool {
        self.delivery.is_valid(None)
    }

    /// Check authorization and the Ethernet payload against the smallest
    /// network MTU since admission. A later increase cannot revive a stale
    /// frame held while a TAP was blocked.
    pub fn is_deliverable(&self) -> bool {
        self.delivery.is_valid(Some(self.frame.payload.len()))
    }

    /// Wait for authorization loss, an incompatible MTU, or port closure.
    pub async fn invalidated(&self) {
        self.delivery
            .invalidated(Some(self.frame.payload.len()))
            .await;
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
    mtu_budget: Option<IpMtu>,
}

impl PacketDelivery {
    pub(crate) fn new(
        generation: u64,
        token: &Arc<PortToken>,
        configuration: &watch::Receiver<Option<NetworkConfig>>,
        mtu_budget: Option<IpMtu>,
    ) -> Self {
        Self {
            generation,
            token: token.clone(),
            configuration: configuration.clone(),
            mtu_budget,
        }
    }

    pub(crate) fn is_valid(&self, ip_length: Option<usize>) -> bool {
        self.configuration.has_changed().is_ok()
            && ip_length
                .is_none_or(|length| ip_mtu_allows(self.configuration.borrow().as_ref(), length))
            && self.token.authorization() == Some(self.generation)
            && ip_length.is_none_or(|length| {
                self.mtu_budget
                    .as_ref()
                    .is_none_or(|budget| budget.allows(length))
            })
    }

    pub(crate) async fn invalidated(&self, ip_length: Option<usize>) {
        let mut configuration = self.configuration.clone();
        loop {
            // Subscribe before checking the generation. A host may replace a
            // device without changing any controller configuration.
            let retired = self.token.retired.notified();
            let rebound = self.token.rebound.notified();
            if !self.is_valid(ip_length) {
                return;
            }
            tokio::select! {
                () = retired => return,
                () = rebound => {},
                result = configuration.changed() => if result.is_err() { return; },
            }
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
    ///
    /// A single submission can fan out, fragment or wait for a peer path.
    /// Success does not acknowledge physical delivery. Inspect [`NodeHandle::queue_stats`]
    /// for callback rejections and subsequent transport failures. Retrying a whole
    /// frame after a partial fan-out can duplicate traffic on a healthy path.
    pub async fn send(&self, frame: OwnedFrame) -> Result<(), RuntimeError> {
        self.send_authorized(frame, self.token.authorization(), false, None)
            .await
    }

    async fn send_authorized(
        &self,
        frame: OwnedFrame,
        authorization: Option<u64>,
        limit_to_mtu: bool,
        mtu_budget: Option<IpMtu>,
    ) -> Result<(), RuntimeError> {
        if !(limit_to_mtu && mtu_budget.is_none()) {
            self.node.wait_tx_ready(self.network, &self.token).await?;
        }
        self.node
            .request(|reply| Command::Frame {
                network: self.network,
                token: self.token.clone(),
                authorization,
                frame,
                limit_to_mtu,
                mtu_budget,
                reply: Some(reply),
            })
            .await
    }

    async fn enqueue_authorized(
        &self,
        frame: OwnedFrame,
        authorization: Option<u64>,
        limit_to_mtu: bool,
        mtu_budget: Option<IpMtu>,
    ) -> Result<(), RuntimeError> {
        self.node.wait_tx_ready(self.network, &self.token).await?;
        self.node
            .commands
            .send(Command::Frame {
                network: self.network,
                token: self.token.clone(),
                authorization,
                frame,
                limit_to_mtu,
                mtu_budget,
                reply: None,
            })
            .await
            .map_err(|_| RuntimeError::Closed)
    }
}

pub(crate) struct PortToken {
    // Odd generations authorize delivery. Incrementing across a revoke and
    // grant produces a new token value for every queued packet to check.
    generation: AtomicU64,
    mtu: RwLock<MtuLimits>,
    pub(crate) retired: Notify,
    rebound: Notify,
}

impl PortToken {
    // This even generation permanently retires the port without authorizing delivery.
    const RETIRED: u64 = u64::MAX - 1;

    fn new(authorized: bool) -> Self {
        Self {
            generation: AtomicU64::new(u64::from(authorized)),
            mtu: RwLock::new(MtuLimits::default()),
            retired: Notify::new(),
            rebound: Notify::new(),
        }
    }

    pub(crate) fn authorization(&self) -> Option<u64> {
        // Odd generations authorize delivery. A revoke and subsequent grant
        // advance the generation so frames queued before the revoke expire.
        let generation = self.generation.load(Ordering::Acquire);
        (generation & 1 != 0).then_some(generation)
    }

    fn advance_authorization(&self) {
        // Retry across concurrent host rebinds, never across retirement.
        self.advance_generation(1);
    }

    pub(crate) fn invalidate_queued_packets(&self) {
        // Preserve the controller's authorization bit. The same generation
        // guards frame delivery, IP queues and pending neighbor resolution.
        self.advance_generation(2);
        self.rebound.notify_waiters();
    }

    fn advance_generation(&self, step: u64) {
        let mut current = self.generation.load(Ordering::Acquire);
        while current != Self::RETIRED {
            let next = (current + step).min(Self::RETIRED);
            match self.generation.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    if next == Self::RETIRED {
                        self.retired.notify_waiters();
                    }
                    return;
                }
                Err(actual) => current = actual,
            }
        }
    }

    pub(crate) fn retire(&self) {
        if self.generation.swap(Self::RETIRED, Ordering::AcqRel) != Self::RETIRED {
            self.retired.notify_waiters();
        }
    }

    pub(crate) fn is_retired(&self) -> bool {
        self.generation.load(Ordering::Acquire) == Self::RETIRED
    }

    pub(crate) fn mtu_budget(&self) -> IpMtu {
        IpMtu(self.mtu.read().unwrap().current.clone())
    }

    fn set_mtu(&self, mtu: u32) {
        let mut limits = self.mtu.write().unwrap();
        let previous = std::mem::replace(&mut limits.current, Arc::new(AtomicU32::new(mtu)));
        previous.fetch_min(mtu, Ordering::Release);
        limits.previous.retain(|old| {
            old.upgrade().is_some_and(|old| {
                old.fetch_min(mtu, Ordering::Release);
                true
            })
        });
        if Arc::strong_count(&previous) > 1 {
            limits.previous.push(Arc::downgrade(&previous));
        }
    }
}

// A queued packet keeps the smallest MTU seen since admission. A later
// increase permits new packets without reviving an oversized old packet.
pub(crate) struct IpMtu(Arc<AtomicU32>);

impl IpMtu {
    pub(crate) fn allows(&self, length: usize) -> bool {
        length <= self.0.load(Ordering::Acquire) as usize
    }
}

struct MtuLimits {
    current: Arc<AtomicU32>,
    previous: Vec<Weak<AtomicU32>>,
}

impl Default for MtuLimits {
    fn default() -> Self {
        Self {
            current: Arc::new(AtomicU32::new(u32::MAX)),
            previous: Vec::new(),
        }
    }
}

pub(crate) struct AuthorizedPacket<T> {
    pub(crate) authorization: u64,
    pub(crate) mtu_budget: IpMtu,
    pub(crate) payload: T,
}

pub(super) struct PortChannels {
    token: Arc<PortToken>,
    frames: FrameQueue,
    configuration: watch::Receiver<Option<NetworkConfig>>,
}

impl PortChannels {
    pub(super) fn bind(self, node: NodeHandle, network: u64) -> FramePort {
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
    revision: Cell<Option<u64>>,
}

impl PortBinding {
    fn is_owned_by(&self, token: &Arc<PortToken>) -> bool {
        !self.frames.is_closed() && Arc::ptr_eq(token, &self.token)
    }
}

async fn receive_authorized<T>(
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

/// Owner-thread bindings shared by the driver and synchronous native callbacks.
#[derive(Clone, Default)]
pub(super) struct PortRegistry {
    bindings: Rc<RefCell<HashMap<u64, PortBinding>>>,
    pub(super) queues: Arc<super::RuntimeQueueStats>,
    pub(super) fragments: Rc<RefCell<super::worker::LocalFragments>>,
}

impl PortRegistry {
    pub(super) fn deliver_frame(&self, network: u64, frame: EthernetFrame<'_>) {
        if let Some(port) = self.bindings.borrow().get(&network)
            && let Some(authorization) = port.token.authorization()
        {
            // Count queue pressure only after authorization. Reserve before
            // copying so a stalled TAP cannot force allocations on every drop.
            match port.frames.try_reserve() {
                Ok(slot) => slot.send(AuthorizedPacket {
                    authorization,
                    mtu_budget: port.token.mtu_budget(),
                    payload: OwnedFrame::from_borrowed(frame),
                }),
                Err(mpsc::error::TrySendError::Full(())) => {
                    self.queues.rx_full.fetch_add(1, Ordering::Relaxed);
                }
                Err(mpsc::error::TrySendError::Closed(())) => {
                    self.queues.rx_closed.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    pub(super) fn update(&self, config: NetworkConfig) {
        if let Some(port) = self.bindings.borrow().get(&config.id) {
            update_configuration(port, Some(config));
        }
    }

    pub(super) fn refresh(
        &self,
        revision: impl Fn(u64) -> u64,
        config: impl Fn(u64) -> Option<NetworkConfig>,
    ) {
        for (&network, port) in self.bindings.borrow().iter() {
            let next = revision(network);
            if port.revision.get() != Some(next) {
                let snapshot = (next != 0).then(|| config(network)).flatten();
                if snapshot.is_some() || next == 0 {
                    port.revision.set(Some(next));
                }
                update_configuration(port, snapshot);
            }
        }
    }

    pub(super) fn close(&self, network: u64) {
        if let Some(port) = self.bindings.borrow_mut().remove(&network) {
            port.token.retire();
            update_configuration(&port, None);
        }
    }

    pub(super) fn owns(&self, network: u64, token: &Arc<PortToken>) -> bool {
        self.bindings
            .borrow()
            .get(&network)
            .is_some_and(|port| port.is_owned_by(token))
    }

    pub(super) fn reap_closed(&self) -> Vec<u64> {
        let mut closed = Vec::new();
        self.bindings.borrow_mut().retain(|&network, port| {
            let retired = port.frames.is_closed();
            if retired {
                closed.push(network);
            }
            !retired
        });
        closed
    }

    pub(super) fn open(
        &self,
        network: u64,
        config: Option<NetworkConfig>,
        retired_ports: Arc<Notify>,
    ) -> Result<PortChannels, RuntimeError> {
        let mut ports = self.bindings.borrow_mut();
        // Closed ports are reaped before opening another, including their groups.
        if ports.contains_key(&network) {
            return Err(RuntimeError::PortInUse(network));
        }
        let token = Arc::new(PortToken::new(is_authorized(config.as_ref())));
        if let Some(config) = &config {
            token.set_mtu(config.mtu);
        }
        let (frames_tx, frames) = mpsc::channel(FRAME_QUEUE_CAPACITY);
        let (config_tx, configuration) = watch::channel(config);
        ports.insert(
            network,
            PortBinding {
                revision: Cell::default(),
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

    pub(super) fn validate_sender(
        &self,
        network: u64,
        token: &Arc<PortToken>,
        authorization: Option<u64>,
        ip_packet_length: Option<usize>,
    ) -> Result<(), RuntimeError> {
        let ports = self.bindings.borrow();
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
}

fn is_authorized(config: Option<&NetworkConfig>) -> bool {
    config.is_some_and(|config| config.status == NetworkStatus::Ok)
}

fn update_configuration(port: &PortBinding, next: Option<NetworkConfig>) {
    port.configuration.send_if_modified(|current| {
        if *current == next {
            return false;
        }
        if is_authorized(current.as_ref()) != is_authorized(next.as_ref()) {
            port.token.advance_authorization();
        }
        if let Some(next) = next.as_ref()
            && current
                .as_ref()
                .is_none_or(|current| current.mtu != next.mtu)
        {
            port.token.set_mtu(next.mtu);
        }
        *current = next;
        true
    });
}

pub(crate) fn ip_mtu_allows(config: Option<&NetworkConfig>, length: usize) -> bool {
    config.is_some_and(|config| config.status == NetworkStatus::Ok && length <= config.mtu as usize)
}
