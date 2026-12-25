//! Synchronous host callbacks, packet views, and node lifecycle events.

mod snapshot;

use std::ffi::CStr;
use std::io;
use std::net::SocketAddr;

use crate::{NodeId, SocketInfo};

pub use snapshot::{
    AddressPrefix, ManagedDns, ManagedRoute, MulticastSubscription, NetworkConfig, NetworkSso,
    NetworkStatus, OidcChallenge, PeerInfo, PeerNetworkIp, PeerPath, PeerRole,
};

pub(crate) fn decode_mac(value: u64) -> [u8; 6] {
    let [_, _, a, b, c, d, e, f] = value.to_be_bytes();
    [a, b, c, d, e, f]
}

pub(crate) fn encode_mac([a, b, c, d, e, f]: [u8; 6]) -> u64 {
    u64::from_be_bytes([0, 0, a, b, c, d, e, f])
}

/// A request from the native core to create, update, or remove a host port.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PortOperation {
    /// Bring the virtual port up.
    Up,
    /// Apply a new configuration to the virtual port.
    Update,
    /// Bring the virtual port down.
    Down,
    /// Release resources for the virtual port.
    Destroy,
}

/// A lifecycle event emitted on the native node's owner thread.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NodeEvent {
    /// The node has started.
    Up,
    /// The core considers the node online.
    Online,
    /// The core considers the node offline.
    Offline,
    /// The node is shutting down.
    Down,
    /// The core detected another node using the local identity's address.
    IdentityCollision,
}

/// An authenticated node-to-node application message. The sender may be any
/// ZeroTier node that can reach this node. Applications enforce their own policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserMessage<'a> {
    /// The authenticated source node.
    pub origin: NodeId,
    /// The application-defined message type.
    pub type_id: u64,
    /// The application bytes, borrowed for the callback.
    pub payload: &'a [u8],
}

/// The exact physical route observed on a key-authenticated direct message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DirectUserMessagePath {
    /// The authenticated source node.
    pub origin: NodeId,
    /// The receiving UDP socket or Moon stream ID.
    pub socket: i64,
    /// The physical source address and port.
    pub remote: SocketAddr,
}

/// A key-authenticated message received directly on a Moon speed test path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DirectUserMessage<'a> {
    /// Source information supplied by the actual receiving transport.
    pub path: DirectUserMessagePath,
    /// The application bytes, borrowed for the callback.
    pub payload: &'a [u8],
}

/// A remote trace and its authenticated sender. The payload is untrusted
/// dictionary data without its wire terminator. The host decides whether to parse it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RemoteTrace<'a> {
    /// The authenticated node that sent the trace.
    pub origin: NodeId,
    /// The untrusted trace data, borrowed for the callback.
    pub payload: &'a [u8],
}

/// A borrowed outbound datagram emitted by the native engine.
#[derive(Clone, Copy, Debug)]
pub struct WirePacket<'a> {
    /// Native socket identifier, with -1 selecting an available socket.
    pub socket: i64,
    /// The destination underlay socket address.
    pub remote: SocketAddr,
    /// The requested IPv4 TTL or IPv6 hop limit. Zero uses the transport default.
    pub ttl: u32,
    /// The datagram bytes, borrowed for the callback.
    pub payload: &'a [u8],
}

/// Address family requested by the native engine for a physical path hint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathFamily {
    /// Either IPv4 or IPv6.
    Any,
    /// IPv4 only.
    Ipv4,
    /// IPv6 only.
    Ipv6,
}

impl PathFamily {
    /// Check whether the socket address satisfies this address-family request.
    pub fn accepts(self, address: SocketAddr) -> bool {
        match self {
            Self::Any => true,
            Self::Ipv4 => address.is_ipv4(),
            Self::Ipv6 => address.is_ipv6(),
        }
    }
}

/// A borrowed Ethernet frame with the header represented as separate fields.
#[derive(Clone, Copy, Debug)]
pub struct EthernetFrame<'a> {
    /// The source MAC address.
    pub source: [u8; 6],
    /// The destination MAC address.
    pub destination: [u8; 6],
    /// The host-order Ethernet protocol type.
    pub ether_type: u16,
    /// The native frame's VLAN identifier. Zero denotes an untagged frame.
    pub vlan_id: u16,
    /// The bytes after the Ethernet header.
    pub payload: &'a [u8],
}

/// Synchronous callbacks on the node's owner thread. Borrowed bytes are valid
/// for the duration of the callback. Implementations using async I/O should
/// enqueue owned data and return immediately.
pub trait Host {
    /// Queue a datagram for sending through the indicated physical socket.
    fn send_wire(&mut self, packet: WirePacket<'_>) -> io::Result<()>;

    /// Whether a bulk diagnostic may queue another packet without starving ordinary traffic.
    #[cfg(feature = "peer-speed-test")]
    fn speed_test_egress_ready(&self) -> bool {
        true
    }

    /// Queue a datagram only on the specified underlay, without a relay.
    fn send_direct_wire(&mut self, _packet: WirePacket<'_>) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// Deliver an inbound Ethernet frame to the corresponding host network port.
    fn deliver_frame(&mut self, network: u64, frame: EthernetFrame<'_>);
    /// Deliver an authenticated IPv4 packet to hosted owned-IP ingress. Return `true` if claimed.
    #[cfg(feature = "hosted-sdk")]
    fn deliver_owned_ip(&mut self, _frame: crate::OwnedIpFrame) -> bool {
        false
    }
    /// Apply the requested port operation and report failures to the native engine.
    fn configure_port(&mut self, operation: PortOperation, config: NetworkConfig)
    -> io::Result<()>;

    /// Observe a node lifecycle event.
    fn on_event(&mut self, _event: NodeEvent) {}

    /// Receive a node-to-node application message during the callback.
    fn on_user_message(&mut self, _message: UserMessage<'_>) {}

    /// Receive a Moon speed packet with authenticated physical path information.
    fn on_direct_user_message(&mut self, _message: DirectUserMessage<'_>) {}

    /// Receive a diagnostic from the local native core in a trace-enabled build.
    fn on_trace(&mut self, _message: &CStr) {}

    /// Receive remote trace bytes during the callback.
    fn on_remote_trace(&mut self, _trace: RemoteTrace<'_>) {}

    /// Decide whether the core may learn or probe a physical path.
    fn allow_path(&mut self, _peer: Option<NodeId>, _socket: i64, _remote: SocketAddr) -> bool {
        true
    }

    /// Return a known physical endpoint without blocking the node thread.
    fn path_hint(&mut self, _peer: NodeId, _family: PathFamily) -> Option<SocketAddr> {
        None
    }

    /// Resolve a socket identifier to the physical interface and UDP port.
    fn socket_info(&mut self, _socket: u64) -> Option<SocketInfo> {
        None
    }
}

pub(crate) struct Detached;

impl Host for Detached {
    fn send_wire(&mut self, _: WirePacket<'_>) -> io::Result<()> {
        Err(io::ErrorKind::NotConnected.into())
    }

    fn deliver_frame(&mut self, _: u64, _: EthernetFrame<'_>) {}

    fn configure_port(&mut self, _: PortOperation, _: NetworkConfig) -> io::Result<()> {
        Err(io::ErrorKind::NotConnected.into())
    }
}
