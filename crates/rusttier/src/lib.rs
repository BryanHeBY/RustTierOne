//! Safe host interfaces for the vendored ZeroTier One core.

mod bond;
mod host;
mod identity;
mod ip;
mod metrics;
mod moon;
mod net;
mod node;
mod runtime;
mod state;
mod transport;

pub use bond::{
    BondConfig, BondDetails, BondLink, BondLinkQuality, BondLinkSelection, BondPathMetrics,
    BondPolicy, BondProfile, SocketInfo,
};
pub use host::{
    AddressPrefix, EthernetFrame, Host, ManagedDns, ManagedRoute, MulticastSubscription,
    NetworkConfig, NetworkSso, NetworkStatus, NodeEvent, OidcChallenge, PathFamily, PeerInfo,
    PeerPath, PeerRole, PortOperation, RemoteTrace, UserMessage, WirePacket,
};
pub use identity::Identity;
pub use ip::{IpPort, IpSender, ReceivedIpPacket};
pub use metrics::{TransportMetrics, export_metrics};
pub use moon::{Moon, MoonRoot, WORLD_KEY_SIZE, WorldSigningKey, WorldType, moon_id, sign_world};
pub use net::{
    AddressScope, MAX_PHYSICAL_PATHS, PhysicalPathConfig, address_scope, is_global_underlay_address,
};
pub use node::{Error, Node, NodeId, NodeOptions, NodeStatus, TopologyStatus};
pub use runtime::{
    FramePort, FrameSender, NodeHandle, NodeRuntime, OwnedFrame, ReceivedFrame, RuntimeError,
    RuntimeEvent,
};
pub use state::{DirectoryStateStore, StateKey, StateStore};
pub use transport::{IncomingPacket, OutgoingPacket, UdpTransport, WireTransport};

/// Version of the linked ZeroTier One protocol core.
pub fn core_version() -> (i32, i32, i32) {
    let (mut major, mut minor, mut revision) = (0, 0, 0);
    // SAFETY: Each argument points to a separate writable C integer.
    unsafe { rusttier_sys::ZT_version(&mut major, &mut minor, &mut revision) };
    (major, minor, revision)
}
