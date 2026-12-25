//! Embed the ZeroTier One protocol core in a Rust application.
//!
//! Start with [`NodeRuntime`] to run the node on its own thread. The caller
//! supplies a [`StateStore`] and a [`WireTransport`]. Use [`NodeHandle`] for
//! membership and status and open a [`FramePort`] for Ethernet frames or an
//! [`IpPort`] for bare IP packets on an existing TUN device.
//!
//! Use [`Node`] with a synchronous [`Host`] if the application already owns
//! the event loop and drives the protocol timers and underlay itself.
//!
//! # Start an asynchronous node
//!
//! ```no_run
//! use rusttier::{DirectoryStateStore, NodeOptions, NodeRuntime, UdpTransport};
//! use tokio::net::UdpSocket;
//!
//! # #[tokio::main(flavor = "current_thread")]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let store = DirectoryStateStore::open("./node-state")?;
//! let udp = UdpSocket::bind("0.0.0.0:0").await?;
//! let runtime = NodeRuntime::start(store, UdpTransport(udp), NodeOptions::default()).await?;
//! println!("ZeroTier address: {}", runtime.handle().id());
//! runtime.shutdown().await?;
//! # Ok(())
//! # }
//! ```

#![warn(missing_docs)]

mod bond;
mod host;
#[cfg(feature = "hosted-service-ports")]
pub mod hosted_service_ports;
mod identity;
mod ip;
mod managed_ip;
mod metrics;
mod moon;
#[cfg(feature = "moon-endpoints")]
mod moon_diagnostic;
mod moon_endpoints;
#[cfg(feature = "moon-endpoints")]
mod moon_tcp;
mod net;
mod node;
#[cfg(feature = "hosted-sdk")]
mod owned_ip_ingress;
#[cfg(feature = "peer-display-names")]
mod peer_display_names;
#[cfg(feature = "peer-speed-test")]
mod peer_speed_test;
mod runtime;
mod state;
mod transport;

pub use bond::{
    BondConfig, BondDetails, BondLink, BondLinkQuality, BondLinkSelection, BondPathMetrics,
    BondPolicy, BondProfile, MAX_BOND_MTU, MIN_BOND_MTU, SocketInfo,
};
pub use host::{
    AddressPrefix, DirectUserMessage, DirectUserMessagePath, EthernetFrame, Host, ManagedDns,
    ManagedRoute, MulticastSubscription, NetworkConfig, NetworkSso, NetworkStatus, NodeEvent,
    OidcChallenge, PathFamily, PeerInfo, PeerNetworkIp, PeerPath, PeerRole, PortOperation,
    RemoteTrace, UserMessage, WirePacket,
};
pub use identity::Identity;
pub use ip::{IpPort, IpSendPermit, IpSender, ReceivedIpPacket};
#[doc(hidden)]
pub use managed_ip::ManagedIpSchedule;
pub use managed_ip::{ManagedIpPlan, ManagedIpRoute};
pub use metrics::{TransportMetrics, export_metrics};
pub use moon::{
    ManagedMoon, Moon, MoonRoot, WORLD_KEY_SIZE, WORLD_MAX_SIZE, WorldSigningKey, WorldType,
    default_moon_id, moon_id, sign_world, sign_world_with_endpoints,
};
#[cfg(feature = "moon-endpoints")]
pub use moon_diagnostic::MoonDiagnosticError;
#[cfg(feature = "moon-endpoints")]
pub use moon_endpoints::ResolvedMoonEndpoint;
pub use moon_endpoints::{MoonEndpoint, MoonEndpointHost, MoonTransport};
#[cfg(all(feature = "moon-endpoints", feature = "speed-diagnostics"))]
pub use moon_tcp::MoonTcpQueueStats;
#[cfg(feature = "moon-endpoints")]
pub use moon_tcp::{MoonTcpStreams, MoonTcpTransport};
pub use net::{
    AddressScope, MAX_PHYSICAL_PATHS, PhysicalPathConfig, address_scope, is_global_underlay_address,
};
pub use node::{Error, NetworkMembership, Node, NodeId, NodeOptions, NodeStatus, TopologyStatus};
#[cfg(feature = "hosted-service-ports")]
pub use owned_ip_ingress::ServiceReplyAuthority;
#[cfg(feature = "hosted-sdk")]
pub use owned_ip_ingress::{OwnedIpFrame, OwnedIpOrigin};
#[cfg(feature = "peer-display-names")]
pub use peer_display_names::{DisplayedPeerName, PeerDisplayNameConfig, PeerNameSource};
#[cfg(all(feature = "moon-endpoints", feature = "peer-speed-test"))]
pub use peer_speed_test::{MoonMeasurementResult, MoonSpeedTestResult, MoonSpeedTestTarget};
#[cfg(feature = "peer-speed-test")]
pub use peer_speed_test::{
    PeerMeasurementMode, PeerMeasurementObserver, PeerMeasurementResult, PeerSpeedTestDirection,
    PeerSpeedTestError, PeerSpeedTestOptions, PeerSpeedTestPhase, PeerSpeedTestProgress,
    PeerSpeedTestResult, PeerSpeedTestSupport,
};
#[cfg(feature = "hosted-sdk")]
pub use runtime::owned_ingress::{OwnedIpInbox, OwnedIpRoute, OwnedIpSubscription};
pub use runtime::{
    FramePort, FrameSender, NodeHandle, NodeRuntime, OwnedFrame, ReceivedFrame, RuntimeError,
    RuntimeEvent, RuntimeQueueStats,
};
#[doc(hidden)]
pub use state::directory_watch::{StateDirectoryWatch, is_state_alias};
#[doc(hidden)]
pub use state::files as state_files;
pub use state::{DirectoryStateStore, StateKey, StateStore};
pub use transport::{
    IncomingPacket, OutgoingPacket, UdpTransport, WireTransport, configure_udp_socket, receive_udp,
};
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub use transport::{is_overlay_interface, udp_endpoint_candidates, watch_udp_endpoints};

/// Version of the linked ZeroTier One protocol core.
pub fn core_version() -> (i32, i32, i32) {
    let (mut major, mut minor, mut revision) = (0, 0, 0);
    // SAFETY: Each argument points to a separate writable C integer.
    unsafe { rusttier_sys::ZT_version(&mut major, &mut minor, &mut revision) };
    (major, minor, revision)
}

#[cfg(all(target_os = "android", feature = "speed-diagnostics"))]
#[doc(hidden)]
pub use peer_speed_test::{AndroidSequenceCapture, arm_android_sequence};
