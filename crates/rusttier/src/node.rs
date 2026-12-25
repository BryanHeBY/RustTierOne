//! Own the native node and expose its synchronous, thread-affine operations.

mod bonding;
mod callbacks;
mod memberships;
mod moons;

mod snapshots;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::ffi::{c_int, c_uint};
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::ptr::{self, NonNull};

use rusttier_sys as ffi;

use callbacks::Callbacks;
pub use memberships::NetworkMembership;

use crate::host::{Detached, encode_mac};
use crate::{AddressPrefix, EthernetFrame, Host, PhysicalPathConfig, StateStore, net};

// Keep the public RuntimeError and C ABI stable. Diagnostics can distinguish
// the selected path's size limit from unrelated InvalidData errors by type.
#[cfg(all(feature = "moon-endpoints", feature = "peer-speed-test"))]
#[derive(Debug)]
pub(crate) struct MoonPathMtuExceeded;

#[cfg(all(feature = "moon-endpoints", feature = "peer-speed-test"))]
impl std::fmt::Display for MoonPathMtuExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Moon diagnostic packet exceeds the selected physical path MTU")
    }
}

#[cfg(all(feature = "moon-endpoints", feature = "peer-speed-test"))]
impl std::error::Error for MoonPathMtuExceeded {}

/// A 40-bit ZeroTier node address.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct NodeId(pub(crate) u64);

impl NodeId {
    /// Return the address as a numeric value.
    pub fn as_u64(self) -> u64 {
        self.0
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:010x}", self.0)
    }
}

/// Host-selected options for the native protocol core.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(not(feature = "peer-speed-test"), derive(Default))]
pub struct NodeOptions {
    /// Enable native encryption for the initial HELLO handshake.
    pub encrypted_hello: bool,
    /// Enable the core's low-bandwidth mode.
    pub low_bandwidth_mode: bool,
    /// Respond to authorized inbound speed tests from the start of the runtime.
    #[cfg(feature = "peer-speed-test")]
    pub peer_speed_test_responder: bool,
}

#[cfg(feature = "peer-speed-test")]
impl Default for NodeOptions {
    fn default() -> Self {
        Self {
            encrypted_hello: false,
            low_bandwidth_mode: false,
            peer_speed_test_responder: true,
        }
    }
}

impl NodeOptions {
    fn native(self) -> ffi::ZT_Node_Config {
        ffi::ZT_Node_Config {
            enableEncryptedHello: c_int::from(self.encrypted_hello),
            lowBandwidthMode: c_int::from(self.low_bandwidth_mode),
        }
    }
}

/// An owned snapshot of the local node's identity and connectivity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeStatus {
    /// The local ZeroTier address.
    pub id: NodeId,
    /// Whether the core considers the node online.
    pub online: bool,
    /// The serialized public identity without private key material.
    pub public_identity: String,
}

/// The active Planet definition and observed surface addresses.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TopologyStatus {
    /// The ID of the active Planet world.
    pub planet_world_id: u64,
    /// The active Planet definition's timestamp in Unix milliseconds.
    pub planet_world_timestamp: u64,
    /// Underlay socket addresses observed by other nodes.
    pub surface_addresses: Vec<SocketAddr>,
}

/// A failed native node operation or host callback.
#[derive(Debug)]
pub enum Error {
    /// A raw result code from the linked protocol core.
    Core(ffi::ZT_ResultCode),
    /// The constructor returned success without a native node handle.
    NullNode,
    /// A failure loading or persisting host state.
    State(io::Error),
    /// A host callback panicked. The panic was caught before crossing the C ABI.
    HostPanicked,
    /// The stored native identity could not be validated.
    InvalidIdentity,
    /// The core detected a collision with the current node identity.
    IdentityCollision,
    /// A fatal error stopped this node from accepting further operations.
    Halted,
    /// The packet length exceeds the native length field.
    PacketTooLarge,
    /// The native core could not produce the requested snapshot.
    QueryFailed,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Core(code) => write!(formatter, "ZeroTier core returned {code}"),
            Self::NullNode => formatter.write_str("ZeroTier core returned no node"),
            Self::State(error) => write!(formatter, "ZeroTier state callback failed: {error}"),
            Self::HostPanicked => formatter.write_str("ZeroTier host callback panicked"),
            Self::InvalidIdentity => formatter.write_str("invalid ZeroTier private identity"),
            Self::IdentityCollision => formatter.write_str("ZeroTier node identity collision"),
            Self::Halted => formatter.write_str("ZeroTier node halted after a fatal error"),
            Self::PacketTooLarge => formatter.write_str("packet exceeds the native length field"),
            Self::QueryFailed => formatter.write_str("ZeroTier core could not allocate a snapshot"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::State(error) => Some(error),
            _ => None,
        }
    }
}

/// Owns one native node. All calls and callbacks stay on its owner thread.
pub struct Node<S: StateStore> {
    raw: NonNull<ffi::ZT_Node>,
    callbacks: Box<Callbacks<S>>,
    moon_orbits: BTreeMap<u64, moons::Orbit>,
    paused_networks: Option<BTreeMap<u64, String>>,
}

impl<S: StateStore> Node<S> {
    /// Start the core with the host's current time in Unix milliseconds.
    /// Loading an existing identity or creating a new one can block.
    pub fn new(store: S, options: NodeOptions, now_ms: i64) -> Result<Self, Error> {
        Self::with_host(store, Detached, options, now_ms)
    }

    /// Start a node with a host supplying wire and Ethernet port callbacks.
    pub fn with_host(
        store: S,
        host: impl Host + 'static,
        options: NodeOptions,
        now_ms: i64,
    ) -> Result<Self, Error> {
        let mut state = Box::new(Callbacks::new(store, host));
        let callbacks = Callbacks::<S>::vtable();
        let config = options.native();
        let mut raw = ptr::null_mut();
        // SAFETY: The native constructor copies config and callbacks. The
        // boxed user data stays at the same address until the node is deleted.
        let result = unsafe {
            ffi::ZT_Node_new(
                &mut raw,
                &config,
                ptr::from_mut(state.as_mut()).cast(),
                ptr::null_mut(),
                &callbacks,
                now_ms,
            )
        };

        let raw = NonNull::new(raw);
        if state.error.is_some() || result != ffi::ZT_RESULT_OK {
            state.halted = true;
            if let Some(raw) = raw {
                // SAFETY: The constructor returned an owned node and its user
                // data is still valid. No other calls are in progress.
                unsafe { ffi::ZT_Node_delete(raw.as_ptr()) };
            }
            // Deletion can call the store. Preserve its failed state until
            // those callbacks have returned.
            let native_error = match result {
                ffi::ZT_RUSTTIER_RESULT_FATAL_ERROR_INVALID_IDENTITY => Error::InvalidIdentity,
                _ => Error::Core(result),
            };
            return Err(state.error.take().unwrap_or(native_error));
        }
        Ok(Self {
            raw: raw.ok_or(Error::NullNode)?,
            callbacks: state,
            moon_orbits: BTreeMap::new(),
            paused_networks: None,
        })
    }

    /// Return the local ZeroTier address.
    pub fn id(&self) -> NodeId {
        // SAFETY: The node remains live and this call does not retain a pointer.
        NodeId(unsafe { ffi::ZT_Node_address(self.raw.as_ptr()) })
    }

    pub(crate) fn halted(&self) -> bool {
        self.callbacks.halted
    }

    /// Enable the node's synchronous owned-IP ingress callback for hosted single-TUN runtimes.
    #[cfg(feature = "hosted-sdk")]
    pub fn enable_owned_ip_ingress(&mut self) -> Result<(), Error> {
        self.call(|node| {
            // SAFETY: The node is exclusively owned and the callback matches this node's store type.
            unsafe {
                ffi::ZT_RustTier_setOwnedIpIngress(node, Some(callbacks::deliver_owned_ip::<S>));
            }
            ffi::ZT_RESULT_OK
        })
    }

    #[cfg(feature = "hosted-service-ports")]
    pub(crate) fn with_private_service<T>(
        &mut self,
        operation: impl FnOnce(*mut ffi::ZT_Node) -> T,
    ) -> Result<T, Error> {
        if self.callbacks.halted {
            return Err(Error::Halted);
        }
        let result = operation(self.raw.as_ptr());
        if let Some(error) = self.callbacks.error.take() {
            return Err(error);
        }
        Ok(result)
    }

    /// Request membership. The network may still be waiting for authorization.
    pub fn join(&mut self, network: u64) -> Result<(), Error> {
        self.load_paused_networks()?;
        if self.is_paused(network) {
            return self.set_network_enabled(network, true);
        }
        self.join_native(network)
    }

    fn join_native(&mut self, network: u64) -> Result<(), Error> {
        self.call(|node| {
            // SAFETY: The node is exclusively owned for this call and the
            // optional pointers are unused.
            unsafe { ffi::ZT_Node_join(node, network, ptr::null_mut(), ptr::null_mut()) }
        })
    }

    /// Leave the network and retire its persisted membership.
    pub fn leave(&mut self, network: u64) -> Result<(), Error> {
        self.load_paused_networks()?;
        if self.is_paused(network) {
            self.leave_native(network)?;
            self.discard_network_cache(network)?;
            let mut paused = self.paused_networks.clone().unwrap_or_default();
            paused.remove(&network);
            return self.save_paused_networks(paused);
        }
        self.leave_native(network)
    }

    fn leave_native(&mut self, network: u64) -> Result<(), Error> {
        self.call(|node| {
            // SAFETY: The node is exclusively owned for this call.
            unsafe { ffi::ZT_Node_leave(node, network, ptr::null_mut(), ptr::null_mut()) }
        })
    }

    #[cfg(feature = "peer-speed-test")]
    pub(crate) fn speed_test_egress_ready(&self) -> bool {
        self.callbacks.host.speed_test_egress_ready()
    }

    /// Submit a message to the ZeroTier node identified by `destination`.
    /// This uses node-to-node transport without requiring a joined network.
    /// Success means the core accepted the message for sending. Delivery is best effort.
    /// An invalid destination or a message exceeding the native packet capacity is rejected.
    pub fn send_user_message(
        &mut self,
        destination: u64,
        type_id: u64,
        message: &[u8],
    ) -> Result<(), Error> {
        let length = c_uint::try_from(message.len()).map_err(|_| Error::PacketTooLarge)?;
        self.call(|node| {
            // SAFETY: The node is exclusively owned and the payload lives for this call.
            let accepted = unsafe {
                ffi::ZT_Node_sendUserMessage(
                    node,
                    ptr::null_mut(),
                    destination,
                    type_id,
                    message.as_ptr().cast(),
                    length,
                )
            };
            if accepted != 0 {
                ffi::ZT_RESULT_OK
            } else {
                ffi::ZT_RESULT_ERROR_BAD_PARAMETER
            }
        })
    }

    #[cfg(feature = "peer-speed-test")]
    pub(crate) fn prepare_peer_speed_test(
        &mut self,
        peer: u64,
        network: u64,
    ) -> Result<bool, Error> {
        let mut prepared = false;
        self.call(|node| {
            // SAFETY: The live node is exclusively owned and the call retains no pointers.
            prepared = unsafe {
                ffi::ZT_RustTier_preparePeerSpeedTest(node, ptr::null_mut(), peer, network) != 0
            };
            ffi::ZT_RESULT_OK
        })?;
        Ok(prepared)
    }

    /// Ask a known peer for signed membership and address credentials on an active local network.
    /// Read the asynchronous result with [Self::peer_network_ips].
    pub fn request_peer_network_credentials(
        &mut self,
        peer: u64,
        network: u64,
    ) -> Result<bool, Error> {
        let mut requested = false;
        self.call(|node| {
            // SAFETY: The live node is exclusively owned and the call retains no pointers.
            requested = unsafe {
                ffi::ZT_RustTier_requestPeerNetworkCredentials(node, ptr::null_mut(), peer, network)
                    != 0
            };
            ffi::ZT_RESULT_OK
        })?;
        Ok(requested)
    }

    /// Ask the controller of a joined network for fresh configuration.
    pub fn request_network_configuration(&mut self, network: u64) -> Result<(), Error> {
        self.call(|node| {
            // SAFETY: The native node is exclusively owned for this call.
            unsafe { ffi::ZT_RustTier_requestNetworkConfiguration(node, network) }
        })
    }

    /// Apply node options and replace all configured physical paths together.
    pub fn configure_local(
        &mut self,
        options: NodeOptions,
        paths: &[(AddressPrefix, PhysicalPathConfig)],
    ) -> Result<(), Error> {
        let paths = paths
            .iter()
            .map(|&(prefix, config)| {
                let network = net::prefix_to_native(prefix)
                    .ok_or(Error::Core(ffi::ZT_RESULT_ERROR_BAD_PARAMETER))?;
                Ok(ffi::ZT_RustTier_PhysicalPath {
                    network,
                    configuration: config.native(),
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        self.call(|node| {
            // SAFETY: The owner supplies initialized options and a live array for this call.
            unsafe {
                ffi::ZT_RustTier_configureLocal(
                    node,
                    &options.native(),
                    paths.as_ptr(),
                    paths.len(),
                )
            }
        })
    }

    /// Set the native MTU and trust policy for a physical prefix. Pass `None` to remove it.
    pub fn set_physical_path(
        &mut self,
        prefix: AddressPrefix,
        config: Option<PhysicalPathConfig>,
    ) -> Result<(), Error> {
        let prefix =
            net::prefix_to_native(prefix).ok_or(Error::Core(ffi::ZT_RESULT_ERROR_BAD_PARAMETER))?;
        let config = config.map(PhysicalPathConfig::native);
        let config = config.as_ref().map_or(ptr::null(), ptr::from_ref);
        self.call(|node| {
            // SAFETY: The node is exclusively owned and the core copies the prefix and configuration.
            unsafe { ffi::ZT_Node_setPhysicalPathConfiguration(node, &prefix, config) }
        })
    }

    /// Publish the host's current local transport endpoints for peer discovery.
    /// Any unadvertisable endpoint rejects the entire batch. An empty list clears it.
    pub fn set_local_endpoints(&mut self, endpoints: &[SocketAddr]) -> Result<(), Error> {
        self.replace_local_endpoints(endpoints, true)
    }

    pub(crate) fn replace_local_endpoints(
        &mut self,
        endpoints: &[SocketAddr],
        require_all: bool,
    ) -> Result<(), Error> {
        let addresses: Vec<_> = endpoints.iter().copied().map(net::to_native).collect();
        self.call(|node| {
            // SAFETY: The owning thread keeps the complete socket address array live for the call.
            unsafe {
                ffi::ZT_RustTier_replaceLocalInterfaceAddresses(
                    node,
                    addresses.as_ptr(),
                    addresses.len(),
                    i32::from(require_all),
                )
            }
        })
    }

    /// Forget direct paths tied to closed host sockets and re-probe those peers.
    pub fn retire_local_sockets(&mut self, sockets: &[i64], now_ms: i64) -> Result<(), Error> {
        self.call(|node| {
            // SAFETY: The owner keeps the initialized socket IDs live for the entire call.
            unsafe {
                ffi::ZT_RustTier_retireLocalSockets(node, sockets.as_ptr(), sockets.len(), now_ms)
            }
        })
    }

    pub(crate) fn refresh_wire_paths(
        &mut self,
        retired: &[i64],
        endpoints: &[SocketAddr],
        now_ms: i64,
    ) -> Result<(), Error> {
        let ipv4 = endpoints.iter().any(SocketAddr::is_ipv4);
        let ipv6 = endpoints.iter().any(SocketAddr::is_ipv6);
        self.call(|node| {
            // SAFETY: The owner keeps the retired socket slice live for the call.
            unsafe {
                ffi::ZT_RustTier_refreshWirePaths(
                    node,
                    retired.as_ptr(),
                    retired.len(),
                    i32::from(ipv4),
                    i32::from(ipv6),
                    now_ms,
                )
            }
        })
    }

    /// Subscribe to an Ethernet multicast group on a joined network.
    pub fn subscribe_multicast(
        &mut self,
        network: u64,
        group: [u8; 6],
        adi: u32,
    ) -> Result<(), Error> {
        #[cfg(all(target_pointer_width = "64", not(windows)))]
        let adi = u64::from(adi);
        self.call(|node| {
            // SAFETY: The node is exclusively owned for this call.
            unsafe {
                ffi::ZT_Node_multicastSubscribe(
                    node,
                    ptr::null_mut(),
                    network,
                    encode_mac(group),
                    adi,
                )
            }
        })
    }

    /// Remove an Ethernet multicast subscription from a joined network.
    pub fn unsubscribe_multicast(
        &mut self,
        network: u64,
        group: [u8; 6],
        adi: u32,
    ) -> Result<(), Error> {
        #[cfg(all(target_pointer_width = "64", not(windows)))]
        let adi = u64::from(adi);
        self.call(|node| {
            // SAFETY: The node is exclusively owned for this call.
            unsafe { ffi::ZT_Node_multicastUnsubscribe(node, network, encode_mac(group), adi) }
        })
    }

    /// Run due native tasks and return the next Unix millisecond deadline.
    pub fn background_tasks(&mut self, now_ms: i64) -> Result<i64, Error> {
        let mut deadline = now_ms;
        self.call(|node| {
            // SAFETY: The node and deadline are writable for this call.
            unsafe {
                ffi::ZT_Node_processBackgroundTasks(node, ptr::null_mut(), now_ms, &mut deadline)
            }
        })?;
        Ok(deadline)
    }

    /// Process an incoming underlay datagram and let the core update the next task deadline.
    /// The clock and deadline use Unix milliseconds.
    pub fn receive_wire(
        &mut self,
        now_ms: i64,
        socket: i64,
        remote: SocketAddr,
        bytes: &[u8],
        deadline: &mut i64,
    ) -> Result<(), Error> {
        let length = bytes.len().try_into().map_err(|_| Error::PacketTooLarge)?;
        let remote = net::to_native(remote);
        self.call(|node| {
            // SAFETY: The address, packet buffer and deadline live throughout
            // the synchronous call. length describes the entire packet.
            unsafe {
                ffi::ZT_Node_processWirePacket(
                    node,
                    ptr::null_mut(),
                    now_ms,
                    socket,
                    &remote,
                    bytes.as_ptr().cast(),
                    length,
                    deadline,
                )
            }
        })
    }

    /// Submit a host Ethernet frame to a virtual network.
    /// The clock and deadline use Unix milliseconds.
    pub fn send_frame(
        &mut self,
        now_ms: i64,
        network: u64,
        frame: EthernetFrame<'_>,
        deadline: &mut i64,
    ) -> Result<(), Error> {
        let length = frame
            .payload
            .len()
            .try_into()
            .map_err(|_| Error::PacketTooLarge)?;
        self.call(|node| {
            // SAFETY: The frame payload is readable for the synchronous call.
            unsafe {
                ffi::ZT_Node_processVirtualNetworkFrame(
                    node,
                    ptr::null_mut(),
                    now_ms,
                    network,
                    encode_mac(frame.source),
                    encode_mac(frame.destination),
                    frame.ether_type.into(),
                    frame.vlan_id.into(),
                    frame.payload.as_ptr().cast(),
                    length,
                    deadline,
                )
            }
        })
    }

    /// Back off a path's MTU estimate after the underlay reports `EMSGSIZE`.
    pub(crate) fn note_path_mtu_exceeded(
        &mut self,
        socket: i64,
        remote: SocketAddr,
        failed_packet_size: usize,
    ) {
        if self.callbacks.halted {
            return;
        }
        let Ok(length) = u32::try_from(failed_packet_size) else {
            return;
        };
        let address = net::to_native(remote);
        // SAFETY: The node is exclusively owned and `address` lives for this call.
        unsafe {
            ffi::ZT_RustTier_notePathMtuExceeded(self.raw.as_ptr(), socket, &address, length);
        }
    }

    fn call(
        &mut self,
        operation: impl FnOnce(*mut ffi::ZT_Node) -> ffi::ZT_ResultCode,
    ) -> Result<(), Error> {
        if self.callbacks.halted {
            return Err(Error::Halted);
        }
        let result = operation(self.raw.as_ptr());
        if let Some(error) = self.callbacks.error.take() {
            return Err(error);
        }
        // Matches ZT_ResultCode_isFatal in ZeroTierOne.h.
        if (100..1000).contains(&result) {
            self.callbacks.halted = true;
        }
        match result {
            ffi::ZT_RESULT_OK | ffi::ZT_RESULT_OK_IGNORED => Ok(()),
            code => Err(Error::Core(code)),
        }
    }
}

impl<S: StateStore> Drop for Node<S> {
    fn drop(&mut self) {
        // SAFETY: This is the sole owner. Callbacks stay live through deletion.
        unsafe { ffi::ZT_Node_delete(self.raw.as_ptr()) };
    }
}
