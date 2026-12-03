use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_void};
use std::fmt;
use std::io;
use std::mem::MaybeUninit;
use std::net::{IpAddr, SocketAddr};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::{self, NonNull};
use std::slice;

use rusttier_sys as ffi;

use crate::host::{Detached, decode_mac, encode_mac};
use crate::moon::{WORLD_MAX_SIZE, collect_moon, moon_id};
use crate::{
    AddressPrefix, BondConfig, BondDetails, BondPolicy, EthernetFrame, Host, Moon, NetworkConfig,
    NodeEvent, PathFamily, PeerInfo, PhysicalPathConfig, PortOperation, RemoteTrace, StateKey,
    StateStore, UserMessage, WirePacket, net,
};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct NodeId(pub(crate) u64);

impl NodeId {
    pub fn as_u64(self) -> u64 {
        self.0
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:010x}", self.0)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NodeOptions {
    pub encrypted_hello: bool,
    pub low_bandwidth_mode: bool,
}

impl NodeOptions {
    fn native(self) -> ffi::ZT_Node_Config {
        ffi::ZT_Node_Config {
            enableEncryptedHello: c_int::from(self.encrypted_hello),
            lowBandwidthMode: c_int::from(self.low_bandwidth_mode),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeStatus {
    pub id: NodeId,
    pub online: bool,
    pub public_identity: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TopologyStatus {
    pub planet_world_id: u64,
    pub planet_world_timestamp: u64,
    pub surface_addresses: Vec<SocketAddr>,
}

#[derive(Debug)]
pub enum Error {
    Core(ffi::ZT_ResultCode),
    NullNode,
    State(io::Error),
    HostPanicked,
    InvalidIdentity,
    IdentityCollision,
    Halted,
    PacketTooLarge,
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
        let mut state = Box::new(Callbacks {
            store,
            host: Box::new(host),
            error: None,
            halted: false,
        });
        let callbacks = ffi::ZT_Node_Callbacks {
            version: 0,
            statePutFunction: Some(state_put::<S>),
            stateGetFunction: Some(state_get::<S>),
            wirePacketSendFunction: Some(send_wire::<S>),
            virtualNetworkFrameFunction: Some(deliver_frame::<S>),
            virtualNetworkConfigFunction: Some(configure_port::<S>),
            eventCallback: Some(report_event::<S>),
            pathCheckFunction: Some(check_path::<S>),
            pathLookupFunction: Some(lookup_path::<S>),
        };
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
        })
    }

    pub fn id(&self) -> NodeId {
        // SAFETY: The node remains live and this call does not retain a pointer.
        NodeId(unsafe { ffi::ZT_Node_address(self.raw.as_ptr()) })
    }

    pub(crate) fn halted(&self) -> bool {
        self.callbacks.halted
    }

    pub fn is_online(&self) -> bool {
        self.raw_status().online != 0
    }

    pub fn status(&self) -> NodeStatus {
        let status = self.raw_status();
        let public_identity = if status.publicIdentity.is_null() {
            String::new()
        } else {
            // SAFETY: The public identity is NUL-terminated and remains valid
            // for the lifetime of the node. Copy it into owned Rust storage.
            unsafe { CStr::from_ptr(status.publicIdentity) }
                .to_string_lossy()
                .into_owned()
        };
        NodeStatus {
            id: NodeId(status.address),
            online: status.online != 0,
            public_identity,
        }
    }

    fn raw_status(&self) -> ffi::ZT_NodeStatus {
        let mut status = MaybeUninit::<ffi::ZT_NodeStatus>::zeroed();
        // SAFETY: The node is live and status points at compatible storage.
        // The zeroed fallback represents false if native code leaves it alone.
        unsafe {
            ffi::ZT_Node_status(self.raw.as_ptr(), status.as_mut_ptr());
            status.assume_init()
        }
    }

    /// Return the signed planet's identity and the node's observed UDP endpoints.
    pub fn topology_status(&self) -> Result<TopologyStatus, Error> {
        let mut topology = None;
        // SAFETY: The native query invokes the visitor synchronously with a
        // live snapshot while the output is exclusively borrowed.
        let result = unsafe {
            ffi::ZT_RustTier_queryTopology(
                self.raw.as_ptr(),
                ptr::from_mut(&mut topology).cast(),
                Some(copy_topology),
            )
        };
        if result == ffi::ZT_RESULT_OK {
            topology.ok_or(Error::QueryFailed)
        } else {
            Err(Error::Core(result))
        }
    }

    /// Request membership. The network may still be waiting for authorization.
    pub fn join(&mut self, network: u64) -> Result<(), Error> {
        self.call(|node| {
            // SAFETY: The node is exclusively owned for this call and the
            // optional pointers are unused.
            unsafe { ffi::ZT_Node_join(node, network, ptr::null_mut(), ptr::null_mut()) }
        })
    }

    pub fn leave(&mut self, network: u64) -> Result<(), Error> {
        self.call(|node| {
            // SAFETY: The node is exclusively owned for this call.
            unsafe { ffi::ZT_Node_leave(node, network, ptr::null_mut(), ptr::null_mut()) }
        })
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

    /// Save an approved `.moon` trust anchor for a subsequent call to [`Self::orbit`].
    /// Keep an existing definition for the ID, including authenticated updates.
    /// To replace the trust anchor explicitly, call [`Self::deorbit`] first.
    pub fn install_moon(&mut self, world: u64, encoded: &[u8]) -> Result<(), Error> {
        if self.callbacks.halted {
            return Err(Error::Halted);
        }
        if moon_id(encoded)? != world {
            return Err(Error::Core(ffi::ZT_RESULT_ERROR_BAD_PARAMETER));
        }
        let key = StateKey::Moon(world);
        let cached = self
            .callbacks
            .store
            .load_prefix(key, WORLD_MAX_SIZE + 1)
            .map_err(Error::State)?;
        if let Some(cached) = cached {
            match moon_id(&cached) {
                Ok(id) if id == world => return Ok(()),
                Ok(_) | Err(Error::Core(ffi::ZT_RESULT_ERROR_BAD_PARAMETER)) => {}
                Err(error) => return Err(error),
            }
        }
        if self.moons()?.iter().any(|moon| moon.id == world) {
            return Ok(());
        }
        self.callbacks
            .store
            .save(key, Some(encoded))
            .map_err(Error::State)
    }

    pub fn orbit(&mut self, world: u64, seed: Option<u64>) -> Result<(), Error> {
        self.call(|node| {
            // SAFETY: The node is exclusively owned for this call.
            unsafe { ffi::ZT_Node_orbit(node, ptr::null_mut(), world, seed.unwrap_or(0)) }
        })
    }

    pub fn deorbit(&mut self, world: u64) -> Result<(), Error> {
        self.call(|node| {
            // SAFETY: The node is exclusively owned for this call.
            unsafe { ffi::ZT_Node_deorbit(node, ptr::null_mut(), world) }
        })
    }

    /// Copy the signed Moon definitions currently loaded by this node.
    pub fn moons(&self) -> Result<Vec<Moon>, Error> {
        let mut moons = Vec::new();
        // SAFETY: This node is live, and the native query invokes the visitor
        // synchronously while the output vector is exclusively borrowed.
        let result = unsafe {
            ffi::ZT_RustTier_queryMoons(
                self.raw.as_ptr(),
                ptr::from_mut(&mut moons).cast(),
                Some(collect_moon),
            )
        };
        if result != ffi::ZT_RESULT_OK {
            return Err(Error::QueryFailed);
        }
        Ok(moons)
    }

    /// Publish the host's current local transport endpoints for peer discovery.
    pub fn set_local_endpoints(&mut self, endpoints: &[SocketAddr]) -> Result<(), Error> {
        self.call(|node| {
            // SAFETY: The owning thread serializes both operations. The native
            // core copies each address before the temporary sockaddr is dropped.
            unsafe {
                ffi::ZT_Node_clearLocalInterfaceAddresses(node);
                for &endpoint in endpoints {
                    ffi::ZT_Node_addLocalInterfaceAddress(node, &net::to_native(endpoint));
                }
            }
            ffi::ZT_RESULT_OK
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

    /// Replace the bonding configuration with a single default policy.
    pub fn set_bonding_policy(&mut self, policy: BondPolicy) -> Result<(), Error> {
        self.call(|node| {
            // SAFETY: The core stores the callback alongside the node's live host context.
            unsafe { ffi::ZT_RustTier_setBondingPolicy(node, policy as u8, Some(socket_info::<S>)) }
        })
    }

    /// Replace named profiles and peer selections, retaining unaffected bonds.
    pub fn configure_bonding(&mut self, config: &BondConfig) -> Result<(), Error> {
        config.with_native(|config| {
            self.call(|node| {
                // SAFETY: The native call copies the configuration. The callback
                // stays associated with this node's live host context.
                unsafe { ffi::ZT_RustTier_configureBonding(node, config, Some(socket_info::<S>)) }
            })
        })
    }

    /// Read the policy settings of an established bond.
    pub fn bond_details(&self, peer: u64) -> Result<Option<BondDetails>, Error> {
        let mut details = MaybeUninit::uninit();
        // SAFETY: The node is live and the call only writes to the details buffer.
        let result =
            unsafe { ffi::ZT_RustTier_bondDetails(self.raw.as_ptr(), peer, details.as_mut_ptr()) };
        match result {
            ffi::ZT_RESULT_OK => {}
            ffi::ZT_RESULT_OK_IGNORED => return Ok(None),
            code => return Err(Error::Core(code)),
        }
        // SAFETY: The native call initialized all fields on success.
        let details = unsafe { details.assume_init() };
        Ok(Some(BondDetails {
            failover_interval_ms: details.failoverInterval,
            up_delay_ms: details.upDelay,
            down_delay_ms: details.downDelay,
            packets_per_link: details.packetsPerLink,
            link_select_method: details.linkSelectMethod,
        }))
    }

    /// Request rotation of a peer's active-backup bond.
    pub fn rotate_bond(&mut self, peer: u64) -> Result<bool, Error> {
        self.apply_bond_operation(|node| {
            // SAFETY: The node is live and exclusively accessed by its owner.
            unsafe { ffi::ZT_RustTier_rotateBond(node, peer) }
        })
    }

    /// Update the wire MTU of all current bonded paths matching the interface and remote IP.
    pub fn set_bond_mtu(
        &mut self,
        mtu: u16,
        interface: &str,
        remote: IpAddr,
    ) -> Result<bool, Error> {
        let interface =
            CString::new(interface).map_err(|_| Error::Core(ffi::ZT_RESULT_ERROR_BAD_PARAMETER))?;
        let remote = net::to_native(SocketAddr::new(remote, 0));
        self.apply_bond_operation(|node| {
            // SAFETY: The strings and address remain live throughout the call.
            unsafe { ffi::ZT_RustTier_setBondMtu(node, mtu, interface.as_ptr(), &remote) }
        })
    }

    fn apply_bond_operation(
        &mut self,
        operation: impl FnOnce(*mut ffi::ZT_Node) -> u32,
    ) -> Result<bool, Error> {
        let mut applied = false;
        self.call(|node| {
            let result = operation(node);
            applied = result == ffi::ZT_RESULT_OK;
            result
        })?;
        Ok(applied)
    }

    pub fn network(&self, network: u64) -> Option<NetworkConfig> {
        // SAFETY: The query returns either null or an owned native allocation
        // valid until freeQueryResult. Conversion copies everything retained.
        unsafe {
            let raw = NonNull::new(ffi::ZT_Node_networkConfig(self.raw.as_ptr(), network))?;
            let config = NetworkConfig::from_native(raw.as_ref());
            ffi::ZT_Node_freeQueryResult(self.raw.as_ptr(), raw.as_ptr().cast());
            Some(config)
        }
    }

    pub fn networks(&self) -> Result<Vec<NetworkConfig>, Error> {
        // SAFETY: A successful C query owns a list and its initialized
        // contiguous entries until freeQueryResult.
        unsafe {
            let raw =
                NonNull::new(ffi::ZT_Node_networks(self.raw.as_ptr())).ok_or(Error::QueryFailed)?;
            let list = raw.as_ref();
            let entries = slice::from_raw_parts(list.networks, list.networkCount as usize);
            let networks = entries.iter().map(NetworkConfig::from_native).collect();
            ffi::ZT_Node_freeQueryResult(self.raw.as_ptr(), raw.as_ptr().cast());
            Ok(networks)
        }
    }

    pub fn peers(&self) -> Result<Vec<PeerInfo>, Error> {
        // SAFETY: A successful C query owns a list and its initialized
        // contiguous entries until freeQueryResult.
        let mut peers = unsafe {
            let raw =
                NonNull::new(ffi::ZT_Node_peers(self.raw.as_ptr())).ok_or(Error::QueryFailed)?;
            let list = raw.as_ref();
            let entries = slice::from_raw_parts(list.peers, list.peerCount as usize);
            let peers = entries
                .iter()
                .map(PeerInfo::from_native)
                .collect::<Vec<_>>();
            ffi::ZT_Node_freeQueryResult(self.raw.as_ptr(), raw.as_ptr().cast());
            peers
        };
        for peer in peers.iter_mut().filter(|peer| peer.bonded) {
            peer.bond_details = self.bond_details(peer.id.as_u64())?;
        }
        Ok(peers)
    }

    pub fn subscribe_multicast(
        &mut self,
        network: u64,
        group: [u8; 6],
        adi: u32,
    ) -> Result<(), Error> {
        self.call(|node| {
            // SAFETY: The node is exclusively owned for this call.
            unsafe {
                ffi::ZT_Node_multicastSubscribe(
                    node,
                    ptr::null_mut(),
                    network,
                    encode_mac(group),
                    adi.into(),
                )
            }
        })
    }

    pub fn unsubscribe_multicast(
        &mut self,
        network: u64,
        group: [u8; 6],
        adi: u32,
    ) -> Result<(), Error> {
        self.call(|node| {
            // SAFETY: The node is exclusively owned for this call.
            unsafe {
                ffi::ZT_Node_multicastUnsubscribe(node, network, encode_mac(group), adi.into())
            }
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

    fn call(&mut self, operation: impl FnOnce(*mut ffi::ZT_Node) -> u32) -> Result<(), Error> {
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

unsafe extern "C" fn copy_topology(
    user: *mut c_void,
    snapshot: *const ffi::ZT_RustTier_TopologySnapshot,
) {
    // SAFETY: The query supplies a valid output and a live snapshot on this thread.
    let (topology, snapshot) = unsafe { (&mut *user.cast::<Option<TopologyStatus>>(), &*snapshot) };
    let addresses = if snapshot.surfaceAddressCount == 0 {
        &[]
    } else {
        // SAFETY: The native vector remains valid until the visitor returns.
        unsafe {
            slice::from_raw_parts(
                snapshot.surfaceAddresses,
                snapshot.surfaceAddressCount as usize,
            )
        }
    };
    *topology = Some(TopologyStatus {
        planet_world_id: snapshot.planetWorldId,
        planet_world_timestamp: snapshot.planetWorldTimestamp,
        surface_addresses: addresses.iter().filter_map(net::from_native).collect(),
    });
}

impl<S: StateStore> Drop for Node<S> {
    fn drop(&mut self) {
        // SAFETY: This is the sole owner. Callbacks stay live through deletion.
        unsafe { ffi::ZT_Node_delete(self.raw.as_ptr()) };
    }
}

struct Callbacks<S> {
    store: S,
    host: Box<dyn Host>,
    error: Option<Error>,
    halted: bool,
}

impl<S: StateStore> Callbacks<S> {
    /// Run a storage callback and remember the first failure for the caller.
    /// A failed identity load must not lead to replacing the stored identity.
    fn state<T>(&mut self, operation: impl FnOnce(&mut S) -> io::Result<T>) -> Option<T> {
        let result = self.guard(|callbacks| operation(&mut callbacks.store))?;
        match result {
            Ok(value) => Some(value),
            Err(error) => {
                self.fail(Error::State(error));
                None
            }
        }
    }

    fn guard<T>(&mut self, operation: impl FnOnce(&mut Self) -> T) -> Option<T> {
        if self.halted {
            return None;
        }
        match catch_unwind(AssertUnwindSafe(|| operation(self))) {
            Ok(value) => Some(value),
            Err(payload) => {
                self.fail(Error::HostPanicked);
                // An exotic panic payload can itself panic on drop. The
                // callback ABI cannot unwind, so retain it on this path.
                std::mem::forget(payload);
                None
            }
        }
    }

    fn fail(&mut self, error: Error) {
        self.halted = true;
        self.error = Some(error);
    }
}

unsafe extern "C" fn state_get<S: StateStore>(
    _node: *mut ffi::ZT_Node,
    user: *mut c_void,
    _thread: *mut c_void,
    kind: ffi::ZT_StateObjectType,
    ids: *const u64,
    output: *mut c_void,
    capacity: c_uint,
) -> c_int {
    // SAFETY: The ABI supplies a live user context and two object IDs. The
    // caller serializes node operations and callbacks.
    let (state, id) = unsafe { (&mut *user.cast::<Callbacks<S>>(), ids.read()) };
    let Some(key) = StateKey::from_native(kind, id) else {
        return -1;
    };
    let capacity = capacity as usize;
    // The original host reads cache objects up to the native buffer size.
    // Read one extra byte for the private identity so a truncated key fails.
    let limit = capacity.saturating_add(usize::from(key == StateKey::IdentitySecret));
    state
        .state(|store| {
            let Some(bytes) = store.load_prefix(key, limit)? else {
                return Ok(-1);
            };
            if bytes.len() > capacity {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("saved {key:?} exceeds the native buffer"),
                ));
            }
            let size = c_int::try_from(bytes.len()).map_err(io::Error::other)?;
            if !bytes.is_empty() {
                // SAFETY: The callback's output has capacity bytes. The
                // Vec is separately owned by the host for this invocation.
                unsafe {
                    ptr::copy_nonoverlapping(bytes.as_ptr(), output.cast::<u8>(), bytes.len())
                };
            }
            Ok(size)
        })
        .unwrap_or(-1)
}

unsafe extern "C" fn state_put<S: StateStore>(
    _node: *mut ffi::ZT_Node,
    user: *mut c_void,
    _thread: *mut c_void,
    kind: ffi::ZT_StateObjectType,
    ids: *const u64,
    input: *const c_void,
    len: c_int,
) {
    // SAFETY: The callback ABI has the same user context and ID lifetime as
    // state_get. Any input buffer is live for this call.
    let (state, id) = unsafe { (&mut *user.cast::<Callbacks<S>>(), ids.read()) };
    let Some(key) = StateKey::from_native(kind, id) else {
        return;
    };
    state.state(|store| {
        let value = match len {
            -1 => None,
            0 => Some(&[][..]),
            1.. => {
                // SAFETY: The native caller provides len readable bytes.
                Some(unsafe { slice::from_raw_parts(input.cast::<u8>(), len as usize) })
            }
            _ => return Err(io::Error::other("invalid native state length")),
        };
        store.save(key, value)
    });
}

unsafe extern "C" fn send_wire<S: StateStore>(
    _: *mut ffi::ZT_Node,
    user: *mut c_void,
    _: *mut c_void,
    socket: i64,
    remote: *const ffi::sockaddr_storage,
    data: *const c_void,
    length: c_uint,
    ttl: c_uint,
) -> c_int {
    // SAFETY: The native callback supplies the live context and an address.
    let (callbacks, remote) = unsafe { (&mut *user.cast::<Callbacks<S>>(), &*remote) };
    let Some(remote) = net::from_native(remote) else {
        return -libc::EAFNOSUPPORT;
    };
    callbacks
        .guard(|callbacks| {
            // SAFETY: The callback payload is readable until it returns.
            let payload = unsafe { payload(data, length) };
            callbacks.host.send_wire(WirePacket {
                socket,
                remote,
                ttl,
                payload,
            })
        })
        .map_or(-libc::EIO, native_result)
}

unsafe extern "C" fn check_path<S: StateStore>(
    _: *mut ffi::ZT_Node,
    user: *mut c_void,
    _: *mut c_void,
    peer: u64,
    socket: i64,
    remote: *const ffi::sockaddr_storage,
) -> c_int {
    // SAFETY: The core passes the node's live context and a readable address.
    let (callbacks, remote) = unsafe { (&mut *user.cast::<Callbacks<S>>(), &*remote) };
    let Some(remote) = net::from_native(remote) else {
        return 0;
    };
    let peer = (peer != 0).then_some(NodeId(peer));
    callbacks
        .guard(|callbacks| callbacks.host.allow_path(peer, socket, remote))
        .map_or(0, c_int::from)
}

unsafe extern "C" fn lookup_path<S: StateStore>(
    _: *mut ffi::ZT_Node,
    user: *mut c_void,
    _: *mut c_void,
    peer: u64,
    family: c_int,
    output: *mut ffi::sockaddr_storage,
) -> c_int {
    let family = match family {
        -1 => PathFamily::Any,
        libc::AF_INET => PathFamily::Ipv4,
        libc::AF_INET6 => PathFamily::Ipv6,
        _ => return 0,
    };
    // SAFETY: The core passes the node's live context and writable storage.
    let callbacks = unsafe { &mut *user.cast::<Callbacks<S>>() };
    let address = callbacks
        .guard(|callbacks| callbacks.host.path_hint(NodeId(peer), family))
        .flatten();
    let Some(address) = address.filter(|&address| family.accepts(address)) else {
        return 0;
    };
    unsafe { output.write(net::to_native(address)) };
    1
}

unsafe extern "C" fn socket_info<S: StateStore>(
    user: *mut c_void,
    socket: u64,
    name: *mut c_char,
    port: *mut u16,
) -> c_int {
    // SAFETY: The native callback supplies the live context and writable output.
    let callbacks = unsafe { &mut *user.cast::<Callbacks<S>>() };
    let Some(info) = callbacks
        .guard(|callbacks| callbacks.host.socket_info(socket))
        .flatten()
    else {
        return 0;
    };
    let name_bytes = info.interface.as_bytes();
    if name_bytes.is_empty()
        || name_bytes.len() >= ffi::ZT_MAX_PHYSIFNAME as usize
        || name_bytes.contains(&0)
    {
        return 0;
    }
    unsafe {
        ptr::copy_nonoverlapping(name_bytes.as_ptr(), name.cast::<u8>(), name_bytes.len());
        name.add(name_bytes.len()).write(0);
        port.write(info.local_port);
    }
    1
}

unsafe extern "C" fn configure_port<S: StateStore>(
    _: *mut ffi::ZT_Node,
    user: *mut c_void,
    _: *mut c_void,
    _: u64,
    _: *mut *mut c_void,
    operation: ffi::ZT_VirtualNetworkConfigOperation,
    config: *const ffi::ZT_VirtualNetworkConfig,
) -> c_int {
    let operation = match operation {
        ffi::ZT_VIRTUAL_NETWORK_CONFIG_OPERATION_UP => PortOperation::Up,
        ffi::ZT_VIRTUAL_NETWORK_CONFIG_OPERATION_CONFIG_UPDATE => PortOperation::Update,
        ffi::ZT_VIRTUAL_NETWORK_CONFIG_OPERATION_DOWN => PortOperation::Down,
        ffi::ZT_VIRTUAL_NETWORK_CONFIG_OPERATION_DESTROY => PortOperation::Destroy,
        _ => return -libc::EINVAL,
    };
    // SAFETY: All port operations supply a configuration valid until return.
    let (callbacks, config) = unsafe { (&mut *user.cast::<Callbacks<S>>(), &*config) };
    callbacks
        .guard(|callbacks| {
            callbacks
                .host
                .configure_port(operation, NetworkConfig::from_native(config))
        })
        .map_or(-libc::EIO, native_result)
}

unsafe extern "C" fn deliver_frame<S: StateStore>(
    _: *mut ffi::ZT_Node,
    user: *mut c_void,
    _: *mut c_void,
    network: u64,
    _: *mut *mut c_void,
    source: u64,
    destination: u64,
    ether_type: c_uint,
    vlan_id: c_uint,
    data: *const c_void,
    length: c_uint,
) {
    // SAFETY: The callback is synchronous with a live, exclusive context.
    let callbacks = unsafe { &mut *user.cast::<Callbacks<S>>() };
    callbacks.guard(|callbacks| {
        // SAFETY: Ethernet bytes are readable for the callback duration.
        let payload = unsafe { payload(data, length) };
        callbacks.host.deliver_frame(
            network,
            EthernetFrame {
                source: decode_mac(source),
                destination: decode_mac(destination),
                ether_type: ether_type as u16,
                vlan_id: vlan_id as u16,
                payload,
            },
        )
    });
}

unsafe extern "C" fn report_event<S: StateStore>(
    _: *mut ffi::ZT_Node,
    user: *mut c_void,
    _: *mut c_void,
    event: ffi::ZT_Event,
    metadata: *const c_void,
) {
    // SAFETY: The user pointer owns the callback context until node deletion.
    let callbacks = unsafe { &mut *user.cast::<Callbacks<S>>() };
    callbacks.guard(|callbacks| match event {
        ffi::ZT_EVENT_USER_MESSAGE if !metadata.is_null() => {
            // SAFETY: This event carries a ZT_UserMessage and readable bytes for this callback.
            unsafe {
                let message = &*metadata.cast::<ffi::ZT_UserMessage>();
                callbacks.host.on_user_message(UserMessage {
                    origin: NodeId(message.origin),
                    type_id: message.typeId,
                    payload: payload(message.data, message.length),
                });
            }
        }
        ffi::ZT_EVENT_TRACE if !metadata.is_null() => {
            // SAFETY: The native trace supplies a NUL-terminated message for this call.
            callbacks
                .host
                .on_trace(unsafe { CStr::from_ptr(metadata.cast()) });
        }
        ffi::ZT_EVENT_REMOTE_TRACE if !metadata.is_null() => {
            // SAFETY: This event carries a ZT_RemoteTrace whose payload lives through the callback.
            let trace = unsafe { &*metadata.cast::<ffi::ZT_RemoteTrace>() };
            if !trace.data.is_null() && (1..=ffi::ZT_MAX_REMOTE_TRACE_SIZE).contains(&trace.len) {
                callbacks.host.on_remote_trace(RemoteTrace {
                    origin: NodeId(trace.origin),
                    payload: unsafe { payload(trace.data.cast(), trace.len) },
                });
            }
        }
        code => {
            let event = match code {
                ffi::ZT_EVENT_UP => NodeEvent::Up,
                ffi::ZT_EVENT_ONLINE => NodeEvent::Online,
                ffi::ZT_EVENT_OFFLINE => NodeEvent::Offline,
                ffi::ZT_EVENT_DOWN => NodeEvent::Down,
                ffi::ZT_EVENT_FATAL_ERROR_IDENTITY_COLLISION => NodeEvent::IdentityCollision,
                _ => return,
            };
            callbacks.host.on_event(event);
            if matches!(event, NodeEvent::IdentityCollision) {
                callbacks.fail(Error::IdentityCollision);
            }
        }
    });
}

fn native_result(result: io::Result<()>) -> c_int {
    match result {
        Ok(()) => 0,
        Err(error) => -error
            .raw_os_error()
            .filter(|&code| code > 0)
            .unwrap_or(libc::EIO),
    }
}

unsafe fn payload<'a>(data: *const c_void, length: c_uint) -> &'a [u8] {
    if length == 0 {
        return &[];
    }
    // SAFETY: The caller guarantees length bytes for the returned lifetime.
    unsafe { slice::from_raw_parts(data.cast(), length as usize) }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::*;
    use crate::DirectoryStateStore;

    struct Events(mpsc::Sender<NodeEvent>);

    impl Host for Events {
        fn send_wire(&mut self, _: WirePacket<'_>) -> io::Result<()> {
            Ok(())
        }

        fn deliver_frame(&mut self, _: u64, _: EthernetFrame<'_>) {}

        fn configure_port(&mut self, _: PortOperation, _: NetworkConfig) -> io::Result<()> {
            Ok(())
        }

        fn on_event(&mut self, event: NodeEvent) {
            self.0.send(event).unwrap();
        }
    }

    #[test]
    fn native_identity_collision_halts_the_node_and_notifies_the_host() {
        let home = tempfile::tempdir().unwrap();
        let store = DirectoryStateStore::open(home.path()).unwrap();
        let (events, received) = mpsc::channel();
        let mut node =
            Node::with_host(store, Events(events), NodeOptions::default(), 1000).unwrap();
        let user = ptr::from_mut(node.callbacks.as_mut()).cast();

        let result = node.call(|raw| {
            // SAFETY: This is the live, boxed callback context on the node's owner thread.
            unsafe {
                report_event::<DirectoryStateStore>(
                    raw,
                    user,
                    ptr::null_mut(),
                    ffi::ZT_EVENT_FATAL_ERROR_IDENTITY_COLLISION,
                    ptr::null(),
                );
            }
            ffi::ZT_RESULT_OK
        });
        assert!(matches!(result, Err(Error::IdentityCollision)));
        assert!(
            received
                .try_iter()
                .any(|event| event == NodeEvent::IdentityCollision)
        );
        assert!(matches!(node.background_tasks(1001), Err(Error::Halted)));
    }
}
