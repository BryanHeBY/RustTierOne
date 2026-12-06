//! Copy native status, topology, network, and peer snapshots into owned Rust values.

use std::collections::BTreeMap;
use std::ffi::{CStr, c_void};
use std::mem::MaybeUninit;
use std::ptr::{self, NonNull};
use std::slice;

use rusttier_sys as ffi;

use crate::{NetworkConfig, PeerInfo, PeerNetworkIp, StateStore, net};

use super::{Error, Node, NodeId, NodeStatus, TopologyStatus};

impl<S: StateStore> Node<S> {
    #[cfg(feature = "peer-speed-test")]
    pub(crate) fn peer_has_network_credentials(&self, peer: u64, network: u64) -> bool {
        // SAFETY: This synchronous query borrows the live node and retains no pointers.
        unsafe { ffi::ZT_RustTier_peerHasNetworkCredentials(self.raw.as_ptr(), peer, network) != 0 }
    }

    /// Report whether the native engine considers this node online.
    pub fn is_online(&self) -> bool {
        self.raw_status().online != 0
    }

    /// Copy the current node status, including its public identity.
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

    pub(crate) fn network_snapshot_revision(&self, network: u64) -> u64 {
        // SAFETY: The handle is live and the owning thread serializes native queries.
        unsafe { ffi::ZT_RustTier_networkSnapshotRevision(self.raw.as_ptr(), network) }
    }

    /// Copy the current configuration for one joined network, if known.
    pub fn network(&self, network: u64) -> Option<NetworkConfig> {
        // SAFETY: A non-null result belongs to this node and contains one initialized config.
        let query = unsafe {
            QueryResult::new(self, ffi::ZT_Node_networkConfig(self.raw.as_ptr(), network))
        }?;
        Some(NetworkConfig::from_native(query.get()))
    }

    /// Copy the native snapshots of all current networks.
    pub fn networks(&self) -> Result<Vec<NetworkConfig>, Error> {
        // SAFETY: A non-null result belongs to this node and owns its initialized network list.
        let query = unsafe { QueryResult::new(self, ffi::ZT_Node_networks(self.raw.as_ptr())) }
            .ok_or(Error::QueryFailed)?;
        let list = query.get();
        // SAFETY: The entries are live until query is dropped. An empty list needs no pointer.
        let entries = unsafe { query.entries(list.networks, list.networkCount as usize) };
        Ok(entries.iter().map(NetworkConfig::from_native).collect())
    }

    /// Copy the node's current peer and path snapshots.
    pub fn peers(&self) -> Result<Vec<PeerInfo>, Error> {
        let mut peers = {
            // SAFETY: A non-null result belongs to this node and owns its initialized peer list.
            let query = unsafe { QueryResult::new(self, ffi::ZT_Node_peers(self.raw.as_ptr())) }
                .ok_or(Error::QueryFailed)?;
            let list = query.get();
            // SAFETY: The entries are live until query is dropped. An empty list needs no pointer.
            let entries = unsafe { query.entries(list.peers, list.peerCount as usize) };
            entries
                .iter()
                .map(PeerInfo::from_native)
                .collect::<Vec<_>>()
        };
        for peer in peers.iter_mut().filter(|peer| peer.bonded) {
            peer.bond_details = self.bond_details(peer.id.as_u64())?;
        }
        Ok(peers)
    }

    /// Copy the current path and bond snapshot for a single known peer.
    pub fn peer(&self, id: u64) -> Result<Option<PeerInfo>, Error> {
        let mut output = MaybeUninit::uninit();
        // SAFETY: The node is live and the output is writable for one peer record.
        match unsafe { ffi::ZT_RustTier_queryPeer(self.raw.as_ptr(), id, output.as_mut_ptr()) } {
            ffi::ZT_RESULT_OK => {
                // SAFETY: OK guarantees the native query initialized the entire record.
                let mut peer = PeerInfo::from_native(unsafe { output.assume_init_ref() });
                if peer.bonded {
                    peer.bond_details = self.bond_details(id)?;
                }
                Ok(Some(peer))
            }
            ffi::ZT_RESULT_OK_IGNORED => Ok(None),
            code => Err(Error::Core(code)),
        }
    }

    /// Read IP ownership claims already received from the requested peers.
    ///
    /// This snapshot contains addresses from valid controller credentials on
    /// authorized networks. An absent entry means no applicable claim is known.
    pub fn peer_network_ips(
        &self,
        peers: &[u64],
    ) -> Result<BTreeMap<u64, Vec<PeerNetworkIp>>, Error> {
        let mut output = BTreeMap::<u64, Vec<PeerNetworkIp>>::new();
        // SAFETY: The input array and output map remain live for the synchronous query.
        let result = unsafe {
            ffi::ZT_RustTier_queryPeerIps(
                self.raw.as_ptr(),
                peers.as_ptr(),
                peers.len(),
                ptr::from_mut(&mut output).cast(),
                Some(copy_peer_ip),
            )
        };
        if result != ffi::ZT_RESULT_OK {
            return Err(Error::Core(result));
        }
        for addresses in output.values_mut() {
            addresses.sort_unstable();
            addresses.dedup();
        }
        Ok(output)
    }
}

unsafe extern "C" fn copy_peer_ip(
    user: *mut c_void,
    peer: u64,
    network: u64,
    address: *const ffi::sockaddr_storage,
) {
    // SAFETY: The query supplies an exclusive output and a live address for this callback.
    let (output, address) = unsafe {
        (
            &mut *user.cast::<BTreeMap<u64, Vec<PeerNetworkIp>>>(),
            &*address,
        )
    };
    if let Some(address) = net::from_native(address) {
        output.entry(peer).or_default().push(PeerNetworkIp {
            address: address.ip(),
            network_id: network,
        });
    }
}

// Native heap queries need the matching free operation even if conversion
// ends early or unwinds. Tying the result to its owner also keeps the handle live.
struct QueryResult<'node, S: StateStore, T> {
    owner: &'node Node<S>,
    raw: NonNull<T>,
}

impl<'node, S: StateStore, T> QueryResult<'node, S, T> {
    // A non-null result must be initialized and owned by this query's node.
    unsafe fn new(owner: &'node Node<S>, raw: *mut T) -> Option<Self> {
        Some(Self {
            owner,
            raw: NonNull::new(raw)?,
        })
    }

    fn get(&self) -> &T {
        // SAFETY: The allocation is live until this query is dropped.
        unsafe { self.raw.as_ref() }
    }

    // A nonempty array must point to initialized contiguous entries owned by this result.
    unsafe fn entries<E>(&self, entries: *const E, count: usize) -> &[E] {
        if count == 0 {
            &[]
        } else {
            // SAFETY: The caller supplies entries stored in this query's allocation.
            unsafe { slice::from_raw_parts(entries, count) }
        }
    }
}

impl<S: StateStore, T> Drop for QueryResult<'_, S, T> {
    fn drop(&mut self) {
        // SAFETY: The native query allocation belongs to this still-live node.
        unsafe {
            ffi::ZT_Node_freeQueryResult(self.owner.raw.as_ptr(), self.raw.as_ptr().cast());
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
