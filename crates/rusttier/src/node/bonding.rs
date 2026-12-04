//! Apply multipath configuration and query bonds on the native node's owner thread.

use std::ffi::CString;
use std::mem::MaybeUninit;
use std::net::{IpAddr, SocketAddr};

use rusttier_sys as ffi;

use crate::{BondConfig, BondDetails, BondPolicy, Error, StateStore, net};

use super::{Node, callbacks::socket_info};

impl<S: StateStore> Node<S> {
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
        operation: impl FnOnce(*mut ffi::ZT_Node) -> ffi::ZT_ResultCode,
    ) -> Result<bool, Error> {
        let mut applied = false;
        self.call(|node| {
            let result = operation(node);
            applied = result == ffi::ZT_RESULT_OK;
            result
        })?;
        Ok(applied)
    }
}
