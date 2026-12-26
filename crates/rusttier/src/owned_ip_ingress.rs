//! Typed receipt from one native authenticated frame callback.

use std::ffi::c_void;
use std::io;
use std::net::Ipv4Addr;
use std::ptr::NonNull;
use std::sync::Arc;

use rusttier_sys as ffi;

use crate::runtime::owned_ingress::WriteGate;

/// Native-owned IP origin. The metadata is not an independently usable proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OwnedIpOrigin {
    /// The authorized private network.
    pub network: u64,
    /// The network controller.
    pub controller: u64,
    /// The normally authenticated source member.
    pub member: u64,
    /// The node for which this address acceptance was made.
    pub receiver: u64,
    /// The authenticated IPv4 source. Exact routes require direct ownership.
    /// Service policies may also accept a signed gateway for a managed subnet.
    pub source: Ipv4Addr,
    /// The exact current local IPv4 assignment.
    pub destination: Ipv4Addr,
}

struct NativePermit(NonNull<c_void>);

impl NativePermit {
    fn acquire(&self) -> io::Result<WriteLease<'_>> {
        // SAFETY: The retained receipt outlives the acquire and release.
        if unsafe { ffi::ZT_RustTier_acquireOwnedIpIngress(self.0.as_ptr()) } == 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(WriteLease(self))
    }
}

// SAFETY: Retained C++ object with immutable metadata and a synchronized
// gate. No active write lease moves with this owned Rust handle.
unsafe impl Send for NativePermit {}

impl Drop for NativePermit {
    fn drop(&mut self) {
        // SAFETY: The pointer is a uniquely retained native receipt.
        unsafe { ffi::ZT_RustTier_dropOwnedIpIngress(self.0.as_ptr()) };
    }
}

struct WriteLease<'a>(&'a NativePermit);

impl Drop for WriteLease<'_> {
    fn drop(&mut self) {
        let permit = self.0;
        // SAFETY: This is the acquiring call/thread's unique local lease.
        unsafe { ffi::ZT_RustTier_releaseOwnedIpIngress(permit.0.as_ptr()) };
    }
}

/// One source-owned native datagram paired with an opaque revocable receipt.
pub struct OwnedIpFrame {
    origin: OwnedIpOrigin,
    packet: Vec<u8>,
    permit: NativePermit,
    host_gate: Option<Arc<WriteGate>>,
    spent: bool,
}

impl OwnedIpFrame {
    pub(super) unsafe fn from_callback(
        permit: *const c_void,
        metadata: *const ffi::ZT_RustTier_OwnedIpMetadata,
        data: *const u8,
        length: usize,
    ) -> Option<Self> {
        if !(20..=usize::from(u16::MAX)).contains(&length) || data.is_null() {
            return None;
        }
        // SAFETY: Metadata and bytes are borrowed from the same native callback.
        let metadata = unsafe { metadata.as_ref()? };
        let packet = unsafe { std::slice::from_raw_parts(data, length) };
        // SAFETY: This native-produced receipt is alive for the callback.
        let permit = NativePermit(NonNull::new(unsafe {
            ffi::ZT_RustTier_retainOwnedIpIngress(permit)
        })?);
        Some(Self {
            origin: OwnedIpOrigin {
                network: metadata.network,
                controller: metadata.controller,
                member: metadata.member,
                receiver: metadata.receiver,
                source: metadata.source.into(),
                destination: metadata.destination.into(),
            },
            packet: packet.to_vec(),
            permit,
            host_gate: None,
            spent: false,
        })
    }

    pub(crate) fn scope_to(&mut self, gate: Arc<WriteGate>) {
        self.host_gate = Some(gate);
    }

    pub(crate) fn still_native_current(&self) -> bool {
        self.permit.acquire().is_ok()
    }

    pub(crate) fn ip_bytes(&self) -> &[u8] {
        &self.packet
    }

    pub(crate) fn uses_managed_route(&self) -> bool {
        // SAFETY: The retained native receipt owns this immutable property.
        unsafe { ffi::ZT_RustTier_ownedIpUsesManagedRoute(self.permit.0.as_ptr()) != 0 }
    }

    #[cfg(feature = "hosted-service-ports")]
    pub(crate) fn service_reply_authority(&self) -> io::Result<ServiceReplyAuthority> {
        let gate = self
            .host_gate
            .clone()
            .ok_or(io::ErrorKind::PermissionDenied)?;
        // SAFETY: self.permit holds a live reference to this immutable native receipt.
        let pointer = unsafe { ffi::ZT_RustTier_retainOwnedIpIngress(self.permit.0.as_ptr()) };
        let permit = NativePermit(NonNull::new(pointer).ok_or(io::ErrorKind::PermissionDenied)?);
        Ok(ServiceReplyAuthority { permit, gate })
    }

    /// Read the native origin, without conferring any write authority.
    #[must_use]
    pub fn origin(&self) -> OwnedIpOrigin {
        self.origin
    }

    /// Submit the exact bytes once under a current ownership lease.
    /// Only WouldBlock leaves the same receipt available for retry.
    ///
    /// # Safety
    /// The writer submits these exact bytes synchronously to a nonblocking,
    /// independently authorized sink. It may not wait, re-enter the native
    /// runtime, or use this permit for any other packet. The caller must apply
    /// its separate local link and routing guard around the write.
    ///
    /// # Errors
    /// Returns PermissionDenied on expiry, revocation, contention, or reuse;
    /// otherwise returns the synchronous writer's result.
    pub unsafe fn try_write(
        &mut self,
        writer: impl FnOnce(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        self.write_scoped(writer)
    }

    #[cfg(feature = "hosted-service-ports")]
    pub(crate) fn write_mapped_service(
        &mut self,
        address: Ipv4Addr,
        port: u16,
        writer: impl FnOnce(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        self.write_scoped(|bytes| {
            writer(&crate::hosted_service_ports::rewrite(
                bytes, true, address, port,
            ))
        })
    }

    fn write_scoped(&mut self, writer: impl FnOnce(&[u8]) -> io::Result<()>) -> io::Result<()> {
        if self.spent {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let _host = match self.host_gate.as_ref() {
            Some(gate) => Some(gate.acquire()?),
            None => None,
        };
        let _lease = self.permit.acquire()?;
        self.spent = true;
        let result = writer(&self.packet);
        if result
            .as_ref()
            .is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock)
        {
            self.spent = false;
        }
        result
    }
}

/// Retained peer authentication from a successfully admitted service flow.
#[cfg(feature = "hosted-service-ports")]
pub struct ServiceReplyAuthority {
    permit: NativePermit,
    gate: Arc<WriteGate>,
}

/// Hold both generations for one synchronous write. Release the native
/// flow lock before the host can retire its subscription.
#[cfg(feature = "hosted-service-ports")]
pub(crate) struct ServiceWriteLease<'a> {
    _flow: WriteLease<'a>,
    _host: std::sync::RwLockReadGuard<'a, bool>,
}

// C++ serializes every acquisition via its shared gate. The retained pointer
// has immutable metadata and only this Rust owner destroys it.
#[cfg(feature = "hosted-service-ports")]
unsafe impl Sync for ServiceReplyAuthority {}

#[cfg(feature = "hosted-service-ports")]
impl ServiceReplyAuthority {
    pub(crate) fn current(&self) -> bool {
        self.with_current(|| ()).is_ok()
    }

    pub(crate) fn native(&self) -> *const c_void {
        self.permit.0.as_ptr()
    }

    /// Run a synchronous nonblocking transport submission under both generations.
    /// The action must not await or reenter the SDK.
    pub fn with_current<T>(&self, action: impl FnOnce() -> T) -> io::Result<T> {
        let _lease = self.acquire()?;
        Ok(action())
    }

    pub(crate) fn acquire(&self) -> io::Result<ServiceWriteLease<'_>> {
        let owner = self.gate.acquire()?;
        // SAFETY: `self.permit` stays retained for the lifetime of `self`.
        if unsafe { ffi::ZT_RustTier_acquireOwnedIpFlow(self.permit.0.as_ptr()) } == 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(ServiceWriteLease {
            _flow: WriteLease(&self.permit),
            _host: owner,
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::{DirectoryStateStore, Node, NodeOptions};

    #[test]
    fn explicit_ingress_registration_does_not_require_a_live_transport() {
        let home = tempfile::tempdir().unwrap();
        let state = DirectoryStateStore::open(home.path()).unwrap();
        let mut node = Node::new(state, NodeOptions::default(), 1_000).unwrap();
        node.enable_owned_ip_ingress().unwrap();
    }
}
