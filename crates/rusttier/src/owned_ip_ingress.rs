//! Typed receipt from one native authenticated frame callback.

use std::ffi::{c_int, c_uint, c_void};
use std::io;
use std::net::Ipv4Addr;
use std::ptr::NonNull;
use std::sync::Arc;

use crate::runtime::owned_ingress::WriteGate;

unsafe extern "C" {
    fn ZT_RustTier_privateDropOwnedIpIngress(permit: *mut c_void);
    fn ZT_RustTier_privateAcquireOwnedIpIngress(permit: *const c_void) -> c_int;
    fn ZT_RustTier_privateReleaseOwnedIpIngress(permit: *const c_void);
    fn ZT_RustTier_privateRetainOwnedIpIngress(permit: *const c_void) -> *mut c_void;
    pub(super) fn ZT_RustTier_privateSetOwnedIpIngress(
        node: *mut rusttier_sys::ZT_Node,
        handler: Option<NativeHandler>,
    );
}

#[cfg(feature = "private-service-ports")]
unsafe extern "C" {
    fn ZT_RustTier_privateAcquireOwnedIpFlow(permit: *const c_void) -> c_int;
    fn ZT_RustTier_privateOwnedIpUsesManagedRoute(permit: *const c_void) -> c_int;
}

pub(super) type NativeHandler = unsafe extern "C" fn(
    *mut c_void,
    *const c_void,
    *const NativeMetadata,
    *const u8,
    c_uint,
) -> c_int;

#[repr(C)]
pub(super) struct NativeMetadata {
    network: u64,
    controller: u64,
    member: u64,
    receiver: u64,
    source: [u8; 4],
    destination: [u8; 4],
}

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
    /// The exact signed IPv4 source.
    pub source: Ipv4Addr,
    /// The exact current local IPv4 assignment.
    pub destination: Ipv4Addr,
}

struct NativePermit(NonNull<c_void>);

impl NativePermit {
    fn acquire(&self) -> io::Result<WriteLease<'_>> {
        // SAFETY: The retained receipt outlives the acquire and release.
        if unsafe { ZT_RustTier_privateAcquireOwnedIpIngress(self.0.as_ptr()) } == 0 {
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
        unsafe { ZT_RustTier_privateDropOwnedIpIngress(self.0.as_ptr()) };
    }
}

struct WriteLease<'a>(&'a NativePermit);

impl Drop for WriteLease<'_> {
    fn drop(&mut self) {
        let permit = self.0;
        // SAFETY: This is the acquiring call/thread's unique local lease.
        unsafe { ZT_RustTier_privateReleaseOwnedIpIngress(permit.0.as_ptr()) };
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
        metadata: *const NativeMetadata,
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
            ZT_RustTier_privateRetainOwnedIpIngress(permit)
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

    pub(crate) fn ip_bytes(&self) -> &[u8] { &self.packet }

    #[cfg(feature = "private-service-ports")]
    pub(crate) fn uses_managed_route(&self) -> bool {
        // SAFETY: The retained native receipt owns this immutable property.
        unsafe { ZT_RustTier_privateOwnedIpUsesManagedRoute(self.permit.0.as_ptr()) != 0 }
    }

    #[cfg(feature = "private-service-ports")]
    pub(crate) fn service_reply_authority(
        &self,
        requires_legacy_debug_guard: bool,
    ) -> io::Result<ServiceReplyAuthority> {
        let gate = self.host_gate.clone().ok_or(io::ErrorKind::PermissionDenied)?;
        let pointer = unsafe { ZT_RustTier_privateRetainOwnedIpIngress(self.permit.0.as_ptr()) };
        let permit = NativePermit(NonNull::new(pointer).ok_or(io::ErrorKind::PermissionDenied)?);
        Ok(ServiceReplyAuthority {
            permit,
            gate,
            requires_legacy_debug_guard,
        })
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

    #[cfg(feature = "private-service-ports")]
    pub(crate) fn write_mapped_service(
        &mut self,
        address: Ipv4Addr,
        port: u16,
        writer: impl FnOnce(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        self.write_scoped(|bytes| {
            writer(&crate::private_service_ports::rewrite(bytes, true, address, port))
        })
    }

    fn write_scoped(
        &mut self,
        writer: impl FnOnce(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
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
#[cfg(feature = "private-service-ports")]
pub struct ServiceReplyAuthority {
    permit: NativePermit,
    gate: Arc<WriteGate>,
    requires_legacy_debug_guard: bool,
}

// C++ serializes every acquisition via its shared gate. The retained pointer
// has immutable metadata and only this Rust owner destroys it.
#[cfg(feature = "private-service-ports")]
unsafe impl Sync for ServiceReplyAuthority {}

#[cfg(feature = "private-service-ports")]
impl ServiceReplyAuthority {
    /// The service table fixes this when admitting the flow. The transport
    /// must apply the same guard as the entry that created its write lease.
    #[doc(hidden)]
    pub fn requires_legacy_debug_guard(&self) -> bool {
        self.requires_legacy_debug_guard
    }

    pub(crate) fn current(&self) -> bool { self.with_current(|| ()).is_ok() }

    pub(crate) fn native(&self) -> *const c_void { self.permit.0.as_ptr() }

    /// Run a synchronous nonblocking transport submission under both generations.
    /// The action must not await or reenter the SDK.
    pub fn with_current<T>(&self, action: impl FnOnce() -> T) -> io::Result<T> {
        let _owner = self.gate.acquire()?;
        if unsafe { ZT_RustTier_privateAcquireOwnedIpFlow(self.permit.0.as_ptr()) } == 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let _flow = WriteLease(&self.permit);
        Ok(action())
    }
}

/// C layout of receipt origin. These copied fields carry no authority.
#[repr(C)]
pub struct PrivateIpOrigin {
    /// Network ID.
    pub network: u64,
    /// Network controller address.
    pub controller: u64,
    /// Authenticated source member address.
    pub member: u64,
    /// Receiving node address.
    pub receiver: u64,
    /// Owned IPv4 source octets.
    pub source: [u8; 4],
    /// Local IPv4 destination octets.
    pub destination: [u8; 4],
}

/// C callback for a full nonblocking packet write under the native lease.
pub type PacketWriter = unsafe extern "C" fn(*mut c_void, *const u8, usize) -> c_int;

/// Read metadata from a private SDK-issued receipt. Metadata carries no lease.
/// # Safety
/// `frame` must be live and `out` writable and disjoint from the frame.
pub unsafe fn abi_origin(frame: *const OwnedIpFrame, out: *mut PrivateIpOrigin) -> c_int {
    let (Some(frame), Some(out)) = (unsafe { frame.as_ref() }, unsafe { out.as_mut() }) else {
        return -1;
    };
    let origin = frame.origin();
    *out = PrivateIpOrigin {
        network: origin.network,
        controller: origin.controller,
        member: origin.member,
        receiver: origin.receiver,
        source: origin.source.octets(),
        destination: origin.destination.octets(),
    };
    0
}

/// Submit the exact original packet with the native write lease held.
/// # Safety
/// A live receipt is exclusively borrowed. The callback follows the nonblocking
/// sink contract of `OwnedIpFrame::try_write` and cannot retain its packet pointer.
pub unsafe fn abi_write(
    frame: *mut OwnedIpFrame,
    writer: Option<PacketWriter>,
    context: *mut c_void,
) -> c_int {
    let (Some(frame), Some(writer)) = (unsafe { frame.as_mut() }, writer) else {
        return -1;
    };
    let result = unsafe {
        frame.try_write(
            |packet| match writer(context, packet.as_ptr(), packet.len()) {
                0 => Ok(()),
                1 => Err(io::ErrorKind::WouldBlock.into()),
                _ => Err(io::ErrorKind::WriteZero.into()),
            },
        )
    };
    match result {
        Ok(()) => 0,
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => 1,
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => -1,
        Err(_) => -2,
    }
}

/// Release an owned private receipt after transfer to the consumer.
/// # Safety
/// `frame` must be null or the live, uniquely owned SDK-issued pointer.
pub unsafe fn abi_drop(frame: *mut OwnedIpFrame) {
    if !frame.is_null() {
        drop(unsafe { Box::from_raw(frame) });
    }
}

#[cfg(test)]
mod tests {
    use crate::{DirectoryStateStore, Node, NodeOptions};

    #[test]
    fn explicit_fixture_registration_does_not_require_a_live_transport() {
        let home = tempfile::tempdir().unwrap();
        let state = DirectoryStateStore::open(home.path()).unwrap();
        let mut node = Node::new(state, NodeOptions::default(), 1_000).unwrap();
        node.enable_owned_ip_ingress().unwrap();
    }
}
