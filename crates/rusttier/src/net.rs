//! Classify IP addresses and convert Rust address types to and from native socket storage.

use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ptr;

use rusttier_sys as ffi;
use socket2::{SockAddr, SockAddrStorage};

use crate::AddressPrefix;

/// Number of physical path entries the ZeroTier core can store per node.
pub const MAX_PHYSICAL_PATHS: usize = ffi::ZT_MAX_CONFIGURABLE_PATHS as usize;

/// Native trust and MTU settings for an underlay prefix.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PhysicalPathConfig {
    /// A nonzero ID disables ZeroTier encryption and authentication on this physical path.
    pub trusted_path_id: u64,
    /// Physical datagram payload MTU. Zero or a negative value uses the core default.
    pub mtu: i32,
}

impl PhysicalPathConfig {
    pub(crate) fn native(self) -> ffi::ZT_PhysicalPathConfiguration {
        ffi::ZT_PhysicalPathConfiguration {
            mtu: self.mtu,
            trustedPathId: self.trusted_path_id,
        }
    }
}

const _: () = {
    assert!(mem::size_of::<ffi::sockaddr_storage>() == mem::size_of::<SockAddrStorage>());
    assert!(mem::align_of::<ffi::sockaddr_storage>() == mem::align_of::<SockAddrStorage>());
};

/// Checks if the protocol core treats an underlay address as globally scoped.
pub fn is_global_underlay_address(address: SocketAddr) -> bool {
    // SAFETY: The core reads an initialized socket address during the call.
    unsafe { ffi::ZT_RustTier_isGlobalAddress(&to_native(address)) != 0 }
}

/// The address scopes used by the pinned ZeroTier protocol core.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressScope {
    /// An address without a recognized usable scope.
    None,
    /// An IP multicast address.
    Multicast,
    /// An address on the loopback interface.
    Loopback,
    /// An address classified by the native core as pseudo-private.
    PseudoPrivate,
    /// A globally scoped address.
    Global,
    /// An address with link-local scope.
    LinkLocal,
    /// An address in the shared address space.
    Shared,
    /// An address in private address space.
    Private,
}

/// Classify an address as the original client does for managed IPs and routes.
pub fn address_scope(address: IpAddr) -> AddressScope {
    let address = to_native(SocketAddr::new(address, 0));
    // SAFETY: The core reads an initialized socket address during the call.
    match unsafe { ffi::ZT_RustTier_addressScope(&address) } {
        ffi::ZT_RUSTTIER_ADDRESS_SCOPE_MULTICAST => AddressScope::Multicast,
        ffi::ZT_RUSTTIER_ADDRESS_SCOPE_LOOPBACK => AddressScope::Loopback,
        ffi::ZT_RUSTTIER_ADDRESS_SCOPE_PSEUDOPRIVATE => AddressScope::PseudoPrivate,
        ffi::ZT_RUSTTIER_ADDRESS_SCOPE_GLOBAL => AddressScope::Global,
        ffi::ZT_RUSTTIER_ADDRESS_SCOPE_LINK_LOCAL => AddressScope::LinkLocal,
        ffi::ZT_RUSTTIER_ADDRESS_SCOPE_SHARED => AddressScope::Shared,
        ffi::ZT_RUSTTIER_ADDRESS_SCOPE_PRIVATE => AddressScope::Private,
        _ => AddressScope::None,
    }
}

pub(crate) fn prefix_to_native(prefix: AddressPrefix) -> Option<ffi::sockaddr_storage> {
    let length = u32::from(prefix.prefix_len);
    let network = match prefix.address {
        IpAddr::V4(ip) => {
            let host_bits = 32u32.checked_sub(length)?;
            let mask = u32::MAX.checked_shl(host_bits).unwrap_or_default();
            IpAddr::V4(Ipv4Addr::from_bits(ip.to_bits() & mask))
        }
        IpAddr::V6(ip) => {
            let host_bits = 128u32.checked_sub(length)?;
            let mask = u128::MAX.checked_shl(host_bits).unwrap_or_default();
            IpAddr::V6(Ipv6Addr::from_bits(ip.to_bits() & mask))
        }
    };
    Some(to_native(SocketAddr::new(network, length as u16)))
}

pub(crate) fn to_native(address: SocketAddr) -> ffi::sockaddr_storage {
    let address = SockAddr::from(address);
    // SAFETY: Both storage types represent the platform C socket ABI and
    // have identical size and alignment. SockAddr owns the source storage.
    unsafe { address.as_ptr().cast::<ffi::sockaddr_storage>().read() }
}

pub(crate) fn from_native(storage: &ffi::sockaddr_storage) -> Option<SocketAddr> {
    // SAFETY: Both storage types have the same platform sockaddr layout.
    // as_socket checks the family before interpreting the address fields.
    let address = unsafe {
        let raw = ptr::from_ref(storage).cast::<SockAddrStorage>().read();
        let length = raw.size_of();
        SockAddr::new(raw, length)
    };
    address.as_socket()
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddrV6;

    use super::*;

    #[test]
    fn preserves_socket_address_fields_across_the_native_boundary() {
        for address in [
            "192.0.2.42:9993".parse::<SocketAddr>().unwrap(),
            SocketAddrV6::new("fe80::1".parse().unwrap(), 40123, 7, 3).into(),
        ] {
            assert_eq!(from_native(&to_native(address)), Some(address));
        }
    }

    #[test]
    fn classifies_addresses_with_zerotier_scopes() {
        for (address, scope) in [
            ("0.0.0.1", AddressScope::None),
            ("239.1.1.1", AddressScope::Multicast),
            ("127.0.0.42", AddressScope::Loopback),
            ("25.1.2.3", AddressScope::PseudoPrivate),
            ("240.0.0.1", AddressScope::PseudoPrivate),
            ("192.0.0.1", AddressScope::Global),
            ("192.0.2.1", AddressScope::Private),
            ("100.64.0.1", AddressScope::Private),
            ("169.254.1.1", AddressScope::LinkLocal),
            ("::", AddressScope::None),
            ("::ffff:127.0.0.42", AddressScope::Loopback),
            ("fe80::1", AddressScope::Loopback),
            ("fe80::2", AddressScope::LinkLocal),
            ("ff02::1", AddressScope::Multicast),
            ("fd82::1", AddressScope::Private),
            ("2001:db8::1", AddressScope::Global),
        ] {
            assert_eq!(address_scope(address.parse().unwrap()), scope, "{address}");
        }
    }
}
