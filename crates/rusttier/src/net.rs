use std::mem::{self, MaybeUninit};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::ptr;

use rusttier_sys as ffi;

use crate::AddressPrefix;

/// Number of physical path entries the ZeroTier core can store per node.
pub const MAX_PHYSICAL_PATHS: usize = ffi::ZT_MAX_CONFIGURABLE_PATHS as usize;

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
    assert!(mem::size_of::<ffi::sockaddr_storage>() == mem::size_of::<libc::sockaddr_storage>());
    assert!(mem::align_of::<ffi::sockaddr_storage>() == mem::align_of::<libc::sockaddr_storage>());
};

/// Checks if the protocol core treats an underlay address as globally scoped.
pub fn is_global_underlay_address(address: SocketAddr) -> bool {
    // SAFETY: The core reads an initialized socket address during the call.
    unsafe { ffi::ZT_RustTier_isGlobalAddress(&to_native(address)) != 0 }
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
    let mut storage = MaybeUninit::<ffi::sockaddr_storage>::zeroed();
    // SAFETY: sockaddr_storage has space and alignment for both IP sockaddr
    // types. Zeroing it also initializes every byte outside the address.
    unsafe {
        match address {
            SocketAddr::V4(address) => {
                storage
                    .as_mut_ptr()
                    .cast::<libc::sockaddr_in>()
                    .write(libc::sockaddr_in {
                        sin_family: libc::AF_INET as _,
                        sin_port: address.port().to_be(),
                        sin_addr: libc::in_addr {
                            s_addr: u32::from_ne_bytes(address.ip().octets()),
                        },
                        sin_zero: [0; 8],
                    })
            }
            SocketAddr::V6(address) => {
                storage
                    .as_mut_ptr()
                    .cast::<libc::sockaddr_in6>()
                    .write(libc::sockaddr_in6 {
                        sin6_family: libc::AF_INET6 as _,
                        sin6_port: address.port().to_be(),
                        sin6_flowinfo: address.flowinfo(),
                        sin6_addr: libc::in6_addr {
                            s6_addr: address.ip().octets(),
                        },
                        sin6_scope_id: address.scope_id(),
                    })
            }
        }
        storage.assume_init()
    }
}

pub(crate) fn from_native(storage: &ffi::sockaddr_storage) -> Option<SocketAddr> {
    match i32::from(storage.ss_family) {
        libc::AF_INET => {
            // SAFETY: The native family identifies a sockaddr_in in storage.
            let address = unsafe { &*ptr::from_ref(storage).cast::<libc::sockaddr_in>() };
            Some(SocketAddr::from((
                Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes()),
                u16::from_be(address.sin_port),
            )))
        }
        libc::AF_INET6 => {
            // SAFETY: The native family identifies a sockaddr_in6 in storage.
            let address = unsafe { &*ptr::from_ref(storage).cast::<libc::sockaddr_in6>() };
            Some(
                SocketAddrV6::new(
                    Ipv6Addr::from(address.sin6_addr.s6_addr),
                    u16::from_be(address.sin6_port),
                    address.sin6_flowinfo,
                    address.sin6_scope_id,
                )
                .into(),
            )
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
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
}
