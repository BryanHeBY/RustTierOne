//! Fixed-layout types shared with RustTierOne.h and conversions to the Rust SDK.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::{ptr, slice};

use rusttier::{Error, EthernetFrame};

pub type RtResult = i32;
pub(crate) const OK: RtResult = 0;
pub(crate) const INVALID_ARGUMENT: RtResult = -1;
pub(crate) const NOT_FOUND: RtResult = -2;
pub(crate) const STATE_ERROR: RtResult = -3;
pub(crate) const CORE_ERROR: RtResult = -4;
pub(crate) const INVALID_IDENTITY: RtResult = -5;
pub(crate) const IDENTITY_COLLISION: RtResult = -6;
pub(crate) const HALTED: RtResult = -7;
pub(crate) const WRONG_THREAD: RtResult = -8;
pub(crate) const BUSY: RtResult = -9;
pub(crate) const INTERNAL_ERROR: RtResult = -10;
pub(crate) const PACKET_TOO_LARGE: RtResult = -11;

pub(crate) fn error_code(error: Error) -> RtResult {
    match error {
        Error::State(_) => STATE_ERROR,
        Error::InvalidIdentity => INVALID_IDENTITY,
        Error::IdentityCollision => IDENTITY_COLLISION,
        Error::Halted => HALTED,
        Error::PacketTooLarge => PACKET_TOO_LARGE,
        Error::Core(code) => match code {
            // These two pinned native results have stable public equivalents.
            1000 => NOT_FOUND,
            1002 => INVALID_ARGUMENT,
            _ => CORE_ERROR,
        },
        Error::QueryFailed | Error::NullNode | Error::HostPanicked => INTERNAL_ERROR,
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RtBytes {
    pub data: *const u8,
    pub size: usize,
}

impl RtBytes {
    pub(crate) fn view(data: &[u8]) -> Self {
        Self {
            data: array_ptr(data),
            size: data.len(),
        }
    }

    /// The caller guarantees nonempty input is readable for the duration of the call.
    pub(crate) unsafe fn packet(&self) -> Result<&[u8], RtResult> {
        if self.size == 0 {
            return Ok(&[]);
        }
        if self.size > (isize::MAX as usize).min(u32::MAX as usize) {
            return Err(PACKET_TOO_LARGE);
        }
        if self.data.is_null() {
            return Err(INVALID_ARGUMENT);
        }
        // SAFETY: The caller supplies the readable span and the size fits a Rust slice.
        Ok(unsafe { slice::from_raw_parts(self.data, self.size) })
    }
}

pub(crate) fn array_ptr<T>(array: &[T]) -> *const T {
    if array.is_empty() {
        ptr::null()
    } else {
        array.as_ptr()
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct RtEndpoint {
    pub family: u16,
    pub port: u16,
    pub address: [u8; 16],
    pub scope_id: u32,
    pub flow_info: u32,
}

impl RtEndpoint {
    pub(crate) fn socket(self) -> Result<SocketAddr, RtResult> {
        match self.family {
            4 if self.scope_id == 0 && self.flow_info == 0 => {
                let [a, b, c, d, ..] = self.address;
                Ok(SocketAddr::new(Ipv4Addr::new(a, b, c, d).into(), self.port))
            }
            6 => Ok(SocketAddrV6::new(
                Ipv6Addr::from(self.address),
                self.port,
                self.flow_info,
                self.scope_id,
            )
            .into()),
            _ => Err(INVALID_ARGUMENT),
        }
    }
}

impl From<SocketAddr> for RtEndpoint {
    fn from(socket: SocketAddr) -> Self {
        match socket {
            SocketAddr::V4(v4) => {
                let mut address = [0; 16];
                address[..4].copy_from_slice(&v4.ip().octets());
                Self {
                    family: 4,
                    port: v4.port(),
                    address,
                    ..Self::default()
                }
            }
            SocketAddr::V6(v6) => Self {
                family: 6,
                port: v6.port(),
                address: v6.ip().octets(),
                scope_id: v6.scope_id(),
                flow_info: v6.flowinfo(),
            },
        }
    }
}

impl From<IpAddr> for RtEndpoint {
    fn from(address: IpAddr) -> Self {
        Self::from(SocketAddr::new(address, 0))
    }
}

#[repr(C)]
pub struct RtFrame {
    pub source: [u8; 6],
    pub destination: [u8; 6],
    pub ether_type: u16,
    pub vlan_id: u16,
    pub payload: RtBytes,
}

impl RtFrame {
    /// The caller guarantees that the frame and its payload remain readable.
    pub(crate) unsafe fn ethernet(&self) -> Result<EthernetFrame<'_>, RtResult> {
        Ok(EthernetFrame {
            source: self.source,
            destination: self.destination,
            ether_type: self.ether_type,
            vlan_id: self.vlan_id,
            // SAFETY: The frame payload has the same lifetime as the input.
            payload: unsafe { self.payload.packet()? },
        })
    }
}

impl From<EthernetFrame<'_>> for RtFrame {
    fn from(frame: EthernetFrame<'_>) -> Self {
        Self {
            source: frame.source,
            destination: frame.destination,
            ether_type: frame.ether_type,
            vlan_id: frame.vlan_id,
            payload: RtBytes::view(frame.payload),
        }
    }
}

/// Read an initialized field only when it is present in the caller's ABI prefix.
pub(crate) unsafe fn sized_field<T: Copy>(
    base: *const u8,
    size: usize,
    offset: usize,
) -> Option<T> {
    if size.checked_sub(offset)? < size_of::<T>() {
        return None;
    }
    // SAFETY: The caller guarantees initialized fields and a readable ABI prefix.
    Some(unsafe { base.add(offset).cast::<T>().read_unaligned() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_round_trips_both_families_and_preserves_ipv6_scope() {
        let ipv4 = SocketAddr::from(([192, 0, 2, 1], 9993));
        let ipv6 = SocketAddrV6::new("fe80::1".parse().unwrap(), 443, 12, 3).into();
        for address in [ipv4, ipv6] {
            assert_eq!(RtEndpoint::from(address).socket().unwrap(), address);
        }
        assert!(RtEndpoint::default().socket().is_err());
    }
}
