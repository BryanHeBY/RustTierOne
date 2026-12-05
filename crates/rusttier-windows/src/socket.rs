//! Configure physical Winsock egress and protect owned listener addresses.

use std::io;
use std::mem::size_of_val;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::os::windows::io::AsRawSocket;

use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetUnicastIpAddressEntry, MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::Networking::WinSock::{
    IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IpDadStateDeprecated,
    IpDadStatePreferred, IpSuffixOriginRandom, SO_EXCLUSIVEADDRUSE, SOL_SOCKET, WSAGetLastError,
    setsockopt,
};

/// Check whether a unicast address can be bound and whether Windows selects it automatically.
pub fn unicast_source_state(index: u32, address: IpAddr) -> io::Result<(bool, bool)> {
    let mut row = MIB_UNICASTIPADDRESS_ROW {
        Address: crate::device::sockaddr(address),
        InterfaceIndex: index,
        ..Default::default()
    };
    // SAFETY: The API fills the row identified by interface index and address.
    let result = unsafe { GetUnicastIpAddressEntry(&raw mut row) };
    if result != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    let bindable = row.DadState == IpDadStatePreferred || row.DadState == IpDadStateDeprecated;
    let automatic = row.DadState == IpDadStatePreferred
        && !row.SkipAsSource
        && row.SuffixOrigin != IpSuffixOriginRandom;
    Ok((bindable, automatic))
}

/// Restrict outbound traffic to one interface for the socket's address family.
pub fn bind_egress_interface(
    socket: &impl AsRawSocket,
    address: IpAddr,
    index: NonZeroU32,
) -> io::Result<()> {
    // Winsock takes the IPv4 index in network order and the IPv6 index in host order.
    match address {
        IpAddr::V4(_) => set_option(socket, IPPROTO_IP, IP_UNICAST_IF, index.get().to_be()),
        IpAddr::V6(_) => set_option(socket, IPPROTO_IPV6, IPV6_UNICAST_IF, index.get()),
    }
}

/// Reserve the local address exclusively. Call before binding the socket.
pub fn reserve_exclusive_address(socket: &impl AsRawSocket) -> io::Result<()> {
    set_option(socket, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, 1)
}

fn set_option(socket: &impl AsRawSocket, level: i32, name: i32, value: u32) -> io::Result<()> {
    // SAFETY: The socket is borrowed for the call and the option points to a DWORD.
    let result = unsafe {
        setsockopt(
            socket.as_raw_socket() as usize,
            level,
            name,
            (&raw const value).cast(),
            size_of_val(&value) as i32,
        )
    };
    if result != 0 {
        // SAFETY: Winsock stores its last error in the calling thread.
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(())
}
