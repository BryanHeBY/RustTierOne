//! Read-only kernel evidence checks for hosted TUN descriptors and bound service sockets.

use std::ffi::c_int;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

pub(super) fn tun_name(fd: c_int) -> Option<[libc::c_char; libc::IFNAMSIZ]> {
    if fd < 0 {
        return None;
    }
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || flags & libc::O_NONBLOCK == 0 || flags & libc::O_ACCMODE != libc::O_RDWR {
        return None;
    }
    let mut req = unsafe { std::mem::zeroed::<libc::ifreq>() };
    if unsafe { libc::ioctl(fd, libc::TUNGETIFF, &mut req) } < 0 {
        return None;
    }
    let if_flags = i32::from(unsafe { req.ifr_ifru.ifru_flags });
    let mask = libc::IFF_TUN | libc::IFF_TAP | libc::IFF_NO_PI | libc::IFF_VNET_HDR;
    (if_flags & mask == libc::IFF_TUN | libc::IFF_NO_PI && req.ifr_name[0] != 0)
        .then_some(req.ifr_name)
}

pub(super) fn tun_matches_name(fd: c_int, expected: &[u8]) -> bool {
    tun_name(fd).is_some_and(|name| {
        #[allow(clippy::unnecessary_cast)] // c_char is u8 on aarch64 and i8 on x86_64
        let bytes: Vec<u8> = name
            .iter()
            .take_while(|byte| **byte != 0)
            .map(|byte| *byte as u8)
            .collect();
        !expected.is_empty() && bytes == expected
    })
}

pub(super) fn socket_matches_binding(fd: c_int, ipv4: u32, protocol: c_int, port: u16) -> bool {
    if fd < 0 || port == 0 || !matches!(protocol, libc::IPPROTO_TCP | libc::IPPROTO_UDP) {
        return false;
    }
    // Pin the explicit borrow during inspection; never retain a descriptor after returning.
    let duplicated = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if duplicated < 0 {
        return false;
    }
    let socket = unsafe { OwnedFd::from_raw_fd(duplicated) };
    let socket = socket.as_raw_fd();
    let mut address: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let expected = std::mem::size_of_val(&address) as libc::socklen_t;
    let mut len = expected;
    if unsafe {
        libc::getsockname(
            socket,
            (&mut address as *mut libc::sockaddr_in).cast(),
            &mut len,
        )
    } != 0
        || len != expected
        || i32::from(address.sin_family) != libc::AF_INET
        || u32::from_be(address.sin_addr.s_addr) != ipv4
        || u16::from_be(address.sin_port) != port
    {
        return false;
    }
    let option = |name| {
        let mut value: c_int = 0;
        let expected = std::mem::size_of_val(&value) as libc::socklen_t;
        let mut len = expected;
        let result = unsafe {
            libc::getsockopt(
                socket,
                libc::SOL_SOCKET,
                name,
                (&mut value as *mut c_int).cast(),
                &mut len,
            )
        };
        (result == 0 && len == expected).then_some(value)
    };
    if option(libc::SO_PROTOCOL) != Some(protocol) {
        return false;
    }
    match (option(libc::SO_TYPE), protocol) {
        (Some(libc::SOCK_STREAM), libc::IPPROTO_TCP) => option(libc::SO_ACCEPTCONN) == Some(1),
        (Some(libc::SOCK_DGRAM), libc::IPPROTO_UDP) => {
            let result = unsafe {
                libc::getpeername(
                    socket,
                    (&mut address as *mut libc::sockaddr_in).cast(),
                    &mut len,
                )
            };
            result != 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ENOTCONN)
        }
        _ => false,
    }
}
