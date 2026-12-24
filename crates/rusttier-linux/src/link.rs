//! Standard Linux and Android interface link controls over socket `ioctl`.

use std::io;
use std::os::fd::AsRawFd;

/// Return the kernel interface index for `name`.
pub fn if_index(name: &str) -> io::Result<u32> {
    if name.is_empty() || name.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid network interface name",
        ));
    }
    getifaddrs::if_nametoindex(name)
}

/// Set the MTU of the named interface.
pub fn set_mtu(name: &str, mtu: u16) -> io::Result<()> {
    let socket = ioctl_socket()?;
    let mut request = new_ifreq(name)?;
    request.ifr_ifru.ifru_mtu = i32::from(mtu);
    // SAFETY: `socket` is a live AF_INET datagram descriptor and `request` is initialized.
    ioctl(socket.as_raw_fd(), libc::SIOCSIFMTU, &mut request)
}

/// Read the six-byte Ethernet hardware address of the named interface.
pub fn mac_address(name: &str) -> io::Result<[u8; 6]> {
    let socket = ioctl_socket()?;
    let mut request = new_ifreq(name)?;
    // SAFETY: `socket` is a live AF_INET datagram descriptor and `request` is initialized.
    ioctl(socket.as_raw_fd(), libc::SIOCGIFHWADDR, &mut request)?;
    // SAFETY: A successful SIOCGIFHWADDR initializes `ifru_hwaddr`.
    let hwaddr = unsafe { request.ifr_ifru.ifru_hwaddr };
    let mut mac = [0u8; 6];
    #[allow(
        clippy::unnecessary_cast,
        reason = "c_char is i8 on x86_64 and u8 on aarch64"
    )]
    for (dst, &src) in mac.iter_mut().zip(&hwaddr.sa_data[..6]) {
        *dst = src as u8;
    }
    Ok(mac)
}

/// Set the six-byte Ethernet hardware address of the named interface.
pub fn set_mac_address(name: &str, mac: [u8; 6]) -> io::Result<()> {
    let socket = ioctl_socket()?;
    let mut request = new_ifreq(name)?;
    // SAFETY: Zeroing initializes the sockaddr layout before populating family and address bytes.
    let mut hwaddr: libc::sockaddr = unsafe { std::mem::zeroed() };
    hwaddr.sa_family = libc::ARPHRD_ETHER as libc::sa_family_t;
    #[allow(
        clippy::unnecessary_cast,
        reason = "c_char is i8 on x86_64 and u8 on aarch64"
    )]
    for (dst, &src) in hwaddr.sa_data[..6].iter_mut().zip(&mac) {
        *dst = src as libc::c_char;
    }
    request.ifr_ifru.ifru_hwaddr = hwaddr;
    // SAFETY: `socket` is a live AF_INET datagram descriptor and `request` is initialized.
    ioctl(socket.as_raw_fd(), libc::SIOCSIFHWADDR, &mut request)
}

/// Bring the named interface up (`true`) or down (`false`) by toggling `IFF_UP`.
pub fn set_enabled(name: &str, up: bool) -> io::Result<()> {
    let socket = ioctl_socket()?;
    let mut request = new_ifreq(name)?;
    // SAFETY: `socket` is a live AF_INET datagram descriptor and `request` is initialized.
    ioctl(socket.as_raw_fd(), libc::SIOCGIFFLAGS, &mut request)?;
    // SAFETY: A successful SIOCGIFFLAGS initializes `ifru_flags`.
    let flags = unsafe { request.ifr_ifru.ifru_flags };
    let updated = if up {
        flags | libc::IFF_UP as libc::c_short
    } else {
        flags & !(libc::IFF_UP as libc::c_short)
    };
    if updated == flags {
        return Ok(());
    }
    request.ifr_ifru.ifru_flags = updated;
    // SAFETY: `socket` is a live AF_INET datagram descriptor and `request` is initialized.
    ioctl(socket.as_raw_fd(), libc::SIOCSIFFLAGS, &mut request)
}

struct SocketFd(libc::c_int);

impl AsRawFd for SocketFd {
    fn as_raw_fd(&self) -> libc::c_int {
        self.0
    }
}

impl Drop for SocketFd {
    fn drop(&mut self) {
        // SAFETY: `self.0` is an owned open descriptor created by `ioctl_socket`.
        unsafe {
            libc::close(self.0);
        }
    }
}

fn ioctl_socket() -> io::Result<SocketFd> {
    // SAFETY: Creating a cloexec AF_INET datagram socket requires no pointers.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(SocketFd(fd))
}

fn new_ifreq(name: &str) -> io::Result<libc::ifreq> {
    if name.is_empty() || name.len() >= libc::IFNAMSIZ || name.as_bytes().contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid network interface name",
        ));
    }
    // SAFETY: Zero bytes form a valid `libc::ifreq`.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, &byte) in request.ifr_name.iter_mut().zip(name.as_bytes()) {
        *dst = byte as libc::c_char;
    }
    Ok(request)
}

fn ioctl(fd: libc::c_int, code: libc::c_ulong, request: &mut libc::ifreq) -> io::Result<()> {
    #[allow(
        clippy::unnecessary_cast,
        reason = "bionic and musl declare ioctl request codes as c_int"
    )]
    // SAFETY: Caller passes a valid open socket descriptor and initialized `ifreq`.
    let result = unsafe { libc::ioctl(fd, code as libc::Ioctl, request) };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_interface_names() {
        assert_eq!(
            new_ifreq("").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            new_ifreq("a\0b").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let too_long = "a".repeat(libc::IFNAMSIZ);
        assert_eq!(
            new_ifreq(&too_long).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            if_index(&too_long).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
