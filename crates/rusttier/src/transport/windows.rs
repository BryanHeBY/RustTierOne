//! Send ZeroTier UDP datagrams with Winsock ancillary hop limits.

use std::io::{self, IoSlice};
use std::mem::{offset_of, size_of};
use std::net::{IpAddr, SocketAddr};

use socket2::{MsgHdr, SockAddr, SockRef};
use tokio::{io::Interest, net::UdpSocket};
use windows_sys::Win32::Networking::WinSock::{
    CMSGHDR, IP_TTL, IPPROTO_IP, IPPROTO_IPV6, IPV6_HOPLIMIT, WSAEINVAL, WSAENOPROTOOPT,
    WSAEOPNOTSUPP,
};

#[repr(C)]
struct HopLimit {
    header: CMSGHDR,
    value: i32,
    padding: u32,
}

pub(super) async fn send_with_ttl(
    socket: &UdpSocket,
    remote: SocketAddr,
    payload: &[u8],
    ttl: i32,
) -> io::Result<usize> {
    let (level, kind) = match remote.ip() {
        IpAddr::V6(ip) if ip.to_ipv4_mapped().is_none() => (IPPROTO_IPV6, IPV6_HOPLIMIT),
        _ => (IPPROTO_IP, IP_TTL),
    };
    let control = HopLimit {
        header: CMSGHDR {
            cmsg_len: offset_of!(HopLimit, value) + size_of::<i32>(),
            cmsg_level: level,
            cmsg_type: kind,
        },
        value: ttl,
        padding: 0,
    };
    let remote = SockAddr::from(remote);
    socket
        .async_io(Interest::WRITABLE, || {
            // SAFETY: The C header and value fill the aligned control buffer,
            // including its explicitly initialized tail padding.
            let bytes = unsafe {
                std::slice::from_raw_parts((&raw const control).cast(), size_of::<HopLimit>())
            };
            let payload = [IoSlice::new(payload)];
            SockRef::from(socket).sendmsg(
                &MsgHdr::new()
                    .with_addr(&remote)
                    .with_buffers(&payload)
                    .with_control(bytes),
                0,
            )
        })
        .await
}

pub(super) fn ttl_is_unsupported(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(WSAEINVAL | WSAENOPROTOOPT | WSAEOPNOTSUPP)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::OutgoingPacket;
    use std::time::Duration;

    #[tokio::test]
    async fn sends_hop_limited_datagrams_to_both_loopback_families() {
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let sender = UdpSocket::bind(bind).await.unwrap();
            let receiver = UdpSocket::bind(bind).await.unwrap();
            let packet = OutgoingPacket {
                socket: 0,
                remote: receiver.local_addr().unwrap(),
                ttl: 2,
                payload: b"test".to_vec(),
            };
            packet.send_udp(&sender).await.unwrap();
            let mut data = [0; 4];
            let (len, source) =
                tokio::time::timeout(Duration::from_secs(2), receiver.recv_from(&mut data))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(source, sender.local_addr().unwrap());
            assert_eq!(&data[..len], packet.payload);
        }
    }
}
