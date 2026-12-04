//! Apply UDP hop limits using the Darwin socket interfaces.

use std::io::{self, IoSlice};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsRawFd;
use std::sync::Mutex;

use nix::sys::socket::{ControlMessage, MsgFlags, SockaddrStorage, sendmsg};
use socket2::{SockAddr, SockRef};
use tokio::{io::Interest, net::UdpSocket};

// Darwin applies IPv4 TTL at socket level. Cover the synchronous syscall
// and restore before the Tokio task can yield or retry a would-block send.
static IPV4_SEND: Mutex<()> = Mutex::new(());

pub(super) async fn send(
    socket: &UdpSocket,
    remote: SocketAddr,
    payload: &[u8],
    ttl: u8,
) -> io::Result<usize> {
    if matches!(remote.ip(), IpAddr::V6(ip) if ip.to_ipv4_mapped().is_none()) {
        if ttl == 0 {
            return socket.send_to(payload, remote).await;
        }
        let address = SockaddrStorage::from(remote);
        let hop_limit = i32::from(ttl);
        let result = socket
            .async_io(Interest::WRITABLE, || {
                sendmsg(
                    socket.as_raw_fd(),
                    &[IoSlice::new(payload)],
                    &[ControlMessage::Ipv6HopLimit(&hop_limit)],
                    MsgFlags::empty(),
                    Some(&address),
                )
                .map_err(Into::into)
            })
            .await;
        return match result {
            Err(error) if super::ttl_is_unsupported(&error) => {
                socket.send_to(payload, remote).await
            }
            result => result,
        };
    }

    let address = SockAddr::from(remote);
    let socket_ref = SockRef::from(socket);
    let mapped = remote.is_ipv6();
    socket
        .async_io(Interest::WRITABLE, || {
            let _send = IPV4_SEND
                .lock()
                .map_err(|_| io::Error::other("Darwin UDP send lock is poisoned"))?;
            if ttl == 0 {
                return socket_ref.send_to(payload, &address);
            }
            let previous = match socket_ref.ttl_v4().and_then(|previous| {
                socket_ref.set_ttl_v4(u32::from(ttl))?;
                Ok(previous)
            }) {
                Ok(previous) => previous,
                // Some Darwin releases only expose IPv6 socket options on a
                // dual-stack socket, even for an IPv4-mapped destination.
                Err(error) if mapped && super::ttl_is_unsupported(&error) => {
                    return socket_ref.send_to(payload, &address);
                }
                Err(error) => return Err(error),
            };
            let result = socket_ref.send_to(payload, &address);
            socket_ref.set_ttl_v4(previous)?;
            result
        })
        .await
}

#[cfg(test)]
mod tests {
    use std::io::IoSliceMut;
    use std::time::Duration;

    use nix::sys::socket::{ControlMessageOwned, recvmsg};

    use super::*;
    use crate::{OutgoingPacket, UdpTransport, WireTransport};

    #[tokio::test]
    async fn applies_ipv4_ttl_and_ipv6_hop_limit_without_changing_defaults() {
        for (bind, mapped) in [
            ("127.0.0.1:0", false),
            ("[::1]:0", false),
            ("127.0.0.1:0", true),
        ] {
            let sender = if mapped {
                let socket =
                    socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None)
                        .unwrap();
                socket.set_only_v6(false).unwrap();
                socket.set_nonblocking(true).unwrap();
                socket
                    .bind(&SockAddr::from("[::]:0".parse::<SocketAddr>().unwrap()))
                    .unwrap();
                UdpTransport(UdpSocket::from_std(socket.into()).unwrap())
            } else {
                UdpTransport(UdpSocket::bind(bind).await.unwrap())
            };
            let receiver = UdpSocket::bind(bind).await.unwrap();
            let remote = receiver.local_addr().unwrap();
            let (level, option, message) = if remote.is_ipv4() {
                (libc::IPPROTO_IP, libc::IP_RECVTTL, libc::IP_RECVTTL)
            } else {
                (
                    libc::IPPROTO_IPV6,
                    libc::IPV6_RECVHOPLIMIT,
                    libc::IPV6_HOPLIMIT,
                )
            };
            let enabled: libc::c_int = 1;
            // SAFETY: Darwin reads a single integer from the provided buffer.
            let result = unsafe {
                libc::setsockopt(
                    receiver.as_raw_fd(),
                    level,
                    option,
                    (&raw const enabled).cast(),
                    size_of_val(&enabled) as libc::socklen_t,
                )
            };
            assert_eq!(result, 0, "{}", io::Error::last_os_error());
            let supports_override = !mapped || {
                let socket = SockRef::from(&sender.0);
                socket
                    .ttl_v4()
                    .and_then(|ttl| socket.set_ttl_v4(ttl))
                    .is_ok()
            };
            let remote = match remote {
                SocketAddr::V4(address) if mapped => {
                    SocketAddr::new(address.ip().to_ipv6_mapped().into(), address.port())
                }
                address => address,
            };

            let transmitted_limit = async |ttl| {
                sender
                    .send(OutgoingPacket {
                        socket: 0,
                        remote,
                        ttl,
                        payload: b"ttl".to_vec(),
                    })
                    .await
                    .unwrap();
                let mut buffer = [0; 3];
                let actual = tokio::time::timeout(
                    Duration::from_secs(2),
                    receiver.async_io(Interest::READABLE, || {
                        let mut payload = [IoSliceMut::new(&mut buffer)];
                        let mut ancillary = nix::cmsg_space!(libc::c_int);
                        let packet = recvmsg::<()>(
                            receiver.as_raw_fd(),
                            &mut payload,
                            Some(&mut ancillary),
                            MsgFlags::empty(),
                        )?;
                        assert_eq!(packet.bytes, 3);
                        let value = packet.cmsgs()?.find_map(|cmsg| match cmsg {
                            ControlMessageOwned::Unknown(cmsg)
                                if cmsg.cmsg_header.cmsg_level == level
                                    && cmsg.cmsg_header.cmsg_type == message =>
                            {
                                match cmsg.data_bytes.as_slice() {
                                    [ttl] => Some(i32::from(*ttl)),
                                    [a, b, c, d] => Some(i32::from_ne_bytes([*a, *b, *c, *d])),
                                    _ => None,
                                }
                            }
                            _ => None,
                        });
                        Ok(value.expect("Darwin did not report the UDP hop limit"))
                    }),
                )
                .await
                .unwrap()
                .unwrap();
                assert_eq!(&buffer, b"ttl");
                actual
            };

            let default = transmitted_limit(0).await;
            assert_eq!(
                transmitted_limit(2).await,
                if supports_override { 2 } else { default }
            );
            assert_eq!(transmitted_limit(0).await, default);
            assert_eq!(
                transmitted_limit(300).await,
                if supports_override { 255 } else { default }
            );
            assert_eq!(transmitted_limit(0).await, default);
        }
    }
}
