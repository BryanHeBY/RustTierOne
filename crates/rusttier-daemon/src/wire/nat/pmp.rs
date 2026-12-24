//! Bind the NAT-PMP socket to the selected underlay and exchange version-zero requests.

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::time::timeout;

use super::{REQUESTED_LEASE, Target};

const NAT_PMP_PORT: u16 = 5351;

pub(super) async fn nat_pmp_socket(target: &Target) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    socket.bind_device(Some(target.device.as_bytes()))?;
    #[cfg(target_os = "macos")]
    socket.bind_device_by_index_v4(Some(
        std::num::NonZeroU32::new(target.index).ok_or(io::ErrorKind::AddrNotAvailable)?,
    ))?;
    #[cfg(windows)]
    rusttier_windows::socket::bind_egress_interface(
        &socket,
        (*target.local.ip()).into(),
        std::num::NonZeroU32::new(target.index).ok_or(io::ErrorKind::AddrNotAvailable)?,
    )?;
    socket.bind(&SocketAddrV4::new(*target.local.ip(), 0).into())?;
    socket.set_nonblocking(true)?;
    let socket = UdpSocket::from_std(socket.into())?;
    socket.connect((target.gateway, NAT_PMP_PORT)).await?;
    Ok(socket)
}

pub(super) async fn nat_pmp_map(
    socket: &UdpSocket,
    local: u16,
    suggested: u16,
) -> io::Result<(SocketAddrV4, u32)> {
    let address = nat_pmp_exchange::<12>(socket, &[0, 0], None).await?;
    let address = Ipv4Addr::new(address[8], address[9], address[10], address[11]);
    if address.is_unspecified() {
        return Err(io::ErrorKind::AddrNotAvailable.into());
    }
    let (port, lifetime) = nat_pmp_lease(socket, local, suggested, REQUESTED_LEASE).await?;
    if port == 0 || lifetime == 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok((SocketAddrV4::new(address, port), lifetime))
}

pub(super) async fn nat_pmp_lease(
    socket: &UdpSocket,
    local: u16,
    suggested: u16,
    lifetime: u32,
) -> io::Result<(u16, u32)> {
    let mut request = [0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    request[4..6].copy_from_slice(&local.to_be_bytes());
    request[6..8].copy_from_slice(&suggested.to_be_bytes());
    request[8..].copy_from_slice(&lifetime.to_be_bytes());
    let response = nat_pmp_exchange::<16>(socket, &request, Some(local)).await?;
    let port = u16::from_be_bytes([response[10], response[11]]);
    let lifetime = u32::from_be_bytes([response[12], response[13], response[14], response[15]]);
    Ok((port, lifetime))
}

async fn nat_pmp_exchange<const N: usize>(
    socket: &UdpSocket,
    request: &[u8],
    internal_port: Option<u16>,
) -> io::Result<[u8; N]> {
    let mut response = [0; 32];
    for ms in [250, 500, 1000, 2000] {
        socket.send(request).await?;
        let receive = async {
            loop {
                let bytes = socket.recv(&mut response).await?;
                if bytes < 8 || response[0] != 0 || response[1] != (request[1] | 0x80) {
                    continue;
                }
                if response[2..4] != [0, 0] {
                    return Err(io::ErrorKind::ConnectionRefused.into());
                }
                if bytes == N
                    && internal_port.is_none_or(|port| response[8..10] == port.to_be_bytes())
                {
                    return Ok(response[..N].try_into().unwrap());
                }
            }
        };
        if let Ok(result) = timeout(Duration::from_millis(ms), receive).await {
            return result;
        }
    }
    Err(io::ErrorKind::TimedOut.into())
}
