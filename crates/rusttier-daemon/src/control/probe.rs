//! Bind a single ICMP or TCP diagnostic to a selected authorized overlay.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::time::{Duration, Instant};

use axum::extract::{Path, State};
use axum::routing::post;
use axum::{Json, Router};
use ipnet::IpNet;
use rusttier::{AddressScope, NetworkConfig, NetworkStatus, address_scope};
use rusttier_management_client::probe::{ProbeOutcome, ProbeResult, ProbeTarget};
use serde_json::json;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpSocket, UdpSocket};

use super::{Control, Result, hex_id, node_error};
use crate::tap::TapState;

const LIMIT: Duration = Duration::from_secs(3);

pub(super) fn routes() -> Router<Control> {
    Router::new().route("/network/{id}/probe", post(network_probe))
}

async fn network_probe(
    State(control): State<Control>,
    Path(id): Path<String>,
    Json(target): Json<ProbeTarget>,
) -> Result {
    let id = hex_id(&id, 16)?;
    let mut reply = ProbeResult {
        target,
        interface: None,
        source: None,
        outcome: ProbeOutcome::Unavailable,
        elapsed_ms: None,
        detail: None,
    };
    let config = control.node.network(id).await.map_err(node_error)?;
    let setup = match (config, control.taps.get(id)) {
        (Some(config), Some(TapState::Ready(name))) if config.status == NetworkStatus::Ok => {
            locate(&config, &name, target.address, &control.policies.get(id))
                .map(|path| (name, path))
        }
        _ => Err(io::Error::other(
            "the selected network has no authorized overlay interface",
        )),
    };
    let (name, path) = match setup {
        Ok(setup) => setup,
        Err(error) => {
            reply.detail = Some(error.to_string());
            return Ok(Json(json!(reply)));
        }
    };
    reply.interface = Some(name.clone());
    reply.source = Some(path.source);
    let started = Instant::now();
    let result = tokio::time::timeout(LIMIT, async {
        if let Some(port) = target.port {
            connect(path, &name, (target.address, port.get()).into()).await
        } else {
            echo(path, &name, target.address).await
        }
    })
    .await;
    reply.outcome = match result {
        Ok(Ok(())) => {
            reply.elapsed_ms = Some(started.elapsed().as_secs_f64() * 1000.);
            ProbeOutcome::Reachable
        }
        Ok(Err(error))
            if error.kind() == io::ErrorKind::ConnectionRefused && target.port.is_some() =>
        {
            ProbeOutcome::Refused
        }
        Ok(Err(error)) => {
            reply.detail = Some(error.to_string());
            ProbeOutcome::Unavailable
        }
        Err(_) => ProbeOutcome::TimedOut,
    };
    Ok(Json(json!(reply)))
}

#[derive(Clone, Copy)]
struct PathBinding {
    index: NonZeroU32,
    source: IpAddr,
}

fn locate(
    config: &NetworkConfig,
    name: &str,
    destination: IpAddr,
    policy: &crate::policy::NetworkPolicy,
) -> io::Result<PathBinding> {
    if !matches!(
        address_scope(destination),
        AddressScope::Global
            | AddressScope::Private
            | AddressScope::PseudoPrivate
            | AddressScope::Shared
    ) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "enter an overlay unicast address",
        ));
    }
    let routed = config.routes.iter().any(|route| {
        route.target.prefix_len > 0
            && IpNet::new(route.target.address, route.target.prefix_len)
                .is_ok_and(|prefix| prefix.contains(&destination) && policy.allows(prefix))
    });
    let interfaces = getifaddrs::getifaddrs()?;
    interfaces
        .filter(|interface| {
            let same_name = interface.name == name;
            #[cfg(windows)]
            let same_name = same_name || interface.description == name;
            same_name && interface.flags.contains(getifaddrs::InterfaceFlags::UP)
        })
        .filter_map(|interface| {
            let source = interface.address.ip_addr()?;
            let index = NonZeroU32::new(interface.index.or_else(|| getifaddrs::if_nametoindex(&interface.name).ok())?)?;
            let prefix = IpNet::with_netmask(source, interface.address.netmask()?).ok()?;
            let assigned = config.assigned_addresses.iter().any(|address| address.address == source);
            let on_link = prefix.contains(&destination);
            (assigned && source.is_ipv4() == destination.is_ipv4() && source != destination && (on_link || routed))
                .then_some((on_link, prefix.prefix_len(), PathBinding { index, source }))
        })
        .max_by_key(|(on_link, prefix, _)| (*on_link, *prefix))
        .map(|(_, _, path)| path)
        .ok_or_else(|| io::Error::other("the target is outside the selected overlay's installed addresses and managed routes"))
}

async fn connect(path: PathBinding, name: &str, destination: SocketAddr) -> io::Result<()> {
    let socket = if destination.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    pin(&socket2::SockRef::from(&socket), name, path)?;
    socket.bind((path.source, 0).into())?;
    socket.connect(destination).await?;
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn pin(socket: &Socket, name: &str, path: PathBinding) -> io::Result<()> {
    bind_by_index(socket, path).or_else(|error| {
        if error.raw_os_error() != Some(libc::ENOPROTOOPT) {
            return Err(error);
        }
        socket.bind_device(Some(name.as_bytes()))?;
        if getifaddrs::if_nametoindex(name)? != path.index.get() {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        Ok(())
    })
}

#[cfg(target_os = "macos")]
fn pin(socket: &Socket, _name: &str, path: PathBinding) -> io::Result<()> {
    bind_by_index(socket, path)
}

#[cfg(unix)]
fn bind_by_index(socket: &Socket, path: PathBinding) -> io::Result<()> {
    if path.source.is_ipv4() {
        socket.bind_device_by_index_v4(Some(path.index))
    } else {
        socket.bind_device_by_index_v6(Some(path.index))
    }
}

#[cfg(windows)]
fn pin(socket: &Socket, _name: &str, path: PathBinding) -> io::Result<()> {
    rusttier_windows::socket::bind_egress_interface(socket, path.source, path.index)
}

async fn echo(path: PathBinding, name: &str, destination: IpAddr) -> io::Result<()> {
    let ipv4 = destination.is_ipv4();
    let remote = SocketAddr::new(destination, 0);
    let protocol = if ipv4 {
        Protocol::ICMPV4
    } else {
        Protocol::ICMPV6
    };
    let socket = Socket::new(Domain::for_address(remote), Type::RAW, Some(protocol))?;
    pin(&socket, name, path)?;
    socket.bind(&SocketAddr::new(path.source, 0).into())?;
    socket.set_nonblocking(true)?;
    let socket = UdpSocket::from_std(socket.into())?;
    let mut packet = [0u8; 16];
    packet[0] = if ipv4 { 8 } else { 128 };
    getrandom::fill(&mut packet[4..]).map_err(|error| io::Error::other(error.to_string()))?;
    if ipv4 {
        let sum = packet
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| u32::from(u16::from_be_bytes(pair)))
            .sum::<u32>();
        let folded = (sum & 0xffff) + (sum >> 16);
        let checksum = !((folded & 0xffff) + (folded >> 16)) as u16;
        packet[2..4].copy_from_slice(&checksum.to_be_bytes());
    }
    socket.send_to(&packet, remote).await?;
    let mut response = [0u8; 256];
    loop {
        let (length, source) = socket.recv_from(&mut response).await?;
        if source.ip() == destination && echo_reply(&response[..length], &packet, ipv4) {
            return Ok(());
        }
    }
}

fn echo_reply(received: &[u8], packet: &[u8], ipv4: bool) -> bool {
    let offset = if ipv4 && received.first().is_some_and(|byte| byte >> 4 == 4) {
        usize::from(received[0] & 0xf) * 4
    } else {
        0
    };
    let Some(reply) = received.get(offset..) else {
        return false;
    };
    reply.first() == Some(&(if ipv4 { 0 } else { 129 }))
        && reply.get(1) == Some(&0)
        && reply.get(4..) == packet.get(4..)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reply_must_match_the_probe_payload() {
        let mut request = [0u8; 16];
        request[8..].copy_from_slice(b"rusttier");
        let mut reply = request;
        reply[0] = 129;
        assert!(echo_reply(&reply, &request, false));
        reply[8] ^= 1;
        assert!(!echo_reply(&reply, &request, false));

        let mut ipv4 = [0u8; 36];
        ipv4[0] = 0x45;
        ipv4[20..].copy_from_slice(&request);
        assert!(echo_reply(&ipv4, &request, true));
        assert!(!echo_reply(&ipv4[..20], &request, true));
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    #[ignore = "requires CAP_NET_RAW in an isolated loopback namespace"]
    async fn kernel_bound_probes_use_the_selected_interface() {
        let index = NonZeroU32::new(getifaddrs::if_nametoindex("lo").unwrap()).unwrap();
        for source in ["127.0.0.1", "::1"] {
            let source = source.parse().unwrap();
            let path = PathBinding { index, source };
            let listener = tokio::net::TcpListener::bind(SocketAddr::new(source, 0))
                .await
                .unwrap();
            tokio::time::timeout(LIMIT, connect(path, "lo", listener.local_addr().unwrap()))
                .await
                .unwrap()
                .unwrap();
            tokio::time::timeout(LIMIT, echo(path, "lo", source))
                .await
                .unwrap()
                .unwrap();
        }
    }
}
