//! Acquire, refresh, and release external UDP port mappings through NAT-PMP or UPnP.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use igd_next::aio::Gateway;
use igd_next::aio::tokio::{Tokio, search_gateway};
use igd_next::{AddPortError, GatewayIpVersion, PortMappingProtocol, SearchOptions};
use rusttier::NodeId;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};

const REQUESTED_LEASE: u32 = 600;
const RETRY_DELAY: Duration = Duration::from_secs(30);
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(15);
const RELEASE_TIMEOUT: Duration = Duration::from_secs(1);
const NAT_PMP_PORT: u16 = 5351;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Target {
    pub gateway: Ipv4Addr,
    pub local: SocketAddrV4,
    pub device: String,
    pub socket_id: i64,
}

#[derive(Clone)]
pub(super) struct Published {
    target: Target,
    address: SocketAddrV4,
    expiry: Instant,
}

pub(super) struct Mapper {
    targets: watch::Sender<Option<Target>>,
    worker: JoinHandle<()>,
}

impl Mapper {
    pub(super) fn new(identity: NodeId) -> (Self, watch::Receiver<Option<Published>>) {
        let (published, endpoint) = watch::channel(None);
        let (targets, requested) = watch::channel(None);
        let worker = tokio::spawn(run(requested, published, identity));
        (Self { targets, worker }, endpoint)
    }

    pub(super) fn set_target(&self, target: Option<Target>) {
        self.targets.send_if_modified(|current| {
            if *current == target {
                return false;
            }
            *current = target;
            true
        });
    }

    pub(super) fn endpoint(&self, status: Option<&Published>) -> Option<SocketAddrV4> {
        let status = status?;
        let wanted = self.targets.borrow();
        (wanted.as_ref() == Some(&status.target) && status.expiry > Instant::now())
            .then_some(status.address)
    }

    pub(super) async fn stop(self) {
        drop(self.targets);
        let _ = self.worker.await;
    }
}

async fn run(
    mut requested: watch::Receiver<Option<Target>>,
    published: watch::Sender<Option<Published>>,
    identity: NodeId,
) {
    while requested.has_changed().is_ok() {
        let target = requested.borrow_and_update().clone();
        if let Some(target) = target {
            let description = format!("RustTier/{identity}@{}", target.local.port());
            run_target(&mut requested, &published, &target, &description).await;
        } else if requested.changed().await.is_err() {
            break;
        }
    }
}

async fn run_target(
    requested: &mut watch::Receiver<Option<Target>>,
    published: &watch::Sender<Option<Published>>,
    target: &Target,
    description: &str,
) {
    let mut lease: Option<Lease> = None;
    let mut pending_permanent = None;
    let mut delay = Duration::ZERO;
    loop {
        tokio::select! {
            biased;
            _ = requested.changed() => break,
            _ = sleep(delay) => {}
        }
        if lease
            .as_ref()
            .is_some_and(|lease| lease.expiry <= Instant::now())
        {
            published.send_replace(None);
            if let Some(expired) = lease.take() {
                let _ = timeout(RELEASE_TIMEOUT, expired.release(target)).await;
            }
        }
        let updated = tokio::select! {
            biased;
            _ = requested.changed() => break,
            updated = timeout(DISCOVERY_TIMEOUT, async {
                match &mut lease {
                    Some(lease) => lease.renew(target, description).await,
                    None => {
                        lease = Lease::discover(target, description, &mut pending_permanent).await;
                        lease.is_some()
                    }
                }
            }) => updated,
        };
        if let Some(gateway) = pending_permanent.take() {
            cleanup_permanent(&gateway, target, description).await;
        }
        if let Some(lease) = &lease {
            let remaining = lease.expiry.saturating_duration_since(Instant::now());
            if !remaining.is_zero() {
                published.send_replace(Some(Published {
                    target: target.clone(),
                    address: lease.address,
                    expiry: lease.expiry,
                }));
            }
            delay = if matches!(updated, Ok(true)) {
                remaining / 2
            } else {
                RETRY_DELAY.min(remaining)
            };
        } else {
            delay = RETRY_DELAY;
        }
    }
    published.send_replace(None);
    if let Some(lease) = lease {
        let _ = timeout(RELEASE_TIMEOUT, lease.release(target)).await;
    }
    if let Some(gateway) = pending_permanent {
        cleanup_permanent(&gateway, target, description).await;
    }
}

async fn cleanup_permanent(gateway: &Gateway<Tokio>, target: &Target, description: &str) {
    let _ = timeout(RELEASE_TIMEOUT, async {
        for index in 0..1024 {
            let Ok(entry) = gateway.get_generic_port_mapping_entry(index).await else {
                break;
            };
            if entry.remote_host.is_empty()
                && entry.external_port == target.local.port()
                && entry.protocol == PortMappingProtocol::UDP
                && entry.internal_port == target.local.port()
                && entry.internal_client.parse::<Ipv4Addr>().ok().as_ref()
                    == Some(target.local.ip())
                && entry.port_mapping_description == description
                && entry.lease_duration == 0
            {
                let _ = gateway
                    .remove_port(PortMappingProtocol::UDP, entry.external_port)
                    .await;
                break;
            }
        }
    })
    .await;
}

enum ProtocolLease {
    NatPmp(UdpSocket),
    Upnp {
        gateway: Box<Gateway<Tokio>>,
        lifetime: u32,
    },
}

struct Lease {
    protocol: ProtocolLease,
    address: SocketAddrV4,
    expiry: Instant,
}

impl Lease {
    async fn discover(
        target: &Target,
        description: &str,
        pending_permanent: &mut Option<Gateway<Tokio>>,
    ) -> Option<Self> {
        if let Ok(socket) = nat_pmp_socket(target).await
            && let Ok((address, lifetime)) =
                nat_pmp_map(&socket, target.local.port(), target.local.port()).await
        {
            return Some(Self::new(ProtocolLease::NatPmp(socket), address, lifetime));
        }

        let mut options = SearchOptions::default();
        options.bind_addr = (*target.local.ip(), 0).into();
        options.timeout = Some(Duration::from_secs(4));
        options.gateway_ip_version = GatewayIpVersion::V4;
        let gateway = search_gateway(options).await.ok()?;
        let IpAddr::V4(ip) = gateway.get_external_ip().await.ok()? else {
            return None;
        };
        if ip.is_unspecified() {
            return None;
        }
        let protocol = PortMappingProtocol::UDP;
        let local_port = target.local.port();
        let local = target.local.into();
        let mut lease_seconds = REQUESTED_LEASE;
        let port = match gateway
            .add_port(protocol, local_port, local, lease_seconds, description)
            .await
        {
            Ok(()) => local_port,
            Err(AddPortError::OnlyPermanentLeasesSupported) => {
                lease_seconds = 0;
                *pending_permanent = Some(gateway.clone());
                gateway
                    .add_port(protocol, local_port, local, lease_seconds, description)
                    .await
                    .ok()?;
                *pending_permanent = None;
                local_port
            }
            Err(AddPortError::PortInUse) => gateway
                .add_any_port(protocol, local, lease_seconds, description)
                .await
                .ok()?,
            Err(_) => return None,
        };
        Some(Self::new(
            ProtocolLease::Upnp {
                gateway: Box::new(gateway),
                lifetime: lease_seconds,
            },
            SocketAddrV4::new(ip, port),
            REQUESTED_LEASE,
        ))
    }

    fn new(protocol: ProtocolLease, address: SocketAddrV4, lifetime: u32) -> Self {
        Self {
            protocol,
            address,
            expiry: Instant::now() + Duration::from_secs(lifetime.into()),
        }
    }

    async fn renew(&mut self, target: &Target, description: &str) -> bool {
        let (address, valid_for) = match &self.protocol {
            ProtocolLease::NatPmp(socket) => {
                let Ok(mapping) =
                    nat_pmp_map(socket, target.local.port(), self.address.port()).await
                else {
                    return false;
                };
                mapping
            }
            ProtocolLease::Upnp { gateway, lifetime } => {
                let Ok(IpAddr::V4(ip)) = gateway.get_external_ip().await else {
                    return false;
                };
                if ip.is_unspecified()
                    || gateway
                        .add_port(
                            PortMappingProtocol::UDP,
                            self.address.port(),
                            target.local.into(),
                            *lifetime,
                            description,
                        )
                        .await
                        .is_err()
                {
                    return false;
                }
                (SocketAddrV4::new(ip, self.address.port()), REQUESTED_LEASE)
            }
        };
        self.address = address;
        self.expiry = Instant::now() + Duration::from_secs(valid_for.into());
        true
    }

    async fn release(self, target: &Target) {
        // An expired finite lease can already belong to a new client.
        if self.expiry <= Instant::now()
            && !matches!(self.protocol, ProtocolLease::Upnp { lifetime: 0, .. })
        {
            return;
        }
        match self.protocol {
            ProtocolLease::NatPmp(socket) => {
                let _ = nat_pmp_lease(&socket, target.local.port(), 0, 0).await;
            }
            ProtocolLease::Upnp { gateway, .. } => {
                let _ = gateway
                    .remove_port(PortMappingProtocol::UDP, self.address.port())
                    .await;
            }
        }
    }
}

async fn nat_pmp_socket(target: &Target) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.bind_device(Some(target.device.as_bytes()))?;
    socket.bind(&SocketAddrV4::new(*target.local.ip(), 0).into())?;
    socket.set_nonblocking(true)?;
    let socket = UdpSocket::from_std(socket.into())?;
    socket.connect((target.gateway, NAT_PMP_PORT)).await?;
    Ok(socket)
}

async fn nat_pmp_map(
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

async fn nat_pmp_lease(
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
