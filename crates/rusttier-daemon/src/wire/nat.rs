//! Acquire, refresh, and release external UDP port mappings through NAT-PMP or UPnP.

use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::time::Duration;

use igd_next::GetGenericPortMappingEntryError;
use igd_next::aio::Gateway;
use igd_next::aio::tokio::{Tokio, search_gateway};
use igd_next::{
    AddAnyPortError, AddPortError, GatewayIpVersion, PortMappingProtocol, SearchOptions,
};
use rusttier::NodeId;
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};

const REQUESTED_LEASE: u32 = 600;
const RETRY_DELAY: Duration = Duration::from_secs(30);
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(15);
const RELEASE_TIMEOUT: Duration = Duration::from_secs(1);
const PERMANENT_CLEANUP_TIMEOUT: Duration = Duration::from_millis(1500);
const MAX_PORT_CANDIDATES: u16 = 60;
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
    pub(super) fn new(
        identity: NodeId,
        journal: PathBuf,
    ) -> (Self, watch::Receiver<Option<Published>>) {
        let (published, endpoint) = watch::channel(None);
        let (targets, requested) = watch::channel(None);
        let worker = tokio::spawn(run(requested, published, identity, Journal::load(journal)));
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
    mut journal: Journal,
) {
    while requested.has_changed().is_ok() {
        let target = requested.borrow_and_update().clone();
        if let Some(target) = target {
            let description = format!("RustTier/{identity}@{}", target.local.port());
            run_target(
                &mut requested,
                &published,
                &target,
                &description,
                &mut journal,
            )
            .await;
        } else if requested.changed().await.is_err() {
            break;
        }
    }
    if let Err(error) = journal.settle().await {
        eprintln!("rusttier-one could not finish the UPnP recovery journal: {error}");
    }
}

async fn run_target(
    requested: &mut watch::Receiver<Option<Target>>,
    published: &watch::Sender<Option<Published>>,
    target: &Target,
    description: &str,
    journal: &mut Journal,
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
                release(expired, target, journal).await;
            }
        }
        let updated = tokio::select! {
            biased;
            _ = requested.changed() => break,
            updated = timeout(DISCOVERY_TIMEOUT, async {
                match &mut lease {
                    Some(lease) => lease.renew(target, description).await,
                    None => {
                        lease = Lease::discover(target, description, journal, &mut pending_permanent).await;
                        lease.is_some()
                    }
                }
            }) => updated,
        };
        if let Some((gateway, mapping)) = pending_permanent.take() {
            cleanup_permanent(&gateway, &mapping, journal).await;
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
        release(lease, target, journal).await;
    }
    if let Some((gateway, mapping)) = pending_permanent {
        cleanup_permanent(&gateway, &mapping, journal).await;
    }
}

#[derive(Clone, Deserialize, PartialEq, Serialize)]
struct PermanentMapping {
    gateway: SocketAddr,
    control: String,
    service: String,
    local: SocketAddrV4,
    external: u16,
    description: String,
}

impl PermanentMapping {
    fn matches_gateway(&self, gateway: &Gateway<Tokio>) -> bool {
        self.gateway == gateway.addr
            && self.control == gateway.control_url
            && self.service == gateway.service_type
    }

    async fn check(&self, gateway: &Gateway<Tokio>) -> Option<bool> {
        for index in 0..1024 {
            match gateway.get_generic_port_mapping_entry(index).await {
                Ok(entry)
                    if entry.remote_host.is_empty()
                        && entry.external_port == self.external
                        && entry.protocol == PortMappingProtocol::UDP =>
                {
                    if entry.internal_client.parse::<Ipv4Addr>().ok() == Some(*self.local.ip())
                        && entry.internal_port == self.local.port()
                        && entry.port_mapping_description == self.description
                        && entry.lease_duration == 0
                    {
                        return Some(
                            gateway
                                .remove_port(PortMappingProtocol::UDP, self.external)
                                .await
                                .is_ok(),
                        );
                    }
                    return Some(false);
                }
                Ok(_) => {}
                // The gateway may still be applying the outstanding request.
                Err(GetGenericPortMappingEntryError::SpecifiedArrayIndexInvalid) => {
                    return Some(false);
                }
                Err(_) => return None,
            }
        }
        None
    }
}

struct Journal {
    path: PathBuf,
    pending: Option<Vec<PermanentMapping>>,
    writer: Option<JoinHandle<io::Result<Vec<PermanentMapping>>>>,
}

impl Journal {
    fn load(path: PathBuf) -> Self {
        let pending = match fs::read(&path) {
            Ok(bytes) if bytes.len() <= 128 * 1024 => serde_json::from_slice(&bytes).ok(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Some(Vec::new()),
            _ => None,
        };
        Self {
            path,
            pending,
            writer: None,
        }
    }

    async fn settle(&mut self) -> io::Result<()> {
        if let Some(writer) = &mut self.writer {
            let saved = writer.await.map_err(io::Error::other);
            self.writer = None;
            self.pending = Some(saved??);
        }
        Ok(())
    }

    async fn change(&mut self, update: impl FnOnce(&mut Vec<PermanentMapping>)) -> io::Result<()> {
        self.settle().await?;
        let mut pending = self
            .pending
            .clone()
            .ok_or_else(|| io::Error::other("invalid UPnP recovery journal"))?;
        update(&mut pending);
        if pending.len() > 64 {
            return Err(io::Error::other(
                "too many unconfirmed permanent UPnP mappings",
            ));
        }
        if self.pending.as_ref() == Some(&pending) {
            return Ok(());
        }
        let path = self.path.clone();
        // Retain this job if discovery is canceled during the disk write.
        // Subsequent mutations wait for it before preparing another record.
        self.writer = Some(tokio::task::spawn_blocking(move || {
            let data = serde_json::to_vec(&pending).map_err(io::Error::other)?;
            crate::credentials::write_private(&path, &data)?;
            Ok(pending)
        }));
        self.settle().await
    }

    async fn clear(&mut self, mapping: &PermanentMapping) {
        if let Err(error) = self
            .change(|pending| pending.retain(|entry| entry != mapping))
            .await
        {
            eprintln!("rusttier-one could not update the UPnP recovery journal: {error}");
        }
    }
}

async fn cleanup_permanent(
    gateway: &Gateway<Tokio>,
    mapping: &PermanentMapping,
    journal: &mut Journal,
) {
    let removed = timeout(PERMANENT_CLEANUP_TIMEOUT, async {
        loop {
            match mapping.check(gateway).await {
                Some(true) => break true,
                Some(false) => sleep(Duration::from_millis(100)).await,
                None => break false,
            }
        }
    })
    .await;
    if matches!(removed, Ok(true)) {
        journal.clear(mapping).await;
    }
}

async fn release(lease: Lease, target: &Target, journal: &mut Journal) {
    let mapping = lease.permanent.clone();
    if matches!(
        timeout(RELEASE_TIMEOUT, lease.release(target)).await,
        Ok(true)
    ) && let Some(mapping) = mapping
    {
        journal.clear(&mapping).await;
    }
}

async fn add_permanent(
    gateway: &Gateway<Tokio>,
    target: &Target,
    description: &str,
    journal: &mut Journal,
    in_flight: &mut Option<(Gateway<Tokio>, PermanentMapping)>,
) -> Option<PermanentMapping> {
    for offset in 0..MAX_PORT_CANDIDATES {
        let external = target
            .local
            .port()
            .checked_add(offset)
            .unwrap_or(1024 + offset);
        let mapping = PermanentMapping {
            gateway: gateway.addr,
            control: gateway.control_url.clone(),
            service: gateway.service_type.clone(),
            local: target.local,
            external,
            description: description.to_owned(),
        };
        if let Err(error) = journal
            .change(|pending| {
                if !pending.contains(&mapping) {
                    pending.push(mapping.clone());
                }
            })
            .await
        {
            eprintln!("rusttier-one could not record the permanent UPnP request: {error}");
            return None;
        }
        // Persist before sending, including when the request future is canceled.
        *in_flight = Some((gateway.clone(), mapping.clone()));
        match gateway
            .add_port(
                PortMappingProtocol::UDP,
                external,
                target.local.into(),
                0,
                description,
            )
            .await
        {
            Ok(()) => {
                *in_flight = None;
                return Some(mapping);
            }
            Err(AddPortError::RequestError(_)) => return None,
            Err(error) => {
                *in_flight = None;
                journal.clear(&mapping).await;
                if !matches!(error, AddPortError::PortInUse) {
                    return None;
                }
            }
        }
    }
    None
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
    permanent: Option<PermanentMapping>,
}

impl Lease {
    async fn discover(
        target: &Target,
        description: &str,
        journal: &mut Journal,
        pending_permanent: &mut Option<(Gateway<Tokio>, PermanentMapping)>,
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
        // Recover older attempts only through the same rediscovered gateway.
        let saved = journal.pending.clone().unwrap_or_default();
        let _ = timeout(RELEASE_TIMEOUT, async {
            for mapping in saved.iter().filter(|entry| {
                entry.matches_gateway(&gateway) && entry.local.ip() == target.local.ip()
            }) {
                if mapping.check(&gateway).await == Some(true) {
                    journal.clear(mapping).await;
                }
            }
        })
        .await;
        let IpAddr::V4(ip) = gateway.get_external_ip().await.ok()? else {
            return None;
        };
        if ip.is_unspecified() {
            return None;
        }
        let protocol = PortMappingProtocol::UDP;
        let local_port = target.local.port();
        let local = target.local.into();
        let finite_port = match gateway
            .add_port(protocol, local_port, local, REQUESTED_LEASE, description)
            .await
        {
            Ok(()) => Some(local_port),
            Err(AddPortError::OnlyPermanentLeasesSupported) => None,
            Err(AddPortError::PortInUse) => match gateway
                .add_any_port(protocol, local, REQUESTED_LEASE, description)
                .await
            {
                Ok(port) => Some(port),
                Err(AddAnyPortError::OnlyPermanentLeasesSupported) => None,
                Err(_) => return None,
            },
            Err(_) => return None,
        };
        let permanent = match finite_port {
            Some(_) => None,
            None => Some(
                add_permanent(&gateway, target, description, journal, pending_permanent).await?,
            ),
        };
        let port = finite_port.or_else(|| permanent.as_ref().map(|mapping| mapping.external))?;
        let lease_seconds = if permanent.is_some() {
            0
        } else {
            REQUESTED_LEASE
        };
        let mut lease = Self::new(
            ProtocolLease::Upnp {
                gateway: Box::new(gateway),
                lifetime: lease_seconds,
            },
            SocketAddrV4::new(ip, port),
            REQUESTED_LEASE,
        );
        lease.permanent = permanent;
        Some(lease)
    }

    fn new(protocol: ProtocolLease, address: SocketAddrV4, lifetime: u32) -> Self {
        Self {
            protocol,
            address,
            expiry: Instant::now() + Duration::from_secs(lifetime.into()),
            permanent: None,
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

    async fn release(self, target: &Target) -> bool {
        // An expired finite lease can already belong to a new client.
        if self.expiry <= Instant::now()
            && !matches!(self.protocol, ProtocolLease::Upnp { lifetime: 0, .. })
        {
            return false;
        }
        match self.protocol {
            ProtocolLease::NatPmp(socket) => nat_pmp_lease(&socket, target.local.port(), 0, 0)
                .await
                .is_ok(),
            ProtocolLease::Upnp { gateway, .. } => gateway
                .remove_port(PortMappingProtocol::UDP, self.address.port())
                .await
                .is_ok(),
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
