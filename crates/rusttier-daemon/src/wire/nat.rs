//! Acquire, refresh, and release external UDP port mappings through NAT-PMP or UPnP.

use std::collections::{HashMap, HashSet};
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use igd_next::PortMappingEntry;
use igd_next::aio::Gateway;
use igd_next::aio::tokio::{Tokio, search_gateway};
use igd_next::{
    AddAnyPortError, AddPortError, GatewayIpVersion, PortMappingProtocol, SearchOptions,
};
use rusttier::NodeId;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, sleep, timeout, timeout_at};

mod lookup;
use lookup::find_ports;

const REQUESTED_LEASE: u32 = 600;
const RETRY_DELAY: Duration = Duration::from_secs(30);
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(15);
const RELEASE_TIMEOUT: Duration = Duration::from_secs(1);
const PERMANENT_CLEANUP_TIMEOUT: Duration = Duration::from_millis(1500);
const UNCONFIRMED_WINDOW: Duration = Duration::from_secs(60);
const MAX_JOURNAL_BYTES: u64 = 128 * 1024;
// A full history can still register a new port. Re-registering a known port
// after an address change shares its slot until the gateway confirms success.
const MAX_GATEWAY_PORTS: usize = 64 + 1;
const MAX_GATEWAY_REQUESTS: usize = MAX_GATEWAY_PORTS * 2;
const MAX_JOURNAL_REQUESTS: usize = 256;
const RECOVERY_INTERVAL: Duration = Duration::from_secs(10);
const MAX_PORT_CANDIDATES: u16 = 60;
const NAT_PMP_PORT: u16 = 5351;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Target {
    pub gateway: Ipv4Addr,
    pub local: SocketAddrV4,
    #[cfg(target_os = "linux")]
    pub device: String,
    #[cfg(windows)]
    pub index: u32,
    pub socket_id: i64,
}

#[derive(Clone)]
pub(super) struct Published {
    target: Target,
    endpoint: Endpoint,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Endpoint {
    pub(super) address: SocketAddrV4,
    pub(super) expiry: Instant,
}

impl Endpoint {
    pub(super) fn valid(self) -> bool {
        self.expiry > Instant::now()
    }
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
        let worker = tokio::spawn(run(requested, published, identity, journal));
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

    pub(super) fn endpoint(&self, status: Option<&Published>) -> Option<Endpoint> {
        let status = status?;
        let wanted = self.targets.borrow();
        (wanted.as_ref() == Some(&status.target) && status.endpoint.valid())
            .then_some(status.endpoint)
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
    path: PathBuf,
) {
    let mut journal = Journal::load(path).await;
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

enum RecoveryResult {
    Gateway(Option<Gateway<Tokio>>),
    Scan {
        cursor: u32,
        retired: Vec<PermanentMapping>,
    },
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
    let mut next_renewal = Instant::now();
    let mut next_recovery = next_renewal + RECOVERY_INTERVAL;
    let mut recovery_cursor = 0;
    let mut recovery = JoinSet::new();
    loop {
        let recover = journal.has_requests();
        tokio::select! {
            biased;
            _ = requested.changed() => break,
            _ = tokio::time::sleep_until(next_renewal) => {}
            _ = tokio::time::sleep_until(next_recovery), if recover => {
                if recovery.is_empty() {
                    let gateway = lease.as_ref().and_then(Lease::upnp_gateway).cloned();
                    let target = target.clone();
                    recovery.spawn(async move {
                        RecoveryResult::Gateway(match gateway {
                            Some(gateway) => Some(gateway),
                            None => discover_upnp(&target).await,
                        })
                    });
                }
                next_recovery = Instant::now() + RECOVERY_INTERVAL;
                continue;
            }
            result = recovery.join_next(), if !recovery.is_empty() => {
                match result {
                    Some(Ok(RecoveryResult::Gateway(Some(gateway)))) if recover => {
                        let active = lease.as_ref().map(|lease| (lease, target));
                        let saved = recovery_requests(&gateway, journal, active, &mut recovery_cursor).await;
                        if !saved.is_empty() {
                            let mut cursor = recovery_cursor;
                            recovery.spawn(async move {
                                let retired = scan_permanent(&gateway, &saved, &mut cursor).await;
                                RecoveryResult::Scan { cursor, retired }
                            });
                        }
                    }
                    Some(Ok(RecoveryResult::Scan { cursor, retired })) => {
                        recovery_cursor = cursor;
                        if retire_permanent(journal, retired, &mut recovery_cursor).await && lease.is_none() {
                            next_renewal = Instant::now();
                        }
                    }
                    _ => {}
                }
                continue;
            }
        }
        if lease
            .as_ref()
            .is_some_and(|lease| lease.expiry <= Instant::now())
        {
            published.send_replace(None);
            if let Some(expired) = lease.take() {
                release(expired, target, journal, description).await;
            }
        }
        if lease.is_none() {
            // An UPnP recovery scan must not race acquisition of a new mapping.
            recovery.shutdown().await;
        }
        let deadline = Instant::now() + DISCOVERY_TIMEOUT;
        let deadline = lease
            .as_ref()
            .map_or(deadline, |lease| deadline.min(lease.expiry));
        let updated = tokio::select! {
            biased;
            _ = requested.changed() => break,
            updated = timeout_at(deadline, async {
                match &mut lease {
                    Some(lease) => lease.renew(target, description).await,
                    None => {
                        lease = Lease::discover(target, description, journal, &mut pending_permanent, &mut recovery_cursor).await;
                        if lease.is_some() { Renewal::Refreshed } else { Renewal::Retry }
                    }
                }
            }) => updated,
        };
        if let Some((gateway, mapping)) = pending_permanent.take() {
            cleanup_permanent(&gateway, &mapping, journal).await;
        }
        if matches!(updated, Ok(Renewal::Lost)) {
            published.send_replace(None);
            if let Some(mapping) = lease.take().and_then(|lease| lease.permanent) {
                journal.clear(&mapping).await;
            }
            next_renewal = Instant::now();
            continue;
        }
        if let Some(lease) = &lease {
            let remaining = lease.expiry.saturating_duration_since(Instant::now());
            if !remaining.is_zero() {
                published.send_replace(Some(Published {
                    target: target.clone(),
                    endpoint: Endpoint {
                        address: lease.address,
                        expiry: lease.expiry,
                    },
                }));
            }
            next_renewal = Instant::now()
                + if matches!(updated, Ok(Renewal::Refreshed)) {
                    remaining / 2
                } else {
                    RETRY_DELAY.min(remaining)
                };
        } else {
            next_renewal = Instant::now() + RETRY_DELAY;
        }
    }
    recovery.shutdown().await;
    published.send_replace(None);
    if let Some(lease) = lease {
        release(lease, target, journal, description).await;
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
    #[serde(default)]
    requested_at: u64,
    #[serde(default)]
    confirmed: bool,
}

impl PermanentMapping {
    fn new(
        gateway: &Gateway<Tokio>,
        local: SocketAddrV4,
        external: u16,
        description: &str,
    ) -> Self {
        Self {
            gateway: gateway.addr,
            control: gateway.control_url.clone(),
            service: gateway.service_type.clone(),
            local,
            external,
            description: description.to_owned(),
            requested_at: unix_seconds(),
            confirmed: false,
        }
    }

    fn matches_gateway(&self, gateway: &Gateway<Tokio>) -> bool {
        self.gateway == gateway.addr
            && self.control == gateway.control_url
            && self.service == gateway.service_type
    }

    fn same_request(&self, other: &Self) -> bool {
        self.same_port(other) && self.local == other.local && self.description == other.description
    }

    fn same_port(&self, other: &Self) -> bool {
        self.gateway == other.gateway
            && self.control == other.control
            && self.service == other.service
            && self.external == other.external
    }

    fn may_still_commit(&self) -> bool {
        !self.confirmed
            && self.requested_at != 0
            && unix_seconds().saturating_sub(self.requested_at) < UNCONFIRMED_WINDOW.as_secs()
    }

    fn owns(&self, entry: &PortMappingEntry, permanent: bool) -> bool {
        entry.internal_client.parse::<Ipv4Addr>().ok() == Some(*self.local.ip())
            && entry.internal_port == self.local.port()
            && entry.port_mapping_description == self.description
            && (!permanent || entry.lease_duration == 0)
    }
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(PartialEq, Eq)]
enum Removal {
    Removed,
    Foreign,
    Absent,
    Unavailable,
}

async fn remove_owned(
    gateway: &Gateway<Tokio>,
    entry: Option<&PortMappingEntry>,
    finished_search: bool,
    mapping: &PermanentMapping,
    permanent: bool,
) -> Removal {
    let Some(entry) = entry else {
        return if finished_search {
            Removal::Absent
        } else {
            Removal::Unavailable
        };
    };
    if !mapping.owns(entry, permanent) {
        return Removal::Foreign;
    }
    match gateway
        .remove_port(PortMappingProtocol::UDP, mapping.external)
        .await
    {
        Ok(()) => Removal::Removed,
        Err(igd_next::RemovePortError::NoSuchPortMapping) => Removal::Absent,
        Err(_) => Removal::Unavailable,
    }
}

#[derive(Default)]
struct JournalEntries {
    main: Vec<PermanentMapping>,
    overflow: Vec<PermanentMapping>,
}

#[derive(Debug)]
struct JournalFull;

impl std::fmt::Display for JournalFull {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("too many unconfirmed permanent UPnP mappings for this gateway")
    }
}

impl std::error::Error for JournalFull {}

struct Journal {
    path: PathBuf,
    overflow_directory: PathBuf,
    selected: Option<PathBuf>,
    entries: Option<JournalEntries>,
    writer: Option<JoinHandle<io::Result<JournalEntries>>>,
}

fn gateway_filename(addr: SocketAddr, control: &str, service: &str) -> String {
    // Hash an unambiguous tuple so router-supplied URLs never become path components.
    let mut hash = Sha256::new();
    let address = addr.to_string();
    hash.update((address.len() as u64).to_le_bytes());
    hash.update(address.as_bytes());
    hash.update((control.len() as u64).to_le_bytes());
    hash.update(control.as_bytes());
    hash.update(service.as_bytes());
    format!("{:x}.json", hash.finalize())
}

impl Journal {
    async fn load(path: PathBuf) -> Self {
        let input = path.clone();
        let entries = tokio::task::spawn_blocking(move || read_journal(&input))
            .await
            .map_err(io::Error::other)
            .and_then(|result| result)
            .inspect_err(|error| {
                eprintln!("rusttier-one could not read the UPnP recovery journal: {error}");
            })
            .ok()
            .map(|main| JournalEntries {
                main,
                ..JournalEntries::default()
            });
        Self {
            overflow_directory: path.with_extension("d"),
            path,
            selected: None,
            entries,
            writer: None,
        }
    }

    async fn settle(&mut self) -> io::Result<()> {
        if let Some(writer) = &mut self.writer {
            let saved = writer.await.map_err(io::Error::other);
            self.writer = None;
            self.entries = Some(saved??);
        }
        Ok(())
    }

    async fn select_gateway(&mut self, gateway: &Gateway<Tokio>) -> io::Result<bool> {
        self.settle().await?;
        let path = self.overflow_directory.join(gateway_filename(
            gateway.addr,
            &gateway.control_url,
            &gateway.service_type,
        ));
        if self.selected.as_ref() == Some(&path) {
            return Ok(false);
        }
        let input = path.clone();
        let overflow = tokio::task::spawn_blocking(move || read_journal(&input))
            .await
            .map_err(io::Error::other)??;
        if overflow.iter().any(|entry| !entry.matches_gateway(gateway)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "UPnP journal belongs to a different gateway",
            ));
        }
        let state = self
            .entries
            .as_mut()
            .ok_or_else(|| io::Error::other("invalid UPnP recovery journal"))?;
        state.overflow = overflow;
        self.selected = Some(path);
        Ok(true)
    }

    fn has_requests(&self) -> bool {
        self.entries.as_ref().is_some_and(|entries| {
            !entries.main.is_empty()
                || !entries.overflow.is_empty()
                || self.overflow_directory.is_dir()
        })
    }

    fn pending(&self) -> impl Iterator<Item = &PermanentMapping> {
        self.entries
            .iter()
            .flat_map(|entries| entries.main.iter().chain(&entries.overflow))
    }

    async fn change(&mut self, update: impl FnOnce(&mut Vec<PermanentMapping>)) -> io::Result<()> {
        self.settle().await?;
        let entries = self
            .entries
            .as_ref()
            .ok_or_else(|| io::Error::other("invalid UPnP recovery journal"))?;
        let mut pending = entries.main.clone();
        for overflow in &entries.overflow {
            pending.retain(|entry| !entry.same_request(overflow));
            pending.push(overflow.clone());
        }
        update(&mut pending);
        let selected = self
            .selected
            .clone()
            .ok_or_else(|| io::Error::other("UPnP journal gateway is not selected"))?;
        let matches_gateway = |entry: &PermanentMapping| {
            selected.file_name().is_some_and(|name| {
                name == std::ffi::OsStr::new(&gateway_filename(
                    entry.gateway,
                    &entry.control,
                    &entry.service,
                ))
            })
        };
        let mut ports = HashSet::new();
        let mut count = 0;
        for entry in pending.iter().filter(|entry| matches_gateway(entry)) {
            ports.insert(entry.external);
            count += 1;
        }
        if count > MAX_GATEWAY_REQUESTS || ports.len() > MAX_GATEWAY_PORTS {
            return Err(io::Error::other(JournalFull));
        }
        let mut overflow = Vec::new();
        // Keep the old journal format while it fits. When it is full, persist
        // only this gateway's partition separately and keep all older records.
        if !entries.overflow.is_empty()
            || pending.len() > MAX_JOURNAL_REQUESTS
            || serde_json::to_vec(&pending)
                .map_err(io::Error::other)?
                .len() as u64
                > MAX_JOURNAL_BYTES
        {
            pending.retain(|entry| {
                if matches_gateway(entry) {
                    overflow.push(entry.clone());
                    false
                } else {
                    true
                }
            });
        }
        let write_main = pending != entries.main;
        let write_overflow = overflow != entries.overflow;
        if !write_main && !write_overflow {
            return Ok(());
        }
        let path = self.path.clone();
        let directory = self.overflow_directory.clone();
        // Retain this job across cancellation. Publish the partition before
        // dropping its copies from the old file.
        self.writer = Some(tokio::task::spawn_blocking(move || {
            if write_overflow && !overflow.is_empty() {
                crate::credentials::ensure_state_subdirectory(&directory)?;
                write_journal(&selected, &overflow)?;
            }
            if write_main {
                write_journal(&path, &pending)?;
            }
            if write_overflow && overflow.is_empty() {
                match std::fs::remove_file(&selected) {
                    Ok(()) => rusttier::state_files::sync_directory(&directory)?,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
                if std::fs::remove_dir(&directory).is_ok() {
                    rusttier::state_files::sync_directory(directory.parent().unwrap())?;
                }
            }
            Ok(JournalEntries {
                main: pending,
                overflow,
            })
        }));
        self.settle().await
    }

    async fn clear(&mut self, mapping: &PermanentMapping) {
        if let Err(error) = self
            .change(|pending| pending.retain(|entry| !entry.same_request(mapping)))
            .await
        {
            eprintln!("rusttier-one could not update the UPnP recovery journal: {error}");
        }
    }

    async fn record(&mut self, mapping: &PermanentMapping) -> io::Result<()> {
        self.change(|pending| {
            pending.retain(|entry| !entry.same_request(mapping));
            pending.push(mapping.clone());
        })
        .await
    }

    async fn confirm(&mut self, mapping: &PermanentMapping) -> io::Result<()> {
        self.change(|pending| {
            // One wildcard UDP mapping can occupy this IGD port.
            // Retain uncertain requests that the gateway could still process.
            pending.retain(|entry| {
                !entry.same_port(mapping)
                    || (!entry.same_request(mapping) && entry.may_still_commit())
            });
            pending.push(mapping.clone());
        })
        .await
    }
}

fn write_journal(path: &Path, entries: &[PermanentMapping]) -> io::Result<()> {
    let data = serde_json::to_vec(entries).map_err(io::Error::other)?;
    if data.len() as u64 > MAX_JOURNAL_BYTES {
        return Err(io::Error::other("UPnP recovery journal exceeds 128 KiB"));
    }
    crate::credentials::write_private(path, &data)
}

fn read_journal(path: &Path) -> io::Result<Vec<PermanentMapping>> {
    let file = match crate::credentials::open_nofollow(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_JOURNAL_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular UPnP journal of at most 128 KiB",
        ));
    }
    let mut data = Vec::new();
    file.take(MAX_JOURNAL_BYTES + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_JOURNAL_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "UPnP recovery journal exceeds 128 KiB",
        ));
    }
    serde_json::from_slice(&data).map_err(io::Error::other)
}

async fn recovery_requests(
    gateway: &Gateway<Tokio>,
    journal: &mut Journal,
    active: Option<(&Lease, &Target)>,
    cursor: &mut u32,
) -> Vec<PermanentMapping> {
    match journal.select_gateway(gateway).await {
        Ok(true) => *cursor = 0,
        Ok(false) => {}
        Err(error) => {
            eprintln!("rusttier-one could not load UPnP gateway history: {error}");
            return Vec::new();
        }
    }
    journal
        .pending()
        .filter(|mapping| {
            mapping.matches_gateway(gateway)
                && !active.is_some_and(|(lease, target)| {
                    mapping.external == lease.address.port()
                        && match &lease.protocol {
                            ProtocolLease::Upnp {
                                gateway: current, ..
                            } => current.as_ref() == gateway,
                            // Some gateways share one table between the two protocols.
                            ProtocolLease::NatPmp(_) => {
                                gateway.addr.ip() == IpAddr::V4(target.gateway)
                                    && mapping.local == target.local
                            }
                        }
                })
        })
        .cloned()
        .collect()
}

async fn scan_permanent(
    gateway: &Gateway<Tokio>,
    saved: &[PermanentMapping],
    cursor: &mut u32,
) -> Vec<PermanentMapping> {
    if saved.is_empty() {
        return Vec::new();
    }
    let ports = saved.iter().map(|mapping| mapping.external).collect();
    let mut found = HashMap::new();
    let finished_search = matches!(
        timeout(
            RELEASE_TIMEOUT,
            find_ports(gateway, &ports, &mut found, cursor)
        )
        .await,
        Ok(true)
    );
    let mut retired = Vec::new();
    let _ = timeout(RELEASE_TIMEOUT, async {
        for mapping in saved {
            match remove_owned(
                gateway,
                found.get(&mapping.external).and_then(Option::as_ref),
                finished_search || found.contains_key(&mapping.external),
                mapping,
                true,
            )
            .await
            {
                Removal::Removed | Removal::Foreign => retired.push(mapping.clone()),
                Removal::Absent if !mapping.may_still_commit() => retired.push(mapping.clone()),
                _ => {}
            }
        }
    })
    .await;
    retired
}

async fn retire_permanent(
    journal: &mut Journal,
    retired: Vec<PermanentMapping>,
    cursor: &mut u32,
) -> bool {
    if retired.is_empty() {
        return false;
    }
    *cursor = 0; // Deletions can shift the gateway's array indices.
    if let Err(error) = journal
        .change(|pending| pending.retain(|entry| !retired.contains(entry)))
        .await
    {
        eprintln!("rusttier-one could not retire old UPnP mappings: {error}");
        return false;
    }
    true
}

async fn cleanup_permanent(
    gateway: &Gateway<Tokio>,
    mapping: &PermanentMapping,
    journal: &mut Journal,
) {
    let ports = HashSet::from([mapping.external]);
    let removed = timeout(PERMANENT_CLEANUP_TIMEOUT, async {
        loop {
            let mut found = HashMap::new();
            let complete = find_ports(gateway, &ports, &mut found, &mut 0).await;
            match remove_owned(
                gateway,
                found.get(&mapping.external).and_then(Option::as_ref),
                complete,
                mapping,
                true,
            )
            .await
            {
                Removal::Removed | Removal::Foreign => break true,
                Removal::Absent if mapping.may_still_commit() => {
                    sleep(Duration::from_millis(100)).await
                }
                Removal::Absent => break true,
                Removal::Unavailable => break false,
            }
        }
    })
    .await;
    if matches!(removed, Ok(true)) {
        journal.clear(mapping).await;
    }
}

async fn release(lease: Lease, target: &Target, journal: &mut Journal, description: &str) {
    let mapping = lease.permanent.clone();
    if matches!(
        timeout(RELEASE_TIMEOUT, lease.release(target, description)).await,
        Ok(true)
    ) && let Some(mapping) = mapping
    {
        journal.clear(&mapping).await;
    }
}

fn permanent_port_candidates(
    gateway: &Gateway<Tokio>,
    local: SocketAddrV4,
    journal: &Journal,
) -> Vec<u16> {
    let mut seen = HashSet::new();
    let mut preferred: Vec<_> = (0..MAX_PORT_CANDIDATES)
        .map(|offset| local.port().checked_add(offset).unwrap_or(1024 + offset))
        .filter(|port| seen.insert(*port))
        .collect();
    let mut history: Vec<_> = journal
        .pending()
        .filter(|entry| entry.matches_gateway(gateway) && !entry.may_still_commit())
        .collect();
    // A confirmed lease remains useful even when the OS chooses a new local port.
    // The gateway still has to accept the add. Recovery never deletes a conflict
    // to make a candidate available.
    history.sort_by_key(|entry| std::cmp::Reverse((entry.confirmed, entry.requested_at)));
    preferred.extend(
        history
            .into_iter()
            .map(|entry| entry.external)
            .filter(|port| seen.insert(*port))
            .take(MAX_GATEWAY_PORTS),
    );
    preferred
}

async fn add_permanent(
    gateway: &Gateway<Tokio>,
    target: &Target,
    description: &str,
    journal: &mut Journal,
    in_flight: &mut Option<(Gateway<Tokio>, PermanentMapping)>,
) -> Option<PermanentMapping> {
    if let Err(error) = journal.select_gateway(gateway).await {
        eprintln!("rusttier-one could not load UPnP gateway history: {error}");
        return None;
    }
    for external in permanent_port_candidates(gateway, target.local, journal) {
        let mut mapping = PermanentMapping::new(gateway, target.local, external, description);
        if let Err(error) = journal.record(&mapping).await {
            if error
                .get_ref()
                .is_some_and(|source| source.is::<JournalFull>())
            {
                // Another candidate may already have a slot in the journal.
                continue;
            }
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
                mapping.confirmed = true;
                if let Err(error) = journal.confirm(&mapping).await {
                    eprintln!(
                        "rusttier-one could not confirm the permanent mapping in its recovery journal: {error}"
                    );
                }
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

enum Renewal {
    Refreshed,
    Retry,
    Lost,
}

struct Lease {
    protocol: ProtocolLease,
    address: SocketAddrV4,
    expiry: Instant,
    permanent: Option<PermanentMapping>,
    verification_cursor: u32,
}

async fn discover_upnp(target: &Target) -> Option<Gateway<Tokio>> {
    let mut options = SearchOptions::default();
    options.bind_addr = (*target.local.ip(), 0).into();
    options.timeout = Some(Duration::from_secs(4));
    options.gateway_ip_version = GatewayIpVersion::V4;
    search_gateway(options).await.ok()
}

async fn discover_pmp(target: &Target) -> Option<Lease> {
    let socket = nat_pmp_socket(target).await.ok()?;
    let (address, lifetime) = nat_pmp_map(&socket, target.local.port(), target.local.port())
        .await
        .ok()?;
    Some(Lease::new(ProtocolLease::NatPmp(socket), address, lifetime))
}

impl Lease {
    fn upnp_gateway(&self) -> Option<&Gateway<Tokio>> {
        match &self.protocol {
            ProtocolLease::Upnp { gateway, .. } => Some(gateway),
            ProtocolLease::NatPmp(_) => None,
        }
    }

    async fn discover(
        target: &Target,
        description: &str,
        journal: &mut Journal,
        pending_permanent: &mut Option<(Gateway<Tokio>, PermanentMapping)>,
        recovery_cursor: &mut u32,
    ) -> Option<Self> {
        if let Some(pmp) = discover_pmp(target).await {
            return Some(pmp);
        }
        // Publishing NAT-PMP never waits for IGD discovery or history. Before
        // acquiring UPnP, reconcile one slice to make room in a full journal.
        let gateway = discover_upnp(target).await?;
        if journal.has_requests() {
            let saved = recovery_requests(&gateway, journal, None, recovery_cursor).await;
            let retired = scan_permanent(&gateway, &saved, recovery_cursor).await;
            retire_permanent(journal, retired, recovery_cursor).await;
        }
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
            verification_cursor: 0,
        }
    }

    async fn renew(&mut self, target: &Target, description: &str) -> Renewal {
        let (address, valid_for) = match &self.protocol {
            ProtocolLease::NatPmp(socket) => {
                let Ok(mapping) =
                    nat_pmp_map(socket, target.local.port(), self.address.port()).await
                else {
                    return Renewal::Retry;
                };
                mapping
            }
            ProtocolLease::Upnp { gateway, lifetime } => {
                let Ok(IpAddr::V4(ip)) = gateway.get_external_ip().await else {
                    return Renewal::Retry;
                };
                if ip.is_unspecified() {
                    return Renewal::Retry;
                }
                if let Some(mapping) = &self.permanent {
                    let mut found = HashMap::new();
                    let complete = find_ports(
                        gateway,
                        &HashSet::from([mapping.external]),
                        &mut found,
                        &mut self.verification_cursor,
                    )
                    .await;
                    match found.get(&mapping.external) {
                        Some(Some(entry)) if !mapping.owns(entry, true) => return Renewal::Lost,
                        Some(Some(entry)) if entry.enabled => {}
                        Some(None) => return Renewal::Lost,
                        None if complete => return Renewal::Lost,
                        _ => return Renewal::Retry,
                    }
                } else if gateway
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
                    return Renewal::Retry;
                }
                (SocketAddrV4::new(ip, self.address.port()), REQUESTED_LEASE)
            }
        };
        if self.expiry <= Instant::now() {
            return Renewal::Retry;
        }
        self.address = address;
        self.expiry = Instant::now() + Duration::from_secs(valid_for.into());
        Renewal::Refreshed
    }

    async fn release(self, target: &Target, description: &str) -> bool {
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
            ProtocolLease::Upnp { gateway, lifetime } => {
                let mapping = self.permanent.unwrap_or_else(|| {
                    PermanentMapping::new(&gateway, target.local, self.address.port(), description)
                });
                let mut found = HashMap::new();
                let complete = find_ports(
                    &gateway,
                    &HashSet::from([mapping.external]),
                    &mut found,
                    &mut 0,
                )
                .await;
                remove_owned(
                    &gateway,
                    found.get(&mapping.external).and_then(Option::as_ref),
                    complete,
                    &mapping,
                    lifetime == 0,
                )
                .await
                    != Removal::Unavailable
            }
        }
    }
}

async fn nat_pmp_socket(target: &Target) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    #[cfg(target_os = "linux")]
    socket.bind_device(Some(target.device.as_bytes()))?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test(start_paused = true)]
    async fn a_published_endpoint_expires_at_its_deadline() {
        let endpoint = Endpoint {
            address: "192.0.2.1:9993".parse().unwrap(),
            expiry: Instant::now() + Duration::from_secs(2),
        };
        tokio::time::advance(Duration::from_millis(1999)).await;
        assert!(endpoint.valid());
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(!endpoint.valid());
    }

    #[tokio::test]
    async fn a_full_journal_can_confirm_repeated_address_changes_on_the_same_port() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("upnp.json");
        let gateway = Gateway {
            addr: "192.0.2.1:80".parse().unwrap(),
            root_url: String::new(),
            control_url: "/control".into(),
            control_schema_url: String::new(),
            control_schema: Default::default(),
            service_type: "urn:schemas-upnp-org:service:WANIPConnection:1".into(),
            provider: Tokio,
        };
        let mut journal = Journal::load(path.clone()).await;
        journal.select_gateway(&gateway).await.unwrap();
        let stale: Vec<_> = (10000..10064)
            .map(|port| {
                PermanentMapping::new(&gateway, "10.0.0.1:9993".parse().unwrap(), port, "test")
            })
            .collect();
        journal
            .change(|pending| pending.extend(stale.clone()))
            .await
            .unwrap();
        for host in 2..7 {
            let mut journal = Journal::load(path.clone()).await;
            journal.select_gateway(&gateway).await.unwrap();
            if host > 2 {
                let unused =
                    PermanentMapping::new(&gateway, "10.0.0.1:9993".parse().unwrap(), 9992, "test");
                assert!(
                    journal
                        .record(&unused)
                        .await
                        .unwrap_err()
                        .get_ref()
                        .is_some_and(|source| source.is::<JournalFull>())
                );
            }
            let mut mapping = PermanentMapping::new(
                &gateway,
                SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, host), 9993),
                9993,
                "test",
            );
            journal.record(&mapping).await.unwrap();
            assert_eq!(
                journal
                    .pending()
                    .filter(|saved| saved.same_port(&mapping))
                    .count(),
                if host == 2 { 1 } else { 2 }
            );

            let new_socket = "10.0.0.8:23000".parse().unwrap();
            let candidates = permanent_port_candidates(&gateway, new_socket, &journal);
            assert_eq!(&candidates[..60], &(23000..23060).collect::<Vec<_>>());
            assert_eq!(candidates.get(60), (host > 2).then_some(&9993));
            // The confirmed replacement must survive reopening the journal.
            mapping.confirmed = true;
            journal.confirm(&mapping).await.unwrap();
            assert!(
                stale
                    .iter()
                    .all(|entry| journal.pending().any(|saved| saved == entry))
            );
            assert_eq!(
                journal
                    .pending()
                    .filter(|saved| saved.same_port(&mapping))
                    .count(),
                1
            );
        }
    }

    #[tokio::test(start_paused = true)]
    #[ignore = "requires a loopback TCP listener"]
    async fn permanent_renewal_checks_the_existing_mapping_without_adding_again() {
        const SERVICE: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mode = Arc::new(AtomicUsize::new(0));
        let adds = Arc::new(AtomicUsize::new(0));
        let app = axum::Router::new().fallback({
            let mode = Arc::clone(&mode);
            let adds = Arc::clone(&adds);
            move |headers: axum::http::HeaderMap| {
                let state = mode.load(Ordering::Relaxed);
                if headers["soapaction"].to_str().unwrap().contains("AddPortMapping") {
                    adds.fetch_add(1, Ordering::Relaxed);
                }
                async move {
                    let action = headers["soapaction"].to_str().unwrap();
                    let (status, body) = if action.contains("GetExternalIPAddress") {
                        (axum::http::StatusCode::OK, "<GetExternalIPAddressResponse><NewExternalIPAddress>192.0.2.1</NewExternalIPAddress></GetExternalIPAddressResponse>".to_owned())
                    } else if action.contains("GetSpecificPortMappingEntry") && state != 1 {
                        let description = if state == 0 { "RustTier" } else { "another owner" };
                        (axum::http::StatusCode::OK, format!("<GetSpecificPortMappingEntryResponse><NewInternalPort>9993</NewInternalPort><NewInternalClient>10.0.0.2</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>{description}</NewPortMappingDescription><NewLeaseDuration>0</NewLeaseDuration></GetSpecificPortMappingEntryResponse>"))
                    } else {
                        (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "<Fault><detail><UPnPError><errorCode>714</errorCode></UPnPError></detail></Fault>".to_owned())
                    };
                    (status, format!("<Envelope><Body>{body}</Body></Envelope>"))
                }
            }
        });
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let gateway = Gateway {
            addr,
            root_url: String::new(),
            control_url: "/control".into(),
            control_schema_url: String::new(),
            control_schema: [
                "GetExternalIPAddress",
                "GetSpecificPortMappingEntry",
                "AddPortMapping",
            ]
            .into_iter()
            .map(|name| (name.to_owned(), Vec::new()))
            .collect(),
            service_type: SERVICE.into(),
            provider: Tokio,
        };
        let target = Target {
            gateway: Ipv4Addr::LOCALHOST,
            local: "10.0.0.2:9993".parse().unwrap(),
            #[cfg(target_os = "linux")]
            device: "lo".into(),
            #[cfg(windows)]
            index: 0,
            socket_id: 1,
        };
        let mapping = PermanentMapping::new(&gateway, target.local, 9993, "RustTier");
        let mut lease = Lease::new(
            ProtocolLease::Upnp {
                gateway: Box::new(gateway),
                lifetime: 0,
            },
            "192.0.2.1:9993".parse().unwrap(),
            REQUESTED_LEASE,
        );
        lease.permanent = Some(mapping);
        for _ in 0..3 {
            let old_expiry = lease.expiry;
            tokio::time::advance(Duration::from_secs(300)).await;
            tokio::time::resume();
            assert!(matches!(
                lease.renew(&target, "RustTier").await,
                Renewal::Refreshed
            ));
            tokio::time::pause();
            assert!(lease.expiry > old_expiry);
        }
        tokio::time::resume();
        for state in [1, 2] {
            mode.store(state, Ordering::Relaxed);
            assert!(matches!(
                lease.renew(&target, "RustTier").await,
                Renewal::Lost
            ));
        }
        assert_eq!(adds.load(Ordering::Relaxed), 0);
        server.abort();
    }
}
