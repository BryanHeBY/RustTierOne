//! Persist permanent UPnP requests and retain uncertain mappings across restarts.

use std::collections::HashSet;
use std::io::{self, Read};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use igd_next::PortMappingEntry;
use igd_next::aio::{Gateway, tokio::Tokio};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::task::JoinHandle;

const UNCONFIRMED_WINDOW: Duration = Duration::from_secs(60);
const MAX_JOURNAL_BYTES: u64 = 128 * 1024;
// A full history can still register a new port. Re-registering a known port
// after an address change shares its slot until the gateway confirms success.
pub(super) const MAX_GATEWAY_PORTS: usize = 64 + 1;
const MAX_GATEWAY_REQUESTS: usize = MAX_GATEWAY_PORTS * 2;
const MAX_JOURNAL_REQUESTS: usize = 256;

#[derive(Clone, Deserialize, PartialEq, Serialize)]
pub(super) struct PermanentMapping {
    gateway: SocketAddr,
    control: String,
    service: String,
    pub(super) local: SocketAddrV4,
    pub(super) external: u16,
    description: String,
    #[serde(default)]
    pub(super) requested_at: u64,
    #[serde(default)]
    pub(super) confirmed: bool,
}

impl PermanentMapping {
    pub(super) fn new(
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

    pub(super) fn matches_gateway(&self, gateway: &Gateway<Tokio>) -> bool {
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

    pub(super) fn may_still_commit(&self) -> bool {
        !self.confirmed
            && self.requested_at != 0
            && unix_seconds().saturating_sub(self.requested_at) < UNCONFIRMED_WINDOW.as_secs()
    }

    pub(super) fn owns(&self, entry: &PortMappingEntry, permanent: bool) -> bool {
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

#[derive(Default)]
struct JournalEntries {
    main: Vec<PermanentMapping>,
    overflow: Vec<PermanentMapping>,
}

#[derive(Debug)]
pub(super) struct JournalFull;

impl std::fmt::Display for JournalFull {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("too many unconfirmed permanent UPnP mappings for this gateway")
    }
}

impl std::error::Error for JournalFull {}

pub(super) struct Journal {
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
    pub(super) async fn load(path: PathBuf) -> Self {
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

    pub(super) async fn settle(&mut self) -> io::Result<()> {
        if let Some(writer) = &mut self.writer {
            let saved = writer.await.map_err(io::Error::other);
            self.writer = None;
            self.entries = Some(saved??);
        }
        Ok(())
    }

    pub(super) async fn select_gateway(&mut self, gateway: &Gateway<Tokio>) -> io::Result<bool> {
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

    pub(super) fn has_requests(&self) -> bool {
        self.entries.as_ref().is_some_and(|entries| {
            !entries.main.is_empty()
                || !entries.overflow.is_empty()
                || self.overflow_directory.is_dir()
        })
    }

    pub(super) fn pending(&self) -> impl Iterator<Item = &PermanentMapping> {
        self.entries
            .iter()
            .flat_map(|entries| entries.main.iter().chain(&entries.overflow))
    }

    pub(super) async fn change(
        &mut self,
        update: impl FnOnce(&mut Vec<PermanentMapping>),
    ) -> io::Result<()> {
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

    pub(super) async fn clear(&mut self, mapping: &PermanentMapping) {
        if let Err(error) = self
            .change(|pending| pending.retain(|entry| !entry.same_request(mapping)))
            .await
        {
            eprintln!("rusttier-one could not update the UPnP recovery journal: {error}");
        }
    }

    pub(super) async fn record(&mut self, mapping: &PermanentMapping) -> io::Result<()> {
        self.change(|pending| {
            pending.retain(|entry| !entry.same_request(mapping));
            pending.push(mapping.clone());
        })
        .await
    }

    pub(super) async fn confirm(&mut self, mapping: &PermanentMapping) -> io::Result<()> {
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

#[cfg(test)]
mod tests {
    use super::super::permanent::permanent_port_candidates;
    use super::*;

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
}
