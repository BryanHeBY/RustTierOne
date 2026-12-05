//! Acquire, verify ownership of, and retire permanent UPnP mappings.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddrV4;
use std::time::Duration;

use igd_next::aio::{Gateway, tokio::Tokio};
use igd_next::{AddPortError, PortMappingEntry, PortMappingProtocol};
use tokio::time::{sleep, timeout};

use super::journal::{Journal, JournalFull, MAX_GATEWAY_PORTS, PermanentMapping};
use super::lease::Lease;
use super::lookup::find_ports;
use super::{RELEASE_TIMEOUT, Target};

const PERMANENT_CLEANUP_TIMEOUT: Duration = Duration::from_millis(1500);
const MAX_PORT_CANDIDATES: u16 = 60;

#[derive(PartialEq, Eq)]
pub(super) enum Removal {
    Removed,
    Foreign,
    Absent,
    Unavailable,
}

pub(super) async fn remove_owned(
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

pub(super) async fn recovery_requests(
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
                && !active
                    .is_some_and(|(lease, target)| lease.uses_mapping(gateway, target, mapping))
        })
        .cloned()
        .collect()
}

pub(super) async fn scan_permanent(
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

pub(super) async fn retire_permanent(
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

pub(super) async fn cleanup_permanent(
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

pub(super) fn permanent_port_candidates(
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

pub(super) async fn add_permanent(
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
