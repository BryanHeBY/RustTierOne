//! Supervise port mapping attempts and publish only current, unexpired UDP endpoints.

mod journal;
mod lease;
mod lookup;
mod permanent;
mod pmp;

use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::time::Duration;

use igd_next::aio::{Gateway, tokio::Tokio};
use rusttier::NodeId;
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, timeout_at};

use journal::{Journal, PermanentMapping};
use lease::{Lease, Renewal, discover_upnp, release};
use permanent::{cleanup_permanent, recovery_requests, retire_permanent, scan_permanent};

const REQUESTED_LEASE: u32 = 600;
const RETRY_DELAY: Duration = Duration::from_secs(30);
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(15);
const RELEASE_TIMEOUT: Duration = Duration::from_secs(1);
const RECOVERY_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Target {
    pub gateway: Ipv4Addr,
    pub local: SocketAddrV4,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub device: String,
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
