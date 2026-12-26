//! Check authenticated peer capabilities only on user demand. An expired
//! result never schedules work by itself, even while snapshots keep arriving.

use super::{
    PeerSpeedTestSupport, ServiceStatus, SpeedSupportState, SpeedSupportTarget, View, connect,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};

const MAX_PENDING: usize = 8;
const MAX_CACHED: usize = 64;
const CONCURRENT: usize = 3;
const DEADLINE: Duration = Duration::from_secs(4);
const CONFIRMED_TTL: Duration = Duration::from_secs(60);
const RETRY_TTL: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, PartialEq)]
struct Entry {
    state: SpeedSupportState,
    since: Instant,
}

impl Entry {
    fn fresh(self, now: Instant) -> bool {
        let ttl = match self.state {
            // Include queued time for the last wave of a full batch.
            SpeedSupportState::Checking(_) => {
                DEADLINE * (MAX_PENDING.div_ceil(CONCURRENT) as u32 + 1)
            }
            SpeedSupportState::Complete(PeerSpeedTestSupport::Confirmed { .. }) => CONFIRMED_TTL,
            SpeedSupportState::Complete(_) => RETRY_TTL,
        };
        now.saturating_duration_since(self.since) < ttl
    }
}

#[derive(Clone, Default, PartialEq)]
pub(crate) struct Cache(BTreeMap<SpeedSupportTarget, Entry>);

impl Cache {
    pub(super) fn insert(&mut self, target: SpeedSupportTarget, state: SpeedSupportState) {
        self.0.insert(
            target,
            Entry {
                state,
                since: Instant::now(),
            },
        );
    }

    pub(super) fn get(&self, target: &SpeedSupportTarget) -> Option<SpeedSupportState> {
        self.0
            .get(target)
            .filter(|entry| entry.fresh(Instant::now()))
            .map(|entry| entry.state)
    }

    fn reserve(
        &mut self,
        targets: &[SpeedSupportTarget],
        retry: bool,
        pending: SpeedSupportState,
    ) -> Vec<SpeedSupportTarget> {
        let now = Instant::now();
        self.0.retain(|_, entry| entry.fresh(now));
        let mut available = MAX_PENDING.saturating_sub(
            self.0
                .values()
                .filter(|entry| matches!(entry.state, SpeedSupportState::Checking(_)))
                .count(),
        );
        let mut queued = Vec::new();
        for target in targets {
            if available == 0 {
                break;
            }
            if let Some(entry) = self.0.get(target)
                && (!retry || matches!(entry.state, SpeedSupportState::Checking(_)))
            {
                continue;
            }
            if self.0.len() == MAX_CACHED
                && !self.0.contains_key(target)
                && let Some(oldest) = self
                    .0
                    .iter()
                    .filter(|(_, entry)| matches!(entry.state, SpeedSupportState::Complete(_)))
                    .min_by_key(|(_, entry)| entry.since)
                    .map(|(key, _)| key.clone())
            {
                self.0.remove(&oldest);
            }
            self.insert(target.clone(), pending);
            queued.push(target.clone());
            available -= 1;
        }
        queued
    }
}

impl View {
    /// The caller already checked node identity. An automatic selection
    /// depends on all authorized networks, a pinned selection only on one.
    pub(super) fn retain_speed_support(&mut self, previous: &Self) {
        if previous.speed_support.0.is_empty() {
            return;
        }
        let (Some(Ok(old)), Some(Ok(new))) = (&previous.result, &self.result) else {
            return;
        };
        if !new.peer_speed_test
            || new.status.online != old.status.online
            || old.moon_speed_test != new.moon_speed_test
        {
            return;
        }
        let before = authorized_networks(&old.networks);
        let after = authorized_networks(&new.networks);
        let same = !after.is_empty() && before == after;
        let now = Instant::now();
        self.speed_support.clone_from(&previous.speed_support);
        self.speed_support.0.retain(|target, entry| {
            entry.fresh(now)
                && match target.network.as_deref() {
                    None => same,
                    Some(id) => after.contains_key(id) && before.get(id) == after.get(id),
                }
        });
    }
}

impl super::Network {
    pub(crate) fn authorized_for_speed_test(&self) -> bool {
        self.enabled.unwrap_or(true) && self.status == "OK"
    }
}

impl SpeedSupportTarget {
    pub(crate) fn allowed(&self, snapshot: &super::Snapshot) -> bool {
        snapshot.peer_speed_test
            && self.peer != snapshot.status.address
            && snapshot.networks.iter().any(|network| {
                self.network.as_ref().is_none_or(|id| *id == network.id)
                    && network.authorized_for_speed_test()
            })
    }
}

fn authorized_networks(networks: &[super::Network]) -> BTreeMap<&str, &[String]> {
    networks
        .iter()
        .filter(|n| n.authorized_for_speed_test())
        .map(|n| (n.id.as_str(), n.assigned_addresses.as_slice()))
        .collect()
}

type Published = watch::Sender<Arc<View>>;

struct Job {
    requester: String,
    target: SpeedSupportTarget,
    pending: SpeedSupportState,
    service: Option<ServiceStatus>,
}

impl Job {
    fn current(&self, view: &View) -> bool {
        view.node_id() == Some(&self.requester)
            && view.speed_support.get(&self.target) == Some(self.pending)
    }

    fn finish(&self, published: &Published, result: PeerSpeedTestSupport) {
        published.send_if_modified(|view| {
            if !self.current(view) {
                return false;
            }
            Arc::make_mut(view)
                .speed_support
                .insert(self.target.clone(), SpeedSupportState::Complete(result));
            true
        });
    }

    async fn run(self, state: &Path, published: &Published) {
        let mut updates = published.subscribe();
        let probe = async {
            let client = connect(state, self.service).ok()?;
            client
                .peer_speed_test_support(&self.target.peer, self.target.network.as_deref())
                .await
                .ok()
        };
        let result = tokio::select! {
            biased;
            _ = updates.wait_for(|view| !self.current(view)) => return,
            result = tokio::time::timeout(DEADLINE, probe) => result,
        };
        self.finish(
            published,
            result
                .ok()
                .flatten()
                .unwrap_or(PeerSpeedTestSupport::Unconfirmed),
        );
    }
}

/// One lazy worker for all batches. Keeping its queue bounded also limits
/// outstanding requests when users repeatedly switch networks.
#[derive(Default)]
pub(super) struct Checker {
    sender: Option<mpsc::Sender<Job>>,
}

impl Checker {
    pub(super) fn request(
        &mut self,
        state: &Path,
        service: Option<ServiceStatus>,
        node: &str,
        targets: &[SpeedSupportTarget],
        retry: bool,
        published: &Published,
    ) {
        let pending = SpeedSupportState::Checking(Instant::now());
        let mut queued = Vec::new();
        published.send_if_modified(|view| {
            if view.node_id() != Some(node) {
                return false;
            }
            let Some(Ok(snapshot)) = view.result.as_ref() else {
                return false;
            };
            // Authorization can change while an action waits in the UI queue.
            let valid = targets
                .iter()
                .filter(|t| t.allowed(snapshot))
                .cloned()
                .collect::<Vec<_>>();
            queued = Arc::make_mut(view)
                .speed_support
                .reserve(&valid, retry, pending);
            !queued.is_empty()
        });
        if queued.is_empty() {
            return;
        }
        if self.sender.as_ref().is_none_or(mpsc::Sender::is_closed) {
            self.sender = Self::start(state.to_owned(), published.clone()).ok();
        }
        for target in queued {
            let job = Job {
                requester: node.to_owned(),
                target,
                pending,
                service,
            };
            let rejected = match &self.sender {
                Some(sender) => match sender.try_send(job) {
                    Ok(()) => continue,
                    Err(error) => error.into_inner(),
                },
                None => job,
            };
            rejected.finish(published, PeerSpeedTestSupport::Unconfirmed);
        }
    }

    fn start(state: PathBuf, published: Published) -> std::io::Result<mpsc::Sender<Job>> {
        let (send, receive) = mpsc::channel(MAX_PENDING);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        std::thread::Builder::new()
            .name("rusttier-desktop-speed-support".into())
            .spawn(move || {
                let tasks = tokio::task::LocalSet::new();
                tasks.block_on(
                    &runtime,
                    dispatch(receive, |job: Job| {
                        let state = state.clone();
                        let published = published.clone();
                        async move { job.run(&state, &published).await }
                    }),
                );
            })?;
        Ok(send)
    }
}

async fn dispatch<T, F, Fut>(mut queue: mpsc::Receiver<T>, run: F)
where
    F: Fn(T) -> Fut,
    Fut: Future<Output = ()> + 'static,
{
    let mut live = tokio::task::JoinSet::new();
    while let Some(job) = queue.recv().await {
        if live.len() == CONCURRENT {
            live.join_next().await;
        }
        live.spawn_local(run(job));
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Snapshot, Status, live_desktop_tests::network};
    use super::*;

    const CONFIRMED: SpeedSupportState =
        SpeedSupportState::Complete(PeerSpeedTestSupport::Confirmed {
            moon_endpoint: true,
        });
    fn target(network: Option<&str>) -> SpeedSupportTarget {
        SpeedSupportTarget {
            peer: "1122334455".into(),
            network: network.map(str::to_owned),
        }
    }

    #[test]
    fn negative_results_expire_first_and_new_demand_is_deduplicated() {
        let since = Instant::now();
        let positive = Entry {
            since,
            state: CONFIRMED,
        };
        let negative = Entry {
            since,
            state: SpeedSupportState::Complete(PeerSpeedTestSupport::Unconfirmed),
        };
        assert!(positive.fresh(since + RETRY_TTL));
        assert!(!negative.fresh(since + RETRY_TTL));
        assert!(!positive.fresh(since + CONFIRMED_TTL));

        let mut cache = Cache::default();
        let pending = SpeedSupportState::Checking(since);
        let requests = (0..MAX_PENDING + 1)
            .map(|id| target(Some(&id.to_string())))
            .collect::<Vec<_>>();
        assert_eq!(cache.reserve(&requests, false, pending).len(), MAX_PENDING);
        assert!(cache.reserve(&requests, true, pending).is_empty());
        cache.insert(requests[0].clone(), CONFIRMED);
        assert!(cache.reserve(&requests[..1], false, pending).is_empty());
        assert_eq!(cache.reserve(&requests[..1], true, pending), requests[..1]);
    }

    #[test]
    fn changed_authorization_cancels_only_affected_checks_and_discards_late_results() {
        let view = |enabled| View {
            result: Some(Ok(Snapshot {
                status: Status {
                    address: "9988776655".into(),
                    online: true,
                    tcp_fallback_active: false,
                },
                networks: vec![network("a", enabled), network("b", true)],
                peers: Arc::default(),
                peer_error: None,
                moons: None,
                peer_names: None,
                speed_test_responder: None,
                peer_speed_test: true,
                moon_speed_test: true,
            })),
            ..View::default()
        };
        let mut previous = view(true);
        let job = Job {
            requester: "9988776655".into(),
            target: target(Some("a")),
            pending: SpeedSupportState::Checking(Instant::now()),
            service: None,
        };
        previous
            .speed_support
            .insert(job.target.clone(), job.pending);
        previous.speed_support.insert(target(None), CONFIRMED);
        previous.speed_support.insert(target(Some("b")), CONFIRMED);
        let mut updated = view(false);
        updated.retain_speed_support(&previous);
        assert!(job.current(&previous));
        assert!(!job.current(&updated));
        assert_eq!(updated.speed_support.get(&target(None)), None);
        assert_eq!(
            updated.speed_support.get(&target(Some("b"))),
            Some(CONFIRMED)
        );
        let (published, current) = watch::channel(Arc::new(updated));
        job.finish(&published, PeerSpeedTestSupport::Unconfirmed);
        assert_eq!(current.borrow().speed_support.get(&job.target), None);
    }

    #[tokio::test]
    async fn parallel_dispatch_admits_the_next_job_only_after_a_slot_is_free() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (send, receive) = mpsc::channel(MAX_PENDING);
                let (started, mut observed) = mpsc::channel(MAX_PENDING);
                let release = Arc::new(tokio::sync::Notify::new());
                let gate = release.clone();
                let worker = tokio::task::spawn_local(dispatch(receive, move |id| {
                    let started = started.clone();
                    let gate = gate.clone();
                    async move {
                        started.send(id).await.unwrap();
                        gate.notified().await;
                    }
                }));
                for id in 0..=CONCURRENT {
                    send.try_send(id).unwrap();
                }
                for _ in 0..CONCURRENT {
                    tokio::time::timeout(Duration::from_secs(1), observed.recv())
                        .await
                        .unwrap()
                        .unwrap();
                }
                tokio::task::yield_now().await;
                assert!(observed.try_recv().is_err());
                release.notify_one();
                assert_eq!(
                    tokio::time::timeout(Duration::from_secs(1), observed.recv())
                        .await
                        .unwrap(),
                    Some(CONCURRENT)
                );
                drop(send);
                worker.await.unwrap();
            })
            .await;
    }
}
