//! Serialize management operations by object and drain accepted work at shutdown.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use tokio::sync::{Mutex as AsyncMutex, watch};

const MAX_ACCEPTED_MUTATIONS: usize = 128;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Key {
    Settings,
    Network(u64),
    Moon(u64),
}

#[derive(Clone, Default)]
pub struct Mutations(Arc<Inner>);

#[derive(Default)]
struct Inner {
    state: Mutex<State>,
    idle: watch::Sender<()>,
}

#[derive(Default)]
struct State {
    closed: bool,
    accepted: usize,
    active: HashMap<Key, Arc<AsyncMutex<()>>>,
}

impl Mutations {
    pub(super) async fn run<T: Send + 'static>(
        &self,
        key: Key,
        work: impl Future<Output = T> + Send + 'static,
    ) -> Result<T, StatusCode> {
        let operation = {
            let mut state = self.0.state.lock().unwrap();
            if state.closed || state.accepted >= MAX_ACCEPTED_MUTATIONS {
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
            state.accepted += 1;
            Operation {
                inner: self.0.clone(),
                key,
                gate: Some(state.active.entry(key).or_default().clone()),
            }
        };
        // The operation outlives the HTTP connection that accepted it.
        tokio::spawn(async move {
            let _lock = operation.gate.as_ref().unwrap().lock().await;
            work.await
        })
        .await
        .map_err(|error| {
            eprintln!("rusttier-one management operation failed: {error}");
            StatusCode::INTERNAL_SERVER_ERROR
        })
    }

    pub async fn close_and_wait(&self) {
        let mut idle = self.0.idle.subscribe();
        {
            let mut state = self.0.state.lock().unwrap();
            state.closed = true;
            if state.active.is_empty() {
                return;
            }
        }
        let _ = idle.changed().await;
    }
}

struct Operation {
    inner: Arc<Inner>,
    key: Key,
    gate: Option<Arc<AsyncMutex<()>>>,
}

impl Drop for Operation {
    fn drop(&mut self) {
        let mut state = self.inner.state.lock().unwrap();
        state.accepted -= 1;
        if Arc::strong_count(self.gate.as_ref().unwrap()) == 2 {
            state.active.remove(&self.key);
            if state.active.is_empty() {
                self.inner.idle.send_replace(());
            }
        }
        // Retire this reference under the same lock as the last-user check.
        self.gate.take();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::sync::oneshot;
    use tokio::time::{sleep, timeout};

    #[tokio::test(start_paused = true)]
    async fn drains_detached_work_without_serializing_other_keys() {
        let mutations = Mutations::default();
        let (entered, running) = oneshot::channel();
        let (finished, done) = oneshot::channel();
        let client = tokio::spawn({
            let mutations = mutations.clone();
            async move {
                mutations
                    .run(Key::Settings, async move {
                        entered.send(()).unwrap();
                        sleep(Duration::from_secs(12)).await;
                        finished.send(()).unwrap();
                    })
                    .await
            }
        });
        running.await.unwrap();
        client.abort();
        timeout(
            Duration::from_secs(1),
            mutations.run(Key::Network(65), async {}),
        )
        .await
        .unwrap()
        .unwrap();
        let mut done = done;
        assert!(
            timeout(Duration::from_secs(5), mutations.close_and_wait())
                .await
                .is_err()
        );
        assert!(done.try_recv().is_err());
        mutations.close_and_wait().await;
        done.await.unwrap();
        assert_eq!(
            mutations.run(Key::Settings, async {}).await,
            Err(StatusCode::SERVICE_UNAVAILABLE)
        );
    }
}
