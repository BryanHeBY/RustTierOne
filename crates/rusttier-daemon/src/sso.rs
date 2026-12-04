//! Coordinate browser authentication, OIDC callbacks, and session refreshes for joined networks.

use std::collections::HashMap;
use std::path::{Path as FsPath, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusttier::{NetworkConfig, NetworkStatus, NodeHandle, OidcChallenge};
use rusttier_oidc::{Client, PendingLogin, Session};
use subtle::ConstantTimeEq;
use tokio::sync::watch;
use tokio::task::AbortHandle;
use tokio::time::{Instant, sleep};

mod browser;

use browser::{Callback, TEMPLATE_FILE};

const ATTEMPT_DURATION: Duration = Duration::from_secs(600);
const REFRESH_EARLY_MS: u64 = 30_000;

#[derive(Clone)]
pub struct Sso(Arc<Inner>);

struct Inner {
    node: NodeHandle,
    client: Client,
    base: String,
    template: PathBuf,
    entries: Mutex<HashMap<u64, Entry>>,
}

struct Entry {
    challenge: OidcChallenge,
    ticket: String,
    created: Instant,
    // Dropping the entry closes this channel and cancels work tied to an old challenge.
    active: watch::Sender<()>,
    phase: Phase,
}

enum Phase {
    Ready,
    Preparing,
    Waiting(Box<PendingLogin>),
    Exchanging,
    Authorized {
        expires_at_ms: u64,
        task: Option<AbortHandle>,
    },
}

impl Drop for Entry {
    fn drop(&mut self) {
        if let Phase::Authorized {
            task: Some(task), ..
        } = &self.phase
        {
            task.abort();
        }
    }
}

#[derive(Default)]
pub struct View {
    pub login_url: Option<String>,
    pub expires_at_ms: Option<u64>,
}

impl Sso {
    pub fn new(node: NodeHandle, port: u16, home: &FsPath) -> Result<Self, rusttier_oidc::Error> {
        Ok(Self(Arc::new(Inner {
            node,
            client: Client::new()?,
            base: format!("http://localhost:{port}"),
            template: home.join(TEMPLATE_FILE),
            entries: Mutex::new(HashMap::new()),
        })))
    }

    pub fn view(&self, config: &NetworkConfig) -> View {
        let mut entries = self.0.entries.lock().unwrap();
        let Some(challenge) = config.sso.as_ref().and_then(|sso| sso.oidc.as_ref()) else {
            entries.remove(&config.id);
            return View::default();
        };
        if !matches!(
            config.status,
            NetworkStatus::Ok | NetworkStatus::AuthenticationRequired
        ) {
            entries.remove(&config.id);
            return View::default();
        }
        if let Some(Entry {
            phase:
                Phase::Authorized {
                    expires_at_ms,
                    task,
                },
            challenge: previous,
            ..
        }) = entries.get(&config.id)
            && session_applies(previous, challenge, config.status)
            && (*expires_at_ms > now_ms() || task.as_ref().is_some_and(|task| !task.is_finished()))
        {
            return View {
                expires_at_ms: (*expires_at_ms > now_ms()).then_some(*expires_at_ms),
                login_url: None,
            };
        }
        if config.status != NetworkStatus::AuthenticationRequired {
            entries.remove(&config.id);
            return View::default();
        }
        let replace = entries.get(&config.id).is_none_or(|entry| {
            entry.challenge != *challenge
                || entry.created.elapsed() >= ATTEMPT_DURATION
                || matches!(&entry.phase, Phase::Authorized { .. })
        });
        if replace {
            let mut randomness = [0; 32];
            if getrandom::fill(&mut randomness).is_err() {
                return View::default();
            }
            entries.insert(
                config.id,
                Entry {
                    challenge: challenge.clone(),
                    ticket: hex::encode(randomness),
                    created: Instant::now(),
                    active: watch::channel(()).0,
                    phase: Phase::Ready,
                },
            );
        }
        View {
            login_url: Some(format!(
                "{}/sso/login/{:016x}/{}",
                self.0.base, config.id, entries[&config.id].ticket
            )),
            expires_at_ms: None,
        }
    }

    pub fn forget(&self, network: u64) {
        self.0.entries.lock().unwrap().remove(&network);
    }

    async fn current_challenge(&self, network: u64) -> Option<OidcChallenge> {
        let config = self.0.node.network(network).await.ok()??;
        if config.status == NetworkStatus::AuthenticationRequired {
            return config.sso?.oidc;
        }
        None
    }

    async fn prepare(&self, network: u64, ticket: &str) -> Result<String, BrowserError> {
        let challenge = self
            .current_challenge(network)
            .await
            .ok_or(BrowserError::Expired)?;
        let mut active = {
            let mut entries = self.0.entries.lock().unwrap();
            let entry = entries
                .get_mut(&network)
                .filter(|entry| {
                    bool::from(entry.ticket.as_bytes().ct_eq(ticket.as_bytes()))
                        && entry.created.elapsed() < ATTEMPT_DURATION
                        && entry.challenge == challenge
                })
                .ok_or(BrowserError::Expired)?;
            match &entry.phase {
                Phase::Waiting(pending) => return Ok(pending.authorization_url().to_string()),
                Phase::Ready => entry.phase = Phase::Preparing,
                _ => return Err(BrowserError::Busy),
            }
            entry.active.subscribe()
        };

        let callback = format!("{}/sso", self.0.base);
        let result = tokio::select! {
            _ = active.changed() => return Err(BrowserError::Expired),
            result = self.0.client.begin(network, &challenge, &callback) => result,
        };
        let mut entries = self.0.entries.lock().unwrap();
        let entry = entries
            .get_mut(&network)
            .filter(|entry| entry.ticket == ticket && entry.created.elapsed() < ATTEMPT_DURATION)
            .ok_or(BrowserError::Expired)?;
        match result {
            Ok(pending) => {
                let location = pending.authorization_url().to_string();
                entry.phase = Phase::Waiting(Box::new(pending));
                Ok(location)
            }
            Err(error) => {
                entry.phase = Phase::Ready;
                Err(BrowserError::Oidc(error))
            }
        }
    }

    async fn exchange(&self, query: Callback) -> (Option<u64>, Result<(), BrowserError>) {
        let Some(state) = query.state else {
            return (None, Err(BrowserError::Expired));
        };
        let (network, ticket, challenge, pending, mut active) = {
            let mut entries = self.0.entries.lock().unwrap();
            let Some((&network, entry)) = entries.iter_mut().find(|(_, entry)| {
                entry.created.elapsed() < ATTEMPT_DURATION
                    && matches!(&entry.phase, Phase::Waiting(pending) if pending.matches_state(&state))
            }) else {
                return (None, Err(BrowserError::Expired));
            };
            let Phase::Waiting(pending) = std::mem::replace(&mut entry.phase, Phase::Exchanging)
            else {
                unreachable!()
            };
            (
                network,
                entry.ticket.clone(),
                entry.challenge.clone(),
                pending,
                entry.active.subscribe(),
            )
        };

        let result = match (query.error, query.code) {
            (None, Some(code))
                if self.current_challenge(network).await.as_ref() == Some(&challenge) =>
            {
                tokio::select! {
                    biased;
                    _ = active.changed() => return (Some(network), Err(BrowserError::Expired)),
                    result = pending.exchange_if(&state, code, || async {
                        self.current_challenge(network).await.as_ref() == Some(&challenge)
                    }) => result.map_err(BrowserError::Oidc),
                }
            }
            (Some(_), None) => Err(BrowserError::Denied),
            _ => Err(BrowserError::Expired),
        };
        {
            let mut entries = self.0.entries.lock().unwrap();
            let Some(entry) = entries
                .get_mut(&network)
                .filter(|entry| entry.ticket == ticket)
            else {
                return (Some(network), Err(BrowserError::Expired));
            };
            let session = match result {
                Ok(session) => session,
                Err(error) => {
                    entry.phase = Phase::Ready;
                    return (Some(network), Err(error));
                }
            };
            let expires_at_ms = session.expires_at_ms();
            let task = session.can_refresh().then(|| {
                tokio::spawn(renew(
                    Arc::downgrade(&self.0),
                    network,
                    ticket,
                    challenge,
                    session,
                ))
                .abort_handle()
            });
            entry.phase = Phase::Authorized {
                expires_at_ms,
                task,
            };
        }
        let _ = self.0.node.request_network_configuration(network).await;
        (Some(network), Ok(()))
    }
}

fn same_provider(previous: &OidcChallenge, current: &OidcChallenge) -> bool {
    (current.issuer_url.is_empty() || current.issuer_url == previous.issuer_url)
        && (current.authorization_service_url.is_empty()
            || current.authorization_service_url == previous.authorization_service_url)
        && (current.client_id.is_empty() || current.client_id == previous.client_id)
}

fn session_applies(
    previous: &OidcChallenge,
    current: &OidcChallenge,
    status: NetworkStatus,
) -> bool {
    match status {
        NetworkStatus::Ok => same_provider(previous, current),
        // A live lease can finish handling its own challenge. A new nonce or
        // state starts a separate login even if the provider stayed the same.
        NetworkStatus::AuthenticationRequired => previous == current,
        _ => false,
    }
}

async fn renew(
    weak: Weak<Inner>,
    network: u64,
    ticket: String,
    challenge: OidcChallenge,
    mut session: Session,
) {
    let mut delay = refresh_delay(session.expires_at_ms());
    let mut retry_deadline = None;
    loop {
        sleep(delay).await;
        let Some(inner) = weak.upgrade() else { return };
        if !renewal_applies(&inner, network, &ticket, &challenge).await {
            return;
        }
        let renewed = session
            .refresh_if(|| renewal_applies(&inner, network, &ticket, &challenge))
            .await;
        if renewed.is_ok() {
            retry_deadline = None;
            let expires_at = session.expires_at_ms();
            {
                let mut entries = inner.entries.lock().unwrap();
                let Some(entry) = entries
                    .get_mut(&network)
                    .filter(|entry| entry.ticket == ticket)
                else {
                    return;
                };
                if let Phase::Authorized { expires_at_ms, .. } = &mut entry.phase {
                    *expires_at_ms = expires_at;
                }
            }
            let _ = inner.node.request_network_configuration(network).await;
            delay = refresh_delay(expires_at);
        } else if session.renewal_pending()
            || matches!(renewed, Err(rusttier_oidc::Error::TokenUnavailable))
        {
            let deadline =
                *retry_deadline.get_or_insert_with(|| Instant::now() + Duration::from_secs(120));
            let Some(retry) = session.renewal_retry_delay(Duration::from_secs(5)) else {
                return;
            };
            if retry >= deadline.saturating_duration_since(Instant::now()) {
                return;
            }
            delay = retry;
        } else {
            return;
        }
    }
}

async fn renewal_applies(
    inner: &Inner,
    network: u64,
    ticket: &str,
    challenge: &OidcChallenge,
) -> bool {
    let Ok(Some(config)) = inner.node.network(network).await else {
        return false;
    };
    config
        .sso
        .and_then(|sso| sso.oidc)
        .as_ref()
        .is_some_and(|current| session_applies(challenge, current, config.status))
        && inner
            .entries
            .lock()
            .unwrap()
            .get(&network)
            .is_some_and(|entry| entry.ticket == ticket)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn refresh_delay(expiry: u64) -> Duration {
    Duration::from_millis(
        expiry
            .saturating_sub(now_ms() + REFRESH_EARLY_MS)
            .max(1_000),
    )
}

enum BrowserError {
    Expired,
    Busy,
    Denied,
    Oidc(rusttier_oidc::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_controller_challenges_replace_a_live_session() {
        let original = OidcChallenge {
            issuer_url: "https://issuer.example".into(),
            authorization_service_url: "https://controller.example/authorize".into(),
            client_id: "client".into(),
            provider: "default".into(),
            nonce: "first-nonce".into(),
            state: "first-state".into(),
        };
        assert!(session_applies(
            &original,
            &original,
            NetworkStatus::AuthenticationRequired
        ));
        for updated in [
            OidcChallenge {
                nonce: "next-nonce".into(),
                ..original.clone()
            },
            OidcChallenge {
                state: "next-state".into(),
                ..original.clone()
            },
        ] {
            assert!(!session_applies(
                &original,
                &updated,
                NetworkStatus::AuthenticationRequired
            ));
        }
    }
}
