use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::get;
use rusttier::{NetworkConfig, NetworkStatus, NodeHandle, OidcChallenge};
use rusttier_oidc::{Client, PendingLogin, Session};
use serde::Deserialize;
use subtle::ConstantTimeEq;
use tokio::sync::watch;
use tokio::task::AbortHandle;
use tokio::time::{Instant, sleep};

const ATTEMPT_DURATION: Duration = Duration::from_secs(600);
const REFRESH_EARLY_MS: u64 = 30_000;

#[derive(Clone)]
pub struct Sso(Arc<Inner>);

struct Inner {
    node: NodeHandle,
    client: Client,
    base: String,
    entries: Mutex<HashMap<u64, Entry>>,
}

struct Entry {
    challenge: OidcChallenge,
    ticket: String,
    created: Instant,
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
    pub fn new(node: NodeHandle, port: u16) -> Result<Self, rusttier_oidc::Error> {
        Ok(Self(Arc::new(Inner {
            node,
            client: Client::new()?,
            base: format!("http://localhost:{port}"),
            entries: Mutex::new(HashMap::new()),
        })))
    }

    pub fn router(self) -> Router {
        Router::new()
            .route("/sso/login/{network}/{ticket}", get(login))
            .route("/sso", get(callback))
            .with_state(self)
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
            phase: Phase::Authorized { expires_at_ms, .. },
            challenge: previous,
            ..
        }) = entries.get(&config.id)
            && *expires_at_ms > now_ms()
            && same_provider(previous, challenge)
        {
            return View {
                expires_at_ms: Some(*expires_at_ms),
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

    async fn exchange(&self, query: Callback) -> Result<(), BrowserError> {
        let state = query.state.ok_or(BrowserError::Expired)?;
        let (network, ticket, challenge, pending, mut active) = {
            let mut entries = self.0.entries.lock().unwrap();
            let (&network, entry) = entries.iter_mut().find(|(_, entry)| {
                entry.created.elapsed() < ATTEMPT_DURATION
                    && matches!(&entry.phase, Phase::Waiting(pending) if pending.matches_state(&state))
            }).ok_or(BrowserError::Expired)?;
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
                    _ = active.changed() => return Err(BrowserError::Expired),
                    result = pending.exchange(&state, code) => result.map_err(BrowserError::Oidc),
                }
            }
            (Some(_), None) => Err(BrowserError::Denied),
            _ => Err(BrowserError::Expired),
        };
        {
            let mut entries = self.0.entries.lock().unwrap();
            let entry = entries
                .get_mut(&network)
                .filter(|entry| entry.ticket == ticket)
                .ok_or(BrowserError::Expired)?;
            let session = match result {
                Ok(session) => session,
                Err(error) => {
                    entry.phase = Phase::Ready;
                    return Err(error);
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
        Ok(())
    }
}

fn same_provider(previous: &OidcChallenge, current: &OidcChallenge) -> bool {
    (current.issuer_url.is_empty() || current.issuer_url == previous.issuer_url)
        && (current.authorization_service_url.is_empty()
            || current.authorization_service_url == previous.authorization_service_url)
        && (current.client_id.is_empty() || current.client_id == previous.client_id)
}

async fn renew(
    weak: Weak<Inner>,
    network: u64,
    ticket: String,
    challenge: OidcChallenge,
    mut session: Session,
) {
    let mut delay = refresh_delay(session.expires_at_ms());
    loop {
        sleep(delay).await;
        let Some(inner) = weak.upgrade() else { return };
        let Ok(Some(config)) = inner.node.network(network).await else {
            return;
        };
        let current = config.sso.and_then(|sso| sso.oidc);
        if !matches!(
            config.status,
            NetworkStatus::Ok | NetworkStatus::AuthenticationRequired
        ) || !current
            .as_ref()
            .is_some_and(|current| same_provider(&challenge, current))
        {
            return;
        }
        let renewed = session.refresh().await.is_ok();
        if renewed {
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
        } else {
            let remaining = session.expires_at_ms().saturating_sub(now_ms());
            if remaining == 0 {
                return;
            }
            delay = Duration::from_millis(remaining.min(5_000));
        }
    }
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

#[derive(Deserialize)]
struct Callback {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

async fn login(
    State(sso): State<Sso>,
    Path((network, ticket)): Path<(String, String)>,
) -> Response {
    let Ok(network) = u64::from_str_radix(&network, 16) else {
        return browser_response(Err(BrowserError::Expired));
    };
    let preparation = tokio::spawn(async move { sso.prepare(network, &ticket).await }).await;
    match preparation {
        Ok(Ok(location)) => private(Redirect::to(&location).into_response()),
        Ok(Err(error)) => browser_response(Err(error)),
        Err(_) => browser_response(Err(BrowserError::Busy)),
    }
}

async fn callback(
    State(sso): State<Sso>,
    query: Result<Query<Callback>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let Ok(Query(query)) = query else {
        return browser_response(Err(BrowserError::Expired));
    };
    let result = tokio::spawn(async move { sso.exchange(query).await })
        .await
        .unwrap_or(Err(BrowserError::Busy));
    browser_response(result)
}

enum BrowserError {
    Expired,
    Busy,
    Denied,
    Oidc(rusttier_oidc::Error),
}

fn browser_response(result: Result<(), BrowserError>) -> Response {
    let (status, message) = match result {
        Ok(()) => (StatusCode::OK, "Sign-in complete. You can close this tab."),
        Err(BrowserError::Expired) => (
            StatusCode::BAD_REQUEST,
            "This login link or callback has expired.",
        ),
        Err(BrowserError::Busy) => (
            StatusCode::CONFLICT,
            "A login request is already in progress.",
        ),
        Err(BrowserError::Denied) => (
            StatusCode::BAD_REQUEST,
            "The identity provider declined the login.",
        ),
        Err(BrowserError::Oidc(error)) => (StatusCode::BAD_GATEWAY, browser_oidc_error(&error)),
    };
    private(
        (
            status,
            Html(format!(
                "<!doctype html><title>RustTier sign-in</title><p>{message}</p>"
            )),
        )
            .into_response(),
    )
}

fn browser_oidc_error(error: &rusttier_oidc::Error) -> &'static str {
    match error {
        rusttier_oidc::Error::Capacity => {
            "The network requires an available seat. Contact your administrator."
        }
        rusttier_oidc::Error::Discovery => {
            "Could not contact the identity provider. Try opening the login link again."
        }
        _ => "Sign-in could not be completed. Try opening the login link again.",
    }
}

fn private(mut response: Response) -> Response {
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("no-referrer"),
    );
    response
}
