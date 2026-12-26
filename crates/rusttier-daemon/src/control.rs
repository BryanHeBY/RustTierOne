//! Build the authenticated management router and expose local node state and controls.

use std::borrow::Cow;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{Next, from_fn, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use rusttier::NodeHandle;
use serde_json::{Map, Value, json};
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;

use crate::jsonp;
use crate::policy::NetworkPolicies;
use crate::sso::Sso;
use crate::tap::TapStates;
use crate::wire::TransportStatus;

mod moons;
mod mutations;
mod networks;
#[cfg(feature = "peer-speed-test")]
mod peer_speed_test;
mod peers;
#[cfg(feature = "network-probe")]
mod probe;
mod settings;

pub use mutations::Mutations;

#[cfg(test)]
mod tests;

type Result = std::result::Result<Json<Value>, ApiError>;

enum ApiError {
    Status(StatusCode),
    Empty(StatusCode),
    SettingsPublished {
        status: StatusCode,
        directory_synced: bool,
        responder_pending: bool,
    },
    BondRotateFailed,
    BondMtuRejected(&'static str),
    #[cfg(any(target_os = "linux", target_os = "android"))]
    JsonStatus(StatusCode, Value),
    #[cfg(feature = "moon-endpoints")]
    MoonProbe(String),
}

impl From<StatusCode> for ApiError {
    fn from(status: StatusCode) -> Self {
        Self::Status(status)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self {
            Self::Status(status) => status.into_response(),
            Self::Empty(status) => jsonp::empty(status),
            Self::SettingsPublished {
                status,
                directory_synced,
                responder_pending,
            } => (
                status,
                Json(json!({
                    "published": true,
                    "directorySync": if directory_synced { "confirmed" } else { "unconfirmed" },
                    "responderPending": responder_pending,
                })),
            )
                .into_response(),
            Self::BondRotateFailed => (StatusCode::BAD_REQUEST, Json(json!({}))).into_response(),
            Self::BondMtuRejected(message) => {
                (StatusCode::BAD_REQUEST, Json(json!(message))).into_response()
            }
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Self::JsonStatus(status, value) => (status, Json(value)).into_response(),
            #[cfg(feature = "moon-endpoints")]
            Self::MoonProbe(message) => {
                (StatusCode::BAD_REQUEST, Json(json!({"error": message}))).into_response()
            }
        }
    }
}

#[derive(Clone)]
struct Control {
    node: NodeHandle,
    version: (i32, i32, i32),
    // Serialize mutations that pair native node state with local policy or caches.
    mutations: Mutations,
    // Shared by the HTTP and local-socket routers, never restored across restarts.
    profile_revisions: Arc<Mutex<networks::ProfileRevisions>>,
    taps: TapStates,
    policies: NetworkPolicies,
    transport: TransportStatus,
    home_dir: Arc<PathBuf>,
    local_config: Arc<Mutex<Map<String, Value>>>,
    bind_override: Option<IpAddr>,
    sso: Option<Sso>,
    #[cfg(feature = "moon-endpoints")]
    moon_probe: Option<crate::moon_probe::MoonProbe>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    policy_rules: Option<crate::per_app::PolicyRuleController>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    port_forward: Option<crate::port_forward::PortForwardController>,
}

pub struct LocalManagement {
    pub home_dir: PathBuf,
    pub config: Arc<Mutex<Map<String, Value>>>,
    pub bind_override: Option<IpAddr>,
    pub sso: Option<Sso>,
    pub mutations: Mutations,
    #[cfg(feature = "moon-endpoints")]
    pub(crate) moon_probe: Option<crate::moon_probe::MoonProbe>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) policy_rules: Option<crate::per_app::PolicyRuleController>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) port_forward: Option<crate::port_forward::PortForwardController>,
}

pub fn router(
    node: NodeHandle,
    token: &str,
    taps: TapStates,
    policies: NetworkPolicies,
    transport: TransportStatus,
    local: LocalManagement,
) -> Router {
    let browser = local.sso.clone().map(Sso::router).unwrap_or_default();
    let routes = Router::new()
        .merge(settings::routes())
        .merge(peers::routes())
        .merge(moons::routes())
        .merge(networks::routes());
    #[cfg(feature = "network-probe")]
    let routes = routes.merge(probe::routes());
    #[cfg(feature = "peer-speed-test")]
    let routes = routes.merge(peer_speed_test::routes());
    routes
        .layer(from_fn_with_state(
            Arc::<[u8]>::from(token.as_bytes()),
            authenticate,
        ))
        // Add health after the token layer so it remains usable as a liveness probe.
        .route("/health", get(settings::health))
        .route_layer(from_fn(jsonp::render))
        .with_state(Control {
            node,
            version: rusttier::core_version(),
            mutations: local.mutations,
            profile_revisions: Arc::default(),
            taps,
            policies,
            transport,
            home_dir: Arc::new(local.home_dir),
            local_config: local.config,
            bind_override: local.bind_override,
            sso: local.sso,
            #[cfg(feature = "moon-endpoints")]
            moon_probe: local.moon_probe,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            policy_rules: local.policy_rules,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            port_forward: local.port_forward,
        })
        .merge(browser)
}

async fn authenticate(State(token): State<Arc<[u8]>>, request: Request, next: Next) -> Response {
    if crate::management::is_local_socket(&request)
        || request_token(&request).is_some_and(|candidate| bool::from(candidate.ct_eq(&token)))
    {
        next.run(request).await
    } else {
        (StatusCode::UNAUTHORIZED, Json(json!({}))).into_response()
    }
}

pub(crate) fn request_token(request: &Request) -> Option<Cow<'_, [u8]>> {
    let mut presented = request.headers().get_all("x-zt1-auth").iter();
    if let Some(candidate) = presented.next() {
        return presented
            .next()
            .is_none()
            .then_some(Cow::Borrowed(candidate.as_bytes()));
    }
    if let Some(query) = request.uri().query() {
        let mut credential = form_urlencoded::parse(query.as_bytes())
            .filter_map(|(key, value)| (key == "auth").then_some(value));
        if let Some(candidate) = credential.next() {
            return credential.next().is_none().then(|| match candidate {
                Cow::Borrowed(value) => Cow::Borrowed(value.as_bytes()),
                Cow::Owned(value) => Cow::Owned(value.into_bytes()),
            });
        }
    }
    let mut presented = request.headers().get_all(header::AUTHORIZATION).iter();
    let mut parts = presented.next()?.to_str().ok()?.split_ascii_whitespace();
    let scheme = parts.next()?;
    let credential = parts.next()?;
    (scheme.eq_ignore_ascii_case("bearer") && parts.next().is_none() && presented.next().is_none())
        .then_some(Cow::Borrowed(credential.as_bytes()))
}

fn hex_id(id: &str, width: usize) -> std::result::Result<u64, StatusCode> {
    if id.len() != width || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(StatusCode::NOT_FOUND);
    }
    u64::from_str_radix(id, 16).map_err(|_| StatusCode::NOT_FOUND)
}

fn node_error(error: rusttier::RuntimeError) -> StatusCode {
    eprintln!("rusttier-one control request failed: {error}");
    StatusCode::SERVICE_UNAVAILABLE
}
