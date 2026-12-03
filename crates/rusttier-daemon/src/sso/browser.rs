//! Handle browser login and callback routes and render a private completion page.

use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path as FsPath;
use std::sync::LazyLock;

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::get;
use minijinja::{Environment, State as TemplateState, Value, context, syntax::SyntaxConfig};
use regex::Regex;
use serde::Deserialize;

use super::{BrowserError, Sso};

pub(super) const TEMPLATE_FILE: &str = "sso-auth.template.html";

impl Sso {
    pub fn router(self) -> Router {
        Router::new()
            .route("/sso/login/{network}/{ticket}", get(login))
            .route("/sso", get(callback))
            .with_state(self)
    }
}

#[derive(Deserialize)]
pub(super) struct Callback {
    pub(super) code: Option<String>,
    pub(super) state: Option<String>,
    pub(super) error: Option<String>,
}

async fn login(
    State(sso): State<Sso>,
    Path((network, ticket)): Path<(String, String)>,
) -> Response {
    let Ok(network) = u64::from_str_radix(&network, 16) else {
        return BrowserPage::new(Err(BrowserError::Expired)).response(None);
    };
    let preparation = tokio::spawn(async move { sso.prepare(network, &ticket).await }).await;
    let error = match preparation {
        Ok(Ok(location)) => return private(Redirect::to(&location).into_response()),
        Ok(Err(error)) => error,
        Err(_) => BrowserError::Busy,
    };
    BrowserPage::new(Err(error)).response(None)
}

async fn callback(
    State(sso): State<Sso>,
    query: Result<Query<Callback>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let template = sso.0.template.clone();
    let (network, result) = match query {
        Ok(Query(query)) => tokio::spawn(async move { sso.exchange(query).await })
            .await
            .unwrap_or((None, Err(BrowserError::Busy))),
        Err(_) => (None, Err(BrowserError::Expired)),
    };
    let page = BrowserPage::new(result);
    let body = tokio::task::spawn_blocking(move || page.render(&template, network))
        .await
        .ok()
        .flatten();
    page.response(body)
}

#[derive(Clone, Copy)]
struct BrowserPage {
    status: StatusCode,
    message: &'static str,
}

impl BrowserPage {
    fn new(result: Result<(), BrowserError>) -> Self {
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
        Self { status, message }
    }

    fn render(self, template: &FsPath, network: Option<u64>) -> Option<String> {
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(template)
            .ok()?;
        if !file.metadata().ok()?.is_file() {
            return None;
        }
        let mut source = String::new();
        file.read_to_string(&mut source).ok()?;

        // Inja uses `else if` in both block tags and line statements.
        static ELSE_IF: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"(?m)(\{%[-+]?\s*|^[ \t]*##[ \t]*)else[ \t]+if\b")
                .expect("valid Inja conditional pattern")
        });
        let source = ELSE_IF.replace_all(&source, "${1}elif");
        let mut env = Environment::new();
        env.set_syntax(
            SyntaxConfig::builder()
                .line_statement_prefix("##")
                .build()
                .ok()?,
        );
        env.set_keep_trailing_newline(true);
        env.set_fuel(Some(100_000));
        env.add_function("exists", |state: &TemplateState<'_, '_>, name: &str| {
            state
                .lookup(name)
                .is_some_and(|value| !value.is_undefined())
        });
        env.add_function("default", |value: Value, fallback: Value| {
            if value.is_undefined() {
                fallback
            } else {
                value
            }
        });
        let network_id = network.map_or(Value::UNDEFINED, |id| Value::from(format!("{id:016x}")));
        env.render_named_str(
            TEMPLATE_FILE,
            &source,
            context! {
                networkId => network_id,
                isError => !self.status.is_success(),
                messageText => self.message,
            },
        )
        .ok()
    }

    fn response(self, body: Option<String>) -> Response {
        let body = body.unwrap_or_else(|| {
            format!(
                "<!doctype html><title>RustTier sign-in</title><p>{}</p>",
                self.message
            )
        });
        private((self.status, Html(body)).into_response())
    }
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
