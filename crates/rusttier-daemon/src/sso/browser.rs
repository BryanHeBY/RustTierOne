//! Handle browser login and callback routes and render a private completion page.

use std::path::Path as FsPath;
use std::sync::LazyLock;

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::get;
use minijinja::{Environment, State as TemplateState, Value, context, syntax::SyntaxConfig};
use regex::Regex;
use rusttier_i18n::Language;
use serde::Deserialize;

use super::{BrowserError, Sso};

pub(super) const TEMPLATE_FILE: &str = "sso-auth.template.html";
const MAX_TEMPLATE_BYTES: u64 = 256 * 1024;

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
    headers: HeaderMap,
) -> Response {
    let language = browser_language(&headers);
    let Ok(network) = u64::from_str_radix(&network, 16) else {
        return BrowserPage::new(language, Err(BrowserError::Expired)).response(None);
    };
    let preparation = tokio::spawn(async move { sso.prepare(network, &ticket).await }).await;
    let error = match preparation {
        Ok(Ok(location)) => return private(Redirect::to(&location).into_response()),
        Ok(Err(error)) => error,
        Err(_) => BrowserError::Busy,
    };
    BrowserPage::new(language, Err(error)).response(None)
}

async fn callback(
    State(sso): State<Sso>,
    query: Result<Query<Callback>, axum::extract::rejection::QueryRejection>,
    headers: HeaderMap,
) -> Response {
    let template = sso.0.template.clone();
    let (network, result) = match query {
        Ok(Query(query)) => tokio::spawn(async move { sso.exchange(query).await })
            .await
            .unwrap_or((None, Err(BrowserError::Busy))),
        Err(_) => (None, Err(BrowserError::Expired)),
    };
    let page = BrowserPage::new(browser_language(&headers), result);
    let body = tokio::task::spawn_blocking(move || page.render(&template, network))
        .await
        .ok()
        .flatten();
    page.response(body)
}

fn browser_language(headers: &HeaderMap) -> Language {
    headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|value| value.to_str().ok())
        .map_or_else(Language::default, Language::accept_language)
}

#[derive(Clone, Copy)]
struct BrowserPage {
    language: Language,
    title: &'static str,
    status: StatusCode,
    message: &'static str,
}

impl BrowserPage {
    fn new(language: Language, result: Result<(), BrowserError>) -> Self {
        let page = match result {
            Ok(()) => (StatusCode::OK, 0),
            Err(BrowserError::Expired) => (StatusCode::BAD_REQUEST, 1),
            Err(BrowserError::Busy) => (StatusCode::CONFLICT, 2),
            Err(BrowserError::Denied) => (StatusCode::BAD_REQUEST, 3),
            Err(BrowserError::Oidc(rusttier_oidc::Error::Capacity)) => (StatusCode::BAD_GATEWAY, 4),
            Err(BrowserError::Oidc(rusttier_oidc::Error::Discovery)) => {
                (StatusCode::BAD_GATEWAY, 5)
            }
            Err(BrowserError::Oidc(_)) => (StatusCode::BAD_GATEWAY, 6),
        };
        let (title, messages) = match language {
            Language::English => (
                "RustTier sign-in",
                [
                    "Sign-in complete. You can close this tab.",
                    "This login link or callback has expired.",
                    "A login request is already in progress.",
                    "The identity provider declined the login.",
                    "The network requires an available seat. Contact your administrator.",
                    "Could not contact the identity provider. Try opening the login link again.",
                    "Sign-in could not be completed. Try opening the login link again.",
                ],
            ),
            Language::SimplifiedChinese => (
                "RustTier 登录",
                [
                    "登录完成。你可以关闭此标签页。",
                    "此登录链接或回调已过期。",
                    "已有登录请求正在处理。",
                    "身份提供商拒绝了此次登录。",
                    "此网络需要可用的成员席位。请联系管理员。",
                    "无法联系身份提供商。请重新打开登录链接。",
                    "未能完成登录。请重新打开登录链接。",
                ],
            ),
        };
        Self {
            language,
            title,
            status: page.0,
            message: messages[page.1],
        }
    }

    fn render(self, template: &FsPath, network: Option<u64>) -> Option<String> {
        let source =
            String::from_utf8(crate::credentials::read_config(template, MAX_TEMPLATE_BYTES).ok()?)
                .ok()?;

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
                language => self.language.tag(),
            },
        )
        .ok()
    }

    fn response(self, body: Option<String>) -> Response {
        let body = body.unwrap_or_else(|| {
            format!(
                "<!doctype html><html lang=\"{}\"><title>{}</title><p>{}</p></html>",
                self.language.tag(),
                self.title,
                self.message
            )
        });
        private(
            (
                self.status,
                [
                    (
                        header::CONTENT_LANGUAGE,
                        HeaderValue::from_static(self.language.tag()),
                    ),
                    (header::VARY, HeaderValue::from_static("Accept-Language")),
                ],
                Html(body),
            )
                .into_response(),
        )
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn serves_the_selected_language_without_caching_the_login_result() {
        let response = BrowserPage::new(Language::SimplifiedChinese, Ok(())).response(None);
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_LANGUAGE], "zh-CN");
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let html = std::str::from_utf8(&body).unwrap();
        assert!(html.contains("lang=\"zh-CN\"") && html.contains("登录完成"));
    }
}
