//! Render legacy JSONP replies for management requests that opt into callbacks.

use axum::Json;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::json;

#[derive(Clone, Copy)]
struct Empty;

pub fn empty(status: StatusCode) -> Response {
    let mut response = (status, Json(json!({}))).into_response();
    response.extensions_mut().insert(Empty);
    response
}

pub async fn render(request: Request, next: Next) -> Response {
    let callback = callback_name(request.uri().query());
    if matches!(callback, Ok(None)) {
        return next.run(request).await;
    }
    // Validate before a mutation, even when the handler would return an error.
    if let Err(status) = callback
        && !request.method().is_safe()
    {
        return status.into_response();
    }
    let response = next.run(request).await;
    if !response
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|value| value == "application/json")
    {
        return response;
    }
    let callback = match callback {
        Ok(Some(callback)) => callback,
        Ok(None) => return response,
        Err(status) => return status.into_response(),
    };
    let (mut parts, body) = response.into_parts();
    let body = if parts.extensions.remove::<Empty>().is_some() {
        "null".into()
    } else {
        let Ok(json) = to_bytes(body, usize::MAX).await else {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        let Ok(json) = std::str::from_utf8(&json) else {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        escape_script(json)
    };
    let script = format!("{callback}({body});");
    parts.headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/javascript"),
    );
    parts
        .headers
        .insert(header::CONTENT_LENGTH, script.len().into());
    parts.headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    parts
        .headers
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Response::from_parts(parts, Body::from(script))
}

fn callback_name(query: Option<&str>) -> Result<Option<String>, StatusCode> {
    let mut values = form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .filter_map(|(key, value)| (key == "jsonp").then_some(value));
    let Some(callback) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() || !callback.split('.').all(identifier) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(Some(callback.into_owned()))
}

fn identifier(segment: &str) -> bool {
    let mut bytes = segment.bytes();
    bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || matches!(byte, b'_' | b'$'))
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$'))
}

fn escape_script(json: &str) -> String {
    let mut escaped = String::with_capacity(json.len());
    for character in json.chars() {
        match character {
            '<' => escaped.push_str(r"\u003c"),
            '\u{2028}' => escaped.push_str(r"\u2028"),
            '\u{2029}' => escaped.push_str(r"\u2029"),
            _ => escaped.push(character),
        }
    }
    escaped
}
