//! Discovers daemon credentials and sends bounded management API requests.

use std::error::Error;
use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU16;
use std::path::{Path, PathBuf};
use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::header::{CONTENT_TYPE, HeaderValue};
use hyper::{Method, Request, Response};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

pub(super) struct ManagementClient {
    http: Client<HttpConnector, Full<Bytes>>,
    address: SocketAddr,
    auth: HeaderValue,
}

impl ManagementClient {
    pub(super) fn from_credentials(
        host: IpAddr,
        state_dir: &Path,
        port: Option<NonZeroU16>,
        token: Option<&str>,
    ) -> Result<Self, Box<dyn Error>> {
        let (port, auth) = connection_credentials(state_dir, port, token)?;
        Ok(Self {
            http: Client::builder(TokioExecutor::new()).build_http(),
            address: SocketAddr::new(host, port.get()),
            auth,
        })
    }

    pub(super) fn request(
        &self,
        method: Method,
        endpoint: &str,
        json_body: Option<Bytes>,
    ) -> Result<Request<Full<Bytes>>, hyper::http::Error> {
        let mut builder = Request::builder()
            .method(method)
            .uri(format!("http://{}{endpoint}", self.address))
            .header("x-zt1-auth", &self.auth);
        if json_body.is_some() {
            builder = builder.header(CONTENT_TYPE, "application/json");
        }
        builder.body(Full::new(json_body.unwrap_or_default()))
    }

    // The pinned CLI uses status 0 and a short message when no HTTP response is available.
    pub(super) async fn request_legacy(&self, request: Request<Full<Bytes>>) -> (u16, Bytes) {
        let response = tokio::time::timeout(REQUEST_TIMEOUT, async {
            let response = self.http.request(request).await.map_err(|error| {
                if error.is_connect() {
                    let refused = std::iter::successors(error.source(), |&cause| cause.source())
                        .filter_map(|cause| cause.downcast_ref::<io::Error>())
                        .any(|cause| cause.kind() == io::ErrorKind::ConnectionRefused);
                    if refused {
                        "connection failed"
                    } else {
                        "connection failed (2)"
                    }
                    .to_owned()
                } else {
                    error.to_string()
                }
            })?;
            let status = response.status().as_u16();
            let body = read_body(response)
                .await
                .map_err(|error| error.to_string())?;
            Ok::<_, String>((status, body))
        })
        .await;
        match response {
            Ok(Ok(response)) => response,
            Ok(Err(error)) => (0, Bytes::from(error)),
            Err(_) => (0, Bytes::from_static(b"timed out")),
        }
    }

    pub(super) async fn request_success(
        &self,
        request: Request<Full<Bytes>>,
    ) -> Result<Bytes, Box<dyn Error>> {
        tokio::time::timeout(REQUEST_TIMEOUT, async {
            let response = self.http.request(request).await?;
            let status = response.status();
            if !status.is_success() {
                return Err(format!("daemon returned HTTP {status}").into());
            }
            read_body(response).await
        })
        .await?
    }
}

fn connection_credentials(
    state_dir: &Path,
    port: Option<NonZeroU16>,
    token: Option<&str>,
) -> Result<(NonZeroU16, HeaderValue), Box<dyn Error>> {
    let port = match port {
        Some(port) => port,
        None => {
            let path = state_dir.join("zerotier-one.port");
            let contents = fs::read_to_string(&path)
                .map_err(|error| format!("could not read {}: {error}", path.display()))?;
            contents
                .trim()
                .parse()
                .map_err(|_| format!("invalid port in {}", path.display()))?
        }
    };
    let mut auth = match token {
        Some(token) => {
            HeaderValue::from_str(token.trim()).map_err(|_| "invalid authentication token")?
        }
        None => discover_auth_token(state_dir)?,
    };
    if auth.is_empty() {
        return Err("missing authentication token".into());
    }
    auth.set_sensitive(true);
    Ok((port, auth))
}

fn discover_auth_token(state_dir: &Path) -> Result<HeaderValue, Box<dyn Error>> {
    let state_token = state_dir.join("authtoken.secret");
    if let Some(token) = read_auth_token(&state_token)? {
        return Ok(token);
    }
    // The CLI user can keep a copy of an otherwise unreadable daemon token here.
    if let Some(home) = std::env::var_os("HOME").filter(|value| !value.is_empty()) {
        let copied_token = PathBuf::from(home).join(".zeroTierOneAuthToken");
        if let Some(token) = read_auth_token(&copied_token)? {
            return Ok(token);
        }
    }
    Err(format!(
        "no readable authentication token in {} or ~/.zeroTierOneAuthToken",
        state_token.display()
    )
    .into())
}

fn read_auth_token(path: &Path) -> Result<Option<HeaderValue>, Box<dyn Error>> {
    let contents = match fs::read_to_string(path) {
        Ok(contents) => contents,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
            ) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(format!("could not read {}: {error}", path.display()).into()),
    };
    let contents =
        contents.trim_matches(|character: char| character.is_whitespace() || character == '\0');
    if contents.is_empty() {
        return Ok(None);
    }
    let token = HeaderValue::from_str(contents)
        .map_err(|_| format!("invalid authentication token in {}", path.display()))?;
    Ok(Some(token))
}

async fn read_body(response: Response<hyper::body::Incoming>) -> Result<Bytes, Box<dyn Error>> {
    let body = Limited::new(response.into_body(), MAX_RESPONSE_BYTES)
        .collect()
        .await
        .map_err(|error| format!("could not read daemon response: {error}"))?;
    Ok(body.to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_a_token_with_legacy_boundary_padding() {
        let state = tempfile::tempdir().unwrap();
        let path = state.path().join("authtoken.secret");
        fs::write(&path, b" \0\ttest-token\r\n\0").unwrap();
        assert_eq!(read_auth_token(&path).unwrap().unwrap(), "test-token");

        fs::write(&path, b"test\0-token").unwrap();
        assert!(read_auth_token(&path).is_err());
    }
}
