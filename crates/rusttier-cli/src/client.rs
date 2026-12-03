//! Discovers daemon credentials and sends bounded management API requests.

use std::error::Error;
use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU16;
use std::path::{Path, PathBuf};
use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{CONTENT_TYPE, HeaderValue};
use hyper::{Method, Request, Response};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RESPONSE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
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
        let mut connector = HttpConnector::new();
        connector.set_connect_timeout(Some(CONNECT_TIMEOUT));
        Ok(Self {
            http: Client::builder(TokioExecutor::new())
                .retry_canceled_requests(false)
                .build(connector),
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
        let mutating = !request.method().is_safe();
        let response = match self.response(request).await {
            Ok(response) => response,
            Err(error) => {
                let mut unknown = mutating;
                let message = if let Some(error) =
                    error.downcast_ref::<hyper_util::client::legacy::Error>()
                    && error.is_connect()
                {
                    unknown = false;
                    let refused = std::iter::successors(error.source(), |&cause| cause.source())
                        .filter_map(|cause| cause.downcast_ref::<io::Error>())
                        .any(|cause| cause.kind() == io::ErrorKind::ConnectionRefused);
                    if refused {
                        "connection failed".to_owned()
                    } else {
                        "connection failed (2)".to_owned()
                    }
                } else {
                    error.to_string()
                };
                if unknown {
                    return (
                        0,
                        Bytes::from(format!("{message}. Operation outcome unknown")),
                    );
                }
                return (0, Bytes::from(message));
            }
        };
        let status = response.status().as_u16();
        match read_body(response).await {
            Ok(body) => (status, body),
            Err(error) => (0, Bytes::from(format!("HTTP {status}: {error}"))),
        }
    }

    async fn response(
        &self,
        request: Request<Full<Bytes>>,
    ) -> Result<Response<Incoming>, Box<dyn Error>> {
        match tokio::time::timeout(RESPONSE_IDLE_TIMEOUT, self.http.request(request)).await {
            Ok(response) => Ok(response?),
            Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "timed out").into()),
        }
    }

    pub(super) async fn request_success(
        &self,
        request: Request<Full<Bytes>>,
    ) -> Result<Bytes, Box<dyn Error>> {
        let response = self.response(request).await?;
        let status = response.status();
        if !status.is_success() {
            return Err(format!("daemon returned HTTP {status}").into());
        }
        read_body(response).await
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

async fn read_body(response: Response<Incoming>) -> Result<Bytes, Box<dyn Error>> {
    let mut body = Limited::new(response.into_body(), MAX_RESPONSE_BYTES);
    let mut bytes = Vec::new();
    while let Some(frame) = tokio::time::timeout(RESPONSE_IDLE_TIMEOUT, body.frame()).await? {
        let frame = frame.map_err(|error| format!("could not read daemon response: {error}"))?;
        if let Ok(data) = frame.into_data() {
            bytes.extend_from_slice(&data);
        }
    }
    Ok(Bytes::from(bytes))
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
