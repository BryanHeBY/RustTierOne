//! Discover daemon credentials and send bounded requests to the RustTier management API.

#![warn(missing_docs)]

pub mod capabilities;
mod discovery;
pub mod migration;
pub mod moon_probe;
pub mod peer_names;
pub mod peer_speed_test;
pub mod per_app_routing;
pub mod port_forwarding;
pub mod probe;
pub mod service;
mod state_dir;
mod transport;
#[cfg(windows)]
mod windows;

pub use discovery::{MANAGEMENT_PORT_FILE, read_text_file};
pub use state_dir::default_state_dir;
#[cfg(windows)]
pub use state_dir::windows_service_state_dir;

use std::error::Error;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU16;
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;

use http_body_util::Full;
use hyper::body::Bytes;
use hyper::header::{CONTENT_TYPE, HOST, HeaderValue};
use hyper::{Method, Request};

use discovery::connection_credentials;
use transport::{ConnectError, read_body};

/// Connect to a running RustTier service over its management HTTP interface.
pub struct ManagementClient {
    endpoint: Endpoint,
}

enum Endpoint {
    Tcp {
        address: SocketAddr,
        auth: HeaderValue,
    },
    #[cfg(unix)]
    Unix { path: PathBuf, uid: u32 },
}

impl ManagementClient {
    /// Read the service discovery files unless an explicit port or token was provided.
    pub fn from_credentials(
        host: IpAddr,
        state_dir: &Path,
        port: Option<NonZeroU16>,
        token: Option<&str>,
    ) -> Result<Self, Box<dyn Error>> {
        let (port, auth) = connection_credentials(state_dir, port, token)?;
        Ok(Self {
            endpoint: Endpoint::Tcp {
                address: SocketAddr::new(host, port.get()),
                auth,
            },
        })
    }

    /// Connect through a permissions-controlled Unix socket.
    ///
    /// The client's connection verifies the listener's UID before sending a
    /// request. The packaged system service runs as UID zero.
    #[cfg(unix)]
    pub fn from_unix_socket(path: PathBuf, uid: u32) -> Self {
        Self {
            endpoint: Endpoint::Unix { path, uid },
        }
    }

    /// Build an authenticated API request for this service.
    pub fn request(
        &self,
        method: Method,
        endpoint: &str,
        json_body: Option<Bytes>,
    ) -> Result<Request<Full<Bytes>>, hyper::http::Error> {
        let mut builder = Request::builder().method(method).uri(endpoint);
        builder = match &self.endpoint {
            Endpoint::Tcp { address, auth } => builder
                .header(HOST, address.to_string())
                .header("x-zt1-auth", auth),
            #[cfg(unix)]
            Endpoint::Unix { .. } => builder.header(HOST, "localhost"),
        };
        if json_body.is_some() {
            builder = builder.header(CONTENT_TYPE, "application/json");
        }
        builder.body(Full::new(json_body.unwrap_or_default()))
    }

    // The pinned CLI uses status 0 and a short message when no HTTP response is available.
    /// Send a request using the status codes and error text expected by the CLI.
    pub async fn request_legacy(&self, request: Request<Full<Bytes>>) -> (u16, Bytes) {
        let mutating = !request.method().is_safe();
        let response = match self.send(request).await {
            Ok(response) => response,
            Err(error) => {
                if let Some(error) = error.downcast_ref::<ConnectError>() {
                    let message = if error.0.kind() == io::ErrorKind::ConnectionRefused {
                        b"connection failed".as_slice()
                    } else {
                        b"connection failed (2)".as_slice()
                    };
                    return (0, Bytes::from_static(message));
                }
                let timed_out =
                    std::iter::successors(Some(error.as_ref()), |&cause| cause.source())
                        .filter_map(|cause| cause.downcast_ref::<io::Error>())
                        .any(|cause| cause.kind() == io::ErrorKind::TimedOut);
                let message = if timed_out {
                    "timed out".to_owned()
                } else {
                    error.to_string()
                };
                if mutating {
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

    /// Send a request and return its bounded body if the service reports success.
    pub async fn request_success(
        &self,
        request: Request<Full<Bytes>>,
    ) -> Result<Bytes, Box<dyn Error>> {
        success_body(self.send(request).await?).await
    }

    async fn send(
        &self,
        request: Request<Full<Bytes>>,
    ) -> Result<hyper::Response<hyper::body::Incoming>, Box<dyn Error>> {
        match &self.endpoint {
            Endpoint::Tcp { address, .. } => transport::send(*address, request).await,
            #[cfg(unix)]
            Endpoint::Unix { path, uid } => transport::send_unix(path, *uid, request).await,
        }
    }
}

async fn success_body(
    response: hyper::Response<hyper::body::Incoming>,
) -> Result<Bytes, Box<dyn Error>> {
    let status = response.status();
    if !status.is_success() {
        if matches!(
            status,
            hyper::StatusCode::UNAUTHORIZED | hyper::StatusCode::FORBIDDEN
        ) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("daemon returned HTTP {status}"),
            )
            .into());
        }
        return Err(format!("daemon returned HTTP {status}").into());
    }
    read_body(response).await
}
