//! Discover daemon credentials and send bounded requests to the RustTier management API.

#![warn(missing_docs)]

mod state_dir;
#[cfg(windows)]
mod windows;

pub use state_dir::default_state_dir;

use std::error::Error;
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU16;
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{CONTENT_TYPE, HOST, HeaderValue};
use hyper::{Method, Request, Response};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{Instant, Sleep};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RESPONSE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_PORT_FILE_BYTES: u64 = 64;
const MAX_TOKEN_FILE_BYTES: u64 = 4096;

/// Connect to a running RustTier service over its management HTTP interface.
pub struct ManagementClient {
    address: SocketAddr,
    auth: HeaderValue,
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
            address: SocketAddr::new(host, port.get()),
            auth,
        })
    }

    /// Build an authenticated API request for this service.
    pub fn request(
        &self,
        method: Method,
        endpoint: &str,
        json_body: Option<Bytes>,
    ) -> Result<Request<Full<Bytes>>, hyper::http::Error> {
        let mut builder = Request::builder()
            .method(method)
            .uri(endpoint)
            .header(HOST, self.address.to_string())
            .header("x-zt1-auth", &self.auth);
        if json_body.is_some() {
            builder = builder.header(CONTENT_TYPE, "application/json");
        }
        builder.body(Full::new(json_body.unwrap_or_default()))
    }

    // The pinned CLI uses status 0 and a short message when no HTTP response is available.
    /// Send a request using the status codes and error text expected by the CLI.
    pub async fn request_legacy(&self, request: Request<Full<Bytes>>) -> (u16, Bytes) {
        let mutating = !request.method().is_safe();
        let response = match self.response(request).await {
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

    async fn response(
        &self,
        request: Request<Full<Bytes>>,
    ) -> Result<Response<Incoming>, Box<dyn Error>> {
        let socket = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(self.address))
            .await
            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
            .map_err(ConnectError)?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(IdleSocket {
                socket,
                deadline: Box::pin(tokio::time::sleep(RESPONSE_IDLE_TIMEOUT)),
            }))
            .await?;
        tokio::spawn(connection);
        Ok(sender.send_request(request).await?)
    }

    /// Send a request and return its bounded body if the service reports success.
    pub async fn request_success(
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

#[derive(Debug)]
struct ConnectError(io::Error);

impl std::fmt::Display for ConnectError {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(output, "could not connect to daemon: {}", self.0)
    }
}

impl Error for ConnectError {}

// Observe TCP reads before Hyper buffers them into headers or body frames.
struct IdleSocket<S> {
    socket: S,
    deadline: Pin<Box<Sleep>>,
}

impl<S: AsyncRead + Unpin> AsyncRead for IdleSocket<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let filled = buffer.filled().len();
        match Pin::new(&mut self.socket).poll_read(cx, buffer) {
            Poll::Ready(Ok(())) => {
                if buffer.filled().len() != filled {
                    self.deadline
                        .as_mut()
                        .reset(Instant::now() + RESPONSE_IDLE_TIMEOUT);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Pending => {
                ready!(self.deadline.as_mut().poll(cx));
                Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, "timed out")))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for IdleSocket<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.socket).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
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
            let contents = read_text_file(&path, MAX_PORT_FILE_BYTES)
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
    #[cfg(unix)]
    if let Some(home) = std::env::var_os("HOME").filter(|value| !value.is_empty()) {
        let copied_token = PathBuf::from(home).join(".zeroTierOneAuthToken");
        if let Some(token) = read_auth_token(&copied_token)? {
            return Ok(token);
        }
    }
    let searched = state_token.display();
    #[cfg(unix)]
    let searched = format!("{searched} or ~/.zeroTierOneAuthToken");
    Err(format!("no readable authentication token in {searched}").into())
}

fn read_auth_token(path: &Path) -> Result<Option<HeaderValue>, Box<dyn Error>> {
    let contents = match read_text_file(path, MAX_TOKEN_FILE_BYTES) {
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

/// Read UTF-8 configuration from a regular file, bounded by `limit` bytes.
pub fn read_text_file(path: &Path, limit: u64) -> io::Result<String> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular file",
        ));
    }
    let mut contents = Vec::new();
    if metadata.len() <= limit {
        file.take(limit + 1).read_to_end(&mut contents)?;
        if contents.len() as u64 <= limit {
            return String::from_utf8(contents)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::FileTooLarge,
        "file exceeds the size limit",
    ))
}

async fn read_body(response: Response<Incoming>) -> Result<Bytes, Box<dyn Error>> {
    let mut body = Limited::new(response.into_body(), MAX_RESPONSE_BYTES);
    let mut bytes = Vec::new();
    while let Some(frame) = body.frame().await {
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
    use std::fs;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    #[tokio::test(start_paused = true)]
    async fn receives_headers_and_body_that_keep_making_progress() {
        let (socket, mut server) = duplex(1024);
        let peer = tokio::spawn(async move {
            let mut request = [0; 256];
            assert_ne!(server.read(&mut request).await.unwrap(), 0);
            for part in [
                b"HTTP/1.1 200 OK\r\n".as_slice(),
                b"Content-Length: 2\r\n",
                b"\r\n{",
                b"}",
            ] {
                tokio::time::sleep(Duration::from_secs(31)).await;
                server.write_all(part).await.unwrap();
            }
        });
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(IdleSocket {
                socket,
                deadline: Box::pin(tokio::time::sleep(RESPONSE_IDLE_TIMEOUT)),
            }))
            .await
            .unwrap();
        tokio::spawn(connection);
        let request = Request::builder()
            .uri("/status")
            .header(HOST, "localhost")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let response = sender.send_request(request).await.unwrap();
        drop(sender);
        assert_eq!(read_body(response).await.unwrap(), b"{}".as_slice());
        peer.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn rejects_a_connection_without_read_progress() {
        let (socket, _server) = duplex(1024);
        let mut socket = IdleSocket {
            socket,
            deadline: Box::pin(tokio::time::sleep(RESPONSE_IDLE_TIMEOUT)),
        };
        assert_eq!(
            socket.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::TimedOut,
        );
    }

    #[test]
    fn discovers_a_token_with_legacy_boundary_padding() {
        let state = tempfile::tempdir().unwrap();
        let path = state.path().join("authtoken.secret");
        fs::write(&path, b" \0\ttest-token\r\n\0").unwrap();
        assert_eq!(read_auth_token(&path).unwrap().unwrap(), "test-token");

        fs::write(&path, b"test\0-token").unwrap();
        assert!(read_auth_token(&path).is_err());
    }

    #[test]
    fn bounds_daemon_port_and_token_discovery_files() {
        let state = tempfile::tempdir().unwrap();
        let dir = state.path();
        let port = dir.join("zerotier-one.port");
        let token = dir.join("authtoken.secret");
        fs::write(&port, format!("{:<64}", 9993)).unwrap();
        fs::write(&token, vec![b' '; MAX_TOKEN_FILE_BYTES as usize]).unwrap();
        assert!(read_auth_token(&token).unwrap().is_none());
        fs::write(&token, format!("{:<4096}", "test-token")).unwrap();
        assert_eq!(
            connection_credentials(dir, None, None).unwrap().0.get(),
            9993
        );
        fs::write(&port, format!("{:<65}", 9993)).unwrap();
        assert!(
            connection_credentials(dir, None, None)
                .unwrap_err()
                .to_string()
                .contains("size limit")
        );
        fs::write(&token, vec![b't'; MAX_TOKEN_FILE_BYTES as usize + 1]).unwrap();
        assert!(
            read_auth_token(&token)
                .unwrap_err()
                .to_string()
                .contains("size limit")
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_a_discovery_fifo_without_waiting_for_a_writer() {
        use std::os::unix::ffi::OsStrExt;

        let state = tempfile::tempdir().unwrap();
        let path = state.path().join("authtoken.secret");
        let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert!(
            read_auth_token(&path)
                .unwrap_err()
                .to_string()
                .contains("regular file")
        );
    }
}
