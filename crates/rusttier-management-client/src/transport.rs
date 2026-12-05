//! Enforce connect, idle-read, and response-body limits on management HTTP.

use std::error::Error;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{Instant, Sleep};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RESPONSE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

pub(super) async fn send(
    address: SocketAddr,
    request: Request<Full<Bytes>>,
) -> Result<Response<Incoming>, Box<dyn Error>> {
    let socket = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(address))
        .await
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
        .map_err(ConnectError)?;
    send_on(socket, request).await
}

#[cfg(unix)]
pub(super) async fn send_unix(
    path: &std::path::Path,
    uid: u32,
    request: Request<Full<Bytes>>,
) -> Result<Response<Incoming>, Box<dyn Error>> {
    let socket = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::UnixStream::connect(path))
        .await
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
        .map_err(ConnectError)?;
    if socket.peer_cred()?.uid() != uid {
        return Err(
            io::Error::new(io::ErrorKind::PermissionDenied, "unexpected daemon UID").into(),
        );
    }
    send_on(socket, request).await
}

async fn send_on(
    socket: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
    request: Request<Full<Bytes>>,
) -> Result<Response<Incoming>, Box<dyn Error>> {
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(IdleSocket::new(socket))).await?;
    tokio::spawn(connection);
    Ok(sender.send_request(request).await?)
}

#[derive(Debug)]
pub(super) struct ConnectError(pub(super) io::Error);

impl std::fmt::Display for ConnectError {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(output, "could not connect to daemon: {}", self.0)
    }
}

impl Error for ConnectError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.0)
    }
}

// Observe TCP reads before Hyper buffers them into headers or body frames.
struct IdleSocket<S> {
    socket: S,
    deadline: Pin<Box<Sleep>>,
}

impl<S> IdleSocket<S> {
    fn new(socket: S) -> Self {
        Self {
            socket,
            deadline: Box::pin(tokio::time::sleep(RESPONSE_IDLE_TIMEOUT)),
        }
    }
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

pub(super) async fn read_body(response: Response<Incoming>) -> Result<Bytes, Box<dyn Error>> {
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
    use hyper::header::HOST;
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
            hyper::client::conn::http1::handshake(TokioIo::new(IdleSocket::new(socket)))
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
        let mut socket = IdleSocket::new(socket);
        assert_eq!(
            socket.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::TimedOut,
        );
    }
}
