//! Serve the local HTTP interface and apply live management address restrictions.

#[cfg(unix)]
mod local;
#[cfg(unix)]
pub(crate) use local::LocalSocketPolicy;

use std::future::pending;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::{Pin, pin};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::{Next, from_fn_with_state};
use axum::response::Response;
use axum::serve::Listener;
use hyper::body::{Body as HttpBody, Frame, Incoming, SizeHint};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use ipnet::IpNet;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{Instant, Sleep, sleep, sleep_until, timeout};
use tower::Service;

const HTTP_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const LISTENER_RETRY_DELAY: Duration = Duration::from_secs(1);
const HTTP_CONNECTION_LIMIT: usize = 128;
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub struct Access(watch::Sender<Vec<IpNet>>);

impl Access {
    pub fn new(sources: Vec<IpNet>) -> Self {
        Self(watch::Sender::new(sources))
    }

    pub fn set_sources(&self, sources: Vec<IpNet>) {
        self.0.send_if_modified(|current| {
            if *current == sources {
                return false;
            }
            *current = sources;
            true
        });
    }
}

pub struct Listeners {
    port: u16,
    ipv4: Option<TcpListener>,
    ipv6: Option<TcpListener>,
    access: watch::Receiver<Vec<IpNet>>,
    next_retry: Option<Instant>,
    last_error: Option<String>,
    #[cfg(unix)]
    local: Option<local::LocalListener>,
}

impl Listeners {
    pub fn bind(port: u16, access: &Access) -> io::Result<Self> {
        let automatic_port = port == 0;
        let access = access.0.subscribe();
        let [listen_v4, listen_v6] = addresses(port, &access.borrow());
        let ipv4 = bind(listen_v4)?;
        let port = ipv4.local_addr()?.port();
        let listen_v6 = SocketAddr::new(listen_v6.ip(), port);
        let (ipv6, last_error) = match bind(listen_v6) {
            Ok(listener) => (Some(listener), None),
            Err(error)
                if listen_v6.ip().is_loopback()
                    && !(automatic_port && crate::session::is_port_conflict(&error)) =>
            {
                let last_error =
                    (!ipv6_unavailable(&error)).then(|| format!("{listen_v6}: {error}"));
                if let Some(error) = &last_error {
                    eprintln!(
                        "rusttier-one could not listen for IPv6 loopback management: {error}"
                    );
                }
                (None, last_error)
            }
            Err(error) => return Err(error),
        };
        let next_retry = last_error
            .as_ref()
            .map(|_| Instant::now() + LISTENER_RETRY_DELAY);
        Ok(Self {
            port,
            ipv4: Some(ipv4),
            ipv6,
            access,
            next_retry,
            last_error,
            #[cfg(unix)]
            local: None,
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    #[cfg(unix)]
    pub fn add_local(
        &mut self,
        path: &std::path::Path,
        policy: LocalSocketPolicy,
    ) -> io::Result<()> {
        self.local = Some(local::LocalListener::bind(path, policy)?);
        Ok(())
    }

    fn reconcile(&mut self) {
        let [listen_v4, listen_v6] = addresses(self.port, &self.access.borrow_and_update());
        let v4 = rebind(&mut self.ipv4, listen_v4);
        let v6 = match rebind(&mut self.ipv6, listen_v6) {
            Err(error)
                if listen_v6.ip().is_loopback()
                    && self.ipv6.is_none()
                    && ipv6_unavailable(&error) =>
            {
                None
            }
            result => result.err().map(|error| format!("{listen_v6}: {error}")),
        };
        let error = v4.err().map(|error| format!("{listen_v4}: {error}")).or(v6);
        if error != self.last_error {
            if let Some(error) = &error {
                eprintln!("rusttier-one could not update a management listener: {error}");
            }
            self.last_error = error;
        }
        self.next_retry = self
            .last_error
            .as_ref()
            .map(|_| Instant::now() + LISTENER_RETRY_DELAY);
    }
}

fn ipv6_unavailable(error: &io::Error) -> bool {
    #[cfg(unix)]
    use libc::{EADDRNOTAVAIL, EAFNOSUPPORT};
    #[cfg(windows)]
    use windows_sys::Win32::Networking::WinSock::{
        WSAEADDRNOTAVAIL as EADDRNOTAVAIL, WSAEAFNOSUPPORT as EAFNOSUPPORT,
    };
    matches!(error.raw_os_error(), Some(EAFNOSUPPORT | EADDRNOTAVAIL))
}

fn addresses(port: u16, sources: &[IpNet]) -> [SocketAddr; 2] {
    let ipv4 = if sources.iter().any(|prefix| matches!(prefix, IpNet::V4(_))) {
        Ipv4Addr::UNSPECIFIED
    } else {
        Ipv4Addr::LOCALHOST
    };
    let ipv6 = if sources.iter().any(|prefix| matches!(prefix, IpNet::V6(_))) {
        Ipv6Addr::UNSPECIFIED
    } else {
        Ipv6Addr::LOCALHOST
    };
    [(ipv4, port).into(), (ipv6, port).into()]
}

fn rebind(listener: &mut Option<TcpListener>, desired: SocketAddr) -> io::Result<()> {
    let previous = listener
        .as_ref()
        .and_then(|listener| listener.local_addr().ok());
    if previous == Some(desired) {
        return Ok(());
    }
    // Linux cannot listen on both a wildcard and a specific address at the same port.
    drop(listener.take());
    match bind(desired) {
        Ok(bound) => {
            *listener = Some(bound);
            Ok(())
        }
        Err(error) => {
            *listener = previous.and_then(|address| bind(address).ok());
            Err(error)
        }
    }
}

fn bind(address: SocketAddr) -> io::Result<TcpListener> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    #[cfg(windows)]
    rusttier_windows::socket::reserve_exclusive_address(&socket)?;
    socket.set_nonblocking(true)?;
    socket
        .bind(&address.into())
        .map_err(crate::session::mark_socket_bind_error)?;
    socket.listen(1024)?;
    TcpListener::from_std(socket.into())
}

impl Listener for Listeners {
    type Io = TcpStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            tokio::select! {
                Ok(()) = self.access.changed() => {},
                _ = retry_at(self.next_retry) => {},
                result = accept_on(&mut self.ipv4) => return result,
                result = accept_on(&mut self.ipv6) => return result,
            }
            self.reconcile();
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.ipv4
            .as_ref()
            .or(self.ipv6.as_ref())
            .ok_or_else(|| io::Error::from(io::ErrorKind::AddrNotAvailable))?
            .local_addr()
    }
}

async fn accept_on(listener: &mut Option<TcpListener>) -> (TcpStream, SocketAddr) {
    match listener {
        Some(listener) => Listener::accept(listener).await,
        None => pending().await,
    }
}

async fn retry_at(retry: Option<Instant>) {
    match retry {
        Some(retry) => sleep_until(retry).await,
        None => pending().await,
    }
}

pub async fn serve(
    mut listeners: Listeners,
    app: Router,
    shutdown: impl Future<Output = ()>,
    finish_mutations: impl Future<Output = ()>,
) {
    let mut shutdown = pin!(shutdown);
    let mut connections = JoinSet::new();
    let (drain, draining) = watch::channel(());
    #[cfg(unix)]
    let local = listeners.local.take();
    #[cfg(unix)]
    let accept_local = || async {
        match &local {
            Some(listener) => listener.accept().await,
            None => pending().await,
        }
    };
    #[cfg(not(unix))]
    let accept_local = pending::<TcpStream>;
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            _ = connections.join_next(), if !connections.is_empty() => {},
            (stream, remote) = listeners.accept(), if connections.len() < HTTP_CONNECTION_LIMIT => {
                connections.spawn(serve_connection(stream, Peer::Tcp(remote), app.clone(), draining.clone()));
            }
            stream = accept_local(), if connections.len() < HTTP_CONNECTION_LIMIT => {
                connections.spawn(serve_connection(stream, Peer::Local, app.clone(), draining.clone()));
            }
        }
    }
    drop(listeners);
    #[cfg(unix)]
    drop(local);
    drop(drain);
    finish_mutations.await;
    let drained = timeout(HTTP_DRAIN_TIMEOUT, async {
        while connections.join_next().await.is_some() {}
    });
    if drained.await.is_err() {
        connections.shutdown().await;
    }
}

async fn serve_connection(
    stream: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
    peer: Peer,
    app: Router,
    mut draining: watch::Receiver<()>,
) {
    let service = service_fn(move |mut request: hyper::Request<Incoming>| {
        request.extensions_mut().insert(peer);
        app.clone().call(request.map(|incoming| {
            Body::new(RequestBody {
                incoming,
                deadline: None,
            })
        }))
    });
    let mut connection = pin!(
        http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(HTTP_IO_TIMEOUT)
            .serve_connection(
                TokioIo::new(DeadlineStream {
                    stream,
                    write: None
                }),
                service
            )
            .with_upgrades()
    );
    tokio::select! {
        _ = &mut connection => {},
        _ = draining.changed() => {
            connection.as_mut().graceful_shutdown();
            let _ = connection.await;
        }
    }
}

struct DeadlineStream<S> {
    stream: S,
    write: Option<Pin<Box<Sleep>>>,
}

struct RequestBody {
    incoming: Incoming,
    deadline: Option<Pin<Box<Sleep>>>,
}

impl HttpBody for RequestBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        // Hyper also reads the socket when no body bytes are expected, for
        // example to detect a disconnect while a handler or download runs.
        // Only a consumer waiting for an actual request body starts this timer.
        match Pin::new(&mut self.incoming).poll_frame(cx) {
            Poll::Ready(frame) => {
                self.deadline = None;
                Poll::Ready(frame.map(|result| result.map_err(io::Error::other)))
            }
            Poll::Pending => match io_deadline::<()>(Poll::Pending, &mut self.deadline, cx) {
                Poll::Ready(Err(error)) => Poll::Ready(Some(Err(error))),
                _ => Poll::Pending,
            },
        }
    }

    fn is_end_stream(&self) -> bool {
        self.incoming.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.incoming.size_hint()
    }
}

fn io_deadline<T>(
    io: Poll<io::Result<T>>,
    clock: &mut Option<Pin<Box<Sleep>>>,
    cx: &mut Context<'_>,
) -> Poll<io::Result<T>> {
    match io {
        Poll::Ready(result) => {
            *clock = None;
            Poll::Ready(result)
        }
        Poll::Pending => {
            if clock
                .get_or_insert_with(|| Box::pin(sleep(HTTP_IO_TIMEOUT)))
                .as_mut()
                .poll(cx)
                .is_ready()
            {
                Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
            } else {
                Poll::Pending
            }
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for DeadlineStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for DeadlineStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let io = Pin::new(&mut self.stream).poll_write(cx, data);
        io_deadline(io, &mut self.write, cx)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let io = Pin::new(&mut self.stream).poll_flush(cx);
        io_deadline(io, &mut self.write, cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let io = Pin::new(&mut self.stream).poll_shutdown(cx);
        io_deadline(io, &mut self.write, cx)
    }
}

#[derive(Clone, Copy)]
enum Peer {
    Tcp(SocketAddr),
    Local,
}

pub fn is_local_socket(request: &Request) -> bool {
    matches!(request.extensions().get::<Peer>(), Some(Peer::Local))
}

pub fn restrict(app: Router, access: Access) -> Router {
    app.layer(from_fn_with_state(access, allow_source))
}

async fn allow_source(
    State(access): State<Access>,
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let allowed = match request.extensions().get::<Peer>() {
        Some(Peer::Local) => true,
        Some(Peer::Tcp(remote)) => {
            let address = remote.ip();
            address.is_loopback()
                || access
                    .0
                    .borrow()
                    .iter()
                    .any(|prefix| prefix.contains(&address))
        }
        None => false,
    };
    if allowed {
        Ok(next.run(request).await)
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::{get, post};
    use futures_util::stream;

    #[tokio::test(start_paused = true)]
    #[ignore = "requires local TCP sockets"]
    async fn no_read_timeout_after_a_body_or_during_a_download() {
        let app = Router::new()
            .route(
                "/mutation",
                post(|body: Bytes| async move {
                    sleep(HTTP_IO_TIMEOUT + Duration::from_secs(2)).await;
                    body
                }),
            )
            .route(
                "/download",
                get(|| async {
                    let chunks =
                        stream::once(async { Ok::<_, io::Error>(Bytes::from_static(b"first")) });
                    let delayed = stream::once(async {
                        sleep(HTTP_IO_TIMEOUT + Duration::from_secs(2)).await;
                        Ok::<_, io::Error>(Bytes::from_static(b"second"))
                    });
                    use futures_util::StreamExt;
                    Body::from_stream(chunks.chain(delayed))
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (_drain, draining) = watch::channel(());
        let server = tokio::spawn(async move {
            loop {
                let (stream, peer) = listener.accept().await.unwrap();
                tokio::spawn(serve_connection(
                    stream,
                    Peer::Tcp(peer),
                    app.clone(),
                    draining.clone(),
                ));
            }
        });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let mutation = async {
            client
                .post(format!("http://{address}/mutation"))
                .body("complete")
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap()
        };
        let download = async {
            client
                .get(format!("http://{address}/download"))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap()
        };
        let (mutation, download) = tokio::join!(mutation, download);
        assert_eq!(mutation, "complete");
        assert_eq!(download, "firstsecond");
        server.abort();
    }
}
