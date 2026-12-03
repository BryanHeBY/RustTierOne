//! Serve the local HTTP interface and apply live management address restrictions.

use std::future::pending;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::{Pin, pin};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::{Next, from_fn_with_state};
use axum::response::Response;
use axum::serve::Listener;
use hyper::body::Incoming;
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
                    && !(automatic_port && error.kind() == io::ErrorKind::AddrInUse) =>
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
        })
    }

    pub fn port(&self) -> u16 {
        self.port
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
    matches!(
        error.raw_os_error(),
        Some(libc::EAFNOSUPPORT | libc::EADDRNOTAVAIL)
    )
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
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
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

pub async fn serve(mut listeners: Listeners, app: Router, shutdown: impl Future<Output = ()>) {
    let mut shutdown = pin!(shutdown);
    let mut connections = JoinSet::new();
    let (drain, draining) = watch::channel(());
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            _ = connections.join_next(), if !connections.is_empty() => {},
            (stream, remote) = listeners.accept(), if connections.len() < HTTP_CONNECTION_LIMIT => {
                connections.spawn(serve_connection(stream, remote, app.clone(), draining.clone()));
            }
        }
    }
    drop(listeners);
    drop(drain);
    let drained = timeout(HTTP_DRAIN_TIMEOUT, async {
        while connections.join_next().await.is_some() {}
    });
    if drained.await.is_err() {
        connections.shutdown().await;
    }
}

async fn serve_connection(
    stream: TcpStream,
    remote: SocketAddr,
    app: Router,
    mut draining: watch::Receiver<()>,
) {
    let service = service_fn(move |mut request: hyper::Request<Incoming>| {
        request.extensions_mut().insert(Peer(remote));
        app.clone().call(request)
    });
    let mut connection = pin!(
        http1::Builder::new()
            .timer(TokioTimer::new())
            .serve_connection(
                TokioIo::new(DeadlineStream {
                    stream,
                    read: None,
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

struct DeadlineStream {
    stream: TcpStream,
    read: Option<Pin<Box<Sleep>>>,
    write: Option<Pin<Box<Sleep>>>,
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

impl AsyncRead for DeadlineStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let io = Pin::new(&mut self.stream).poll_read(cx, buf);
        io_deadline(io, &mut self.read, cx)
    }
}

impl AsyncWrite for DeadlineStream {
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
struct Peer(SocketAddr);

pub fn restrict(app: Router, access: Access) -> Router {
    app.layer(from_fn_with_state(access, allow_source))
}

async fn allow_source(
    State(access): State<Access>,
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let Some(Peer(remote)) = request.extensions().get::<Peer>() else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    let address = remote.ip();
    let allowed = address.is_loopback()
        || access
            .0
            .borrow()
            .iter()
            .any(|prefix| prefix.contains(&address));
    if allowed {
        Ok(next.run(request).await)
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}
