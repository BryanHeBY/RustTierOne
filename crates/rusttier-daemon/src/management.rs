use std::future::pending;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use axum::Router;
use axum::extract::{ConnectInfo, Request, State, connect_info::Connected};
use axum::http::StatusCode;
use axum::middleware::{Next, from_fn_with_state};
use axum::response::Response;
use axum::serve::{IncomingStream, Listener};
use ipnet::IpNet;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::{Instant, sleep_until};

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
        let access = access.0.subscribe();
        let [listen_v4, listen_v6] = addresses(port, &access.borrow());
        let ipv4 = bind(listen_v4)?;
        let port = ipv4.local_addr()?.port();
        let ipv6 = match bind(SocketAddr::new(listen_v6.ip(), port)) {
            Ok(listener) => Some(listener),
            Err(error) if listen_v6.ip().is_loopback() => {
                if !ipv6_unavailable(&error) {
                    eprintln!("rusttierd could not listen for IPv6 loopback management: {error}");
                }
                None
            }
            Err(error) => return Err(error),
        };
        Ok(Self {
            port,
            ipv4: Some(ipv4),
            ipv6,
            access,
            next_retry: None,
            last_error: None,
        })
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
                eprintln!("rusttierd could not update a management listener: {error}");
            }
            self.last_error = error;
        }
        self.next_retry = self
            .last_error
            .as_ref()
            .map(|_| Instant::now() + Duration::from_secs(1));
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

#[derive(Clone, Copy)]
pub struct Peer(SocketAddr);

impl Connected<IncomingStream<'_, Listeners>> for Peer {
    fn connect_info(stream: IncomingStream<'_, Listeners>) -> Self {
        Self(*stream.remote_addr())
    }
}

pub fn restrict(app: Router, access: Access) -> Router {
    app.layer(from_fn_with_state(access, allow_source))
}

async fn allow_source(
    State(access): State<Access>,
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let Some(ConnectInfo(Peer(remote))) = request.extensions().get::<ConnectInfo<Peer>>() else {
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
