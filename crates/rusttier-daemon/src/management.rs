use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use axum::Router;
use axum::extract::{ConnectInfo, Request, State, connect_info::Connected};
use axum::http::StatusCode;
use axum::middleware::{Next, from_fn_with_state};
use axum::response::Response;
use axum::serve::{IncomingStream, Listener};
use ipnet::IpNet;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, TcpStream};

pub struct Listeners {
    ipv4: TcpListener,
    ipv6: Option<TcpListener>,
}

impl Listeners {
    pub fn bind(port: u16, sources: &[IpNet]) -> io::Result<Self> {
        let remote_v4 = sources.iter().any(|prefix| matches!(prefix, IpNet::V4(_)));
        let remote_v6 = sources.iter().any(|prefix| matches!(prefix, IpNet::V6(_)));
        let ipv4 = if remote_v4 {
            Ipv4Addr::UNSPECIFIED
        } else {
            Ipv4Addr::LOCALHOST
        };
        let ipv6 = if remote_v6 {
            Ipv6Addr::UNSPECIFIED
        } else {
            Ipv6Addr::LOCALHOST
        };
        let ipv4 = bind((ipv4, port).into())?;
        let ipv6 = match bind((ipv6, port).into()) {
            Ok(listener) => Some(listener),
            Err(error) if !remote_v6 => {
                if !matches!(
                    error.raw_os_error(),
                    Some(libc::EAFNOSUPPORT | libc::EADDRNOTAVAIL)
                ) {
                    eprintln!("rusttierd could not listen for IPv6 loopback management: {error}");
                }
                None
            }
            Err(error) => return Err(error),
        };
        Ok(Self { ipv4, ipv6 })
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
        if let Some(ipv6) = &mut self.ipv6 {
            tokio::select! {
                result = Listener::accept(&mut self.ipv4) => result,
                result = Listener::accept(ipv6) => result,
            }
        } else {
            Listener::accept(&mut self.ipv4).await
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.ipv4.local_addr()
    }
}

#[derive(Clone, Copy)]
pub struct Peer(SocketAddr);

impl Connected<IncomingStream<'_, Listeners>> for Peer {
    fn connect_info(stream: IncomingStream<'_, Listeners>) -> Self {
        Self(*stream.remote_addr())
    }
}

pub fn restrict(app: Router, sources: Vec<IpNet>) -> Router {
    app.layer(from_fn_with_state(
        Arc::<[IpNet]>::from(sources),
        allow_source,
    ))
}

async fn allow_source(
    State(sources): State<Arc<[IpNet]>>,
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let Some(ConnectInfo(Peer(remote))) = request.extensions().get::<ConnectInfo<Peer>>() else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    let address = remote.ip();
    if address.is_loopback() || sources.iter().any(|prefix| prefix.contains(&address)) {
        Ok(next.run(request).await)
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}
