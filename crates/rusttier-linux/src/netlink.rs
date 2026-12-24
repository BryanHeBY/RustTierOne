//! Exchanges routing netlink messages with the Linux kernel.

use std::io;
use std::time::Duration;

use netlink_packet_core::{
    NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_EXCL, NLM_F_REQUEST,
    NetlinkMessage, NetlinkPayload,
};
use netlink_packet_route::{RouteNetlinkMessage, route::RouteMessage, rule::RuleMessage};
use netlink_sys::{Socket, SocketAddr, constants::NETLINK_ROUTE};
use tokio::io::{Interest, unix::AsyncFd};

/// Send an interface or route change and wait for the kernel acknowledgement.
///
/// Set `add` when creating an address or route. The request then uses exclusive
/// creation, and the kernel reports `EEXIST` if the entry already exists.
pub async fn change(message: RouteNetlinkMessage, add: bool) -> io::Result<()> {
    change_tracked(message, add)
        .await
        .map_err(|error| error.error)
}

/// A failed route change and whether it may have reached the kernel.
pub struct ChangeError {
    /// The underlying kernel, socket, or timeout error.
    pub error: io::Error,
    /// A request was sent, but its result could not be determined.
    pub unconfirmed: bool,
}

/// Send a change and distinguish a negative ACK from an unconfirmed request.
pub async fn change_tracked(message: RouteNetlinkMessage, add: bool) -> Result<(), ChangeError> {
    let mut request = NetlinkMessage::from(message);
    request.header.flags = NLM_F_REQUEST | NLM_F_ACK;
    if add {
        request.header.flags |= NLM_F_CREATE | NLM_F_EXCL;
    }
    request.finalize();
    let mut bytes = vec![0; request.buffer_len()];
    request.serialize(&mut bytes);

    let mut unconfirmed = false;
    let result = tokio::time::timeout(Duration::from_secs(1), async {
        let socket = route_socket()?;
        socket
            .async_io(Interest::WRITABLE, |socket| socket.send(&bytes, 0))
            .await?;
        unconfirmed = true;
        let mut response = [0; 1024];
        let size = socket
            .async_io(Interest::READABLE, |socket| {
                socket.recv(&mut &mut response[..], 0)
            })
            .await?;
        let response = NetlinkMessage::<RouteNetlinkMessage>::deserialize(&response[..size])
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        match response.payload {
            NetlinkPayload::Error(ack) if ack.code.is_none() => Ok(()),
            NetlinkPayload::Error(error) => {
                unconfirmed = false;
                Err(error.into())
            }
            _ => Err(io::Error::other("expected a netlink acknowledgement")),
        }
    })
    .await;
    result
        .unwrap_or_else(|error| Err(error.into()))
        .map_err(|error| ChangeError { error, unconfirmed })
}

/// Read a complete route snapshot of all address families. Interrupted and
/// failed dumps return an error so callers can retain their ownership records.
pub async fn dump_routes() -> io::Result<Vec<RouteMessage>> {
    let socket = route_socket()?;
    // AF_UNSPEC makes Linux dump all address families in one multipart reply.
    let mut request = NetlinkMessage::from(RouteNetlinkMessage::GetRoute(RouteMessage::default()));
    request.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
    request.finalize();
    let mut bytes = vec![0; request.buffer_len()];
    request.serialize(&mut bytes);
    tokio::time::timeout(Duration::from_secs(1), async {
        socket
            .async_io(Interest::WRITABLE, |socket| socket.send(&bytes, 0))
            .await?;
        let mut routes = Vec::new();
        loop {
            let (datagram, source) = socket
                .async_io(Interest::READABLE, Socket::recv_from_full)
                .await?;
            if source.port_number() != 0 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if append_routes(&datagram, &mut routes)? {
                return Ok(routes);
            }
        }
    })
    .await?
}

/// Read a complete policy-rule snapshot of all address families. Interrupted and
/// failed dumps return an error.
pub async fn dump_rules() -> io::Result<Vec<RuleMessage>> {
    let socket = route_socket()?;
    // AF_UNSPEC makes Linux dump all address families in one multipart reply.
    let mut request = NetlinkMessage::from(RouteNetlinkMessage::GetRule(RuleMessage::default()));
    request.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
    request.finalize();
    let mut bytes = vec![0; request.buffer_len()];
    request.serialize(&mut bytes);
    tokio::time::timeout(Duration::from_secs(1), async {
        socket
            .async_io(Interest::WRITABLE, |socket| socket.send(&bytes, 0))
            .await?;
        let mut rules = Vec::new();
        loop {
            let (datagram, source) = socket
                .async_io(Interest::READABLE, Socket::recv_from_full)
                .await?;
            if source.port_number() != 0 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if append_rules(&datagram, &mut rules)? {
                return Ok(rules);
            }
        }
    })
    .await?
}

fn append_routes(mut bytes: &[u8], routes: &mut Vec<RouteMessage>) -> io::Result<bool> {
    while !bytes.is_empty() {
        let message = NetlinkMessage::<RouteNetlinkMessage>::deserialize(bytes)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        if message.header.flags & NLM_F_DUMP_INTR != 0 {
            return Err(io::ErrorKind::Interrupted.into());
        }
        match message.payload {
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(route)) => {
                routes.push(route)
            }
            NetlinkPayload::Done(done) if done.code == 0 => return Ok(true),
            NetlinkPayload::Done(done) => {
                return Err(io::Error::from_raw_os_error(done.code.saturating_abs()));
            }
            NetlinkPayload::Error(error) => return Err(error.into()),
            _ => return Err(io::ErrorKind::InvalidData.into()),
        }
        let length = message.header.length as usize;
        bytes = &bytes[length.next_multiple_of(4).min(bytes.len())..];
    }
    Ok(false)
}

fn append_rules(mut bytes: &[u8], rules: &mut Vec<RuleMessage>) -> io::Result<bool> {
    while !bytes.is_empty() {
        let message = NetlinkMessage::<RouteNetlinkMessage>::deserialize(bytes)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        if message.header.flags & NLM_F_DUMP_INTR != 0 {
            return Err(io::ErrorKind::Interrupted.into());
        }
        match message.payload {
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRule(rule)) => rules.push(rule),
            NetlinkPayload::Done(done) if done.code == 0 => return Ok(true),
            NetlinkPayload::Done(done) => {
                return Err(io::Error::from_raw_os_error(done.code.saturating_abs()));
            }
            NetlinkPayload::Error(error) => return Err(error.into()),
            _ => return Err(io::ErrorKind::InvalidData.into()),
        }
        let length = message.header.length as usize;
        bytes = &bytes[length.next_multiple_of(4).min(bytes.len())..];
    }
    Ok(false)
}

fn route_socket() -> io::Result<AsyncFd<Socket>> {
    let mut socket = Socket::new(NETLINK_ROUTE)?;
    socket.bind_auto()?;
    socket.connect(&SocketAddr::new(0, 0))?;
    socket.set_non_blocking(true)?;
    // SAFETY: Socket owns the descriptor until AsyncFd deregisters it.
    Ok(unsafe { AsyncFd::register(socket) }?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interrupted_route_dump_rejects_the_partial_snapshot() {
        let mut route =
            NetlinkMessage::from(RouteNetlinkMessage::NewRoute(RouteMessage::default()));
        route.finalize();
        let mut entry = vec![0; route.buffer_len()];
        route.serialize(&mut entry);
        let mut routes = Vec::new();
        assert!(!append_routes(&entry, &mut routes).unwrap());
        assert_eq!(routes.len(), 1);

        let mut done = NetlinkMessage::<RouteNetlinkMessage>::new(
            Default::default(),
            NetlinkPayload::Done(Default::default()),
        );
        done.header.flags = NLM_F_DUMP_INTR;
        done.finalize();
        let mut end = vec![0; done.buffer_len()];
        done.serialize(&mut end);
        assert_eq!(
            append_routes(&end, &mut routes).unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
    }

    #[test]
    fn interrupted_rule_dump_rejects_the_partial_snapshot() {
        let mut rule = NetlinkMessage::from(RouteNetlinkMessage::NewRule(RuleMessage::default()));
        rule.finalize();
        let mut entry = vec![0; rule.buffer_len()];
        rule.serialize(&mut entry);
        let mut rules = Vec::new();
        assert!(!append_rules(&entry, &mut rules).unwrap());
        assert_eq!(rules.len(), 1);

        let mut done = NetlinkMessage::<RouteNetlinkMessage>::new(
            Default::default(),
            NetlinkPayload::Done(Default::default()),
        );
        done.header.flags = NLM_F_DUMP_INTR;
        done.finalize();
        let mut end = vec![0; done.buffer_len()];
        done.serialize(&mut end);
        assert_eq!(
            append_rules(&end, &mut rules).unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
    }
}
