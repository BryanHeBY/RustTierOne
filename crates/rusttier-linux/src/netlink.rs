//! Sends routing netlink mutations and waits for kernel acknowledgements.

use std::io;
use std::time::Duration;

use netlink_packet_core::{
    NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload,
};
use netlink_packet_route::RouteNetlinkMessage;
use netlink_sys::{Socket, SocketAddr, constants::NETLINK_ROUTE};
use tokio::io::{Interest, unix::AsyncFd};

/// Send an interface or route change and wait for the kernel acknowledgement.
///
/// Set `add` when creating an address or route. The request then uses exclusive
/// creation, and the kernel reports `EEXIST` if the entry already exists.
pub async fn change(message: RouteNetlinkMessage, add: bool) -> io::Result<()> {
    let mut request = NetlinkMessage::from(message);
    request.header.flags = NLM_F_REQUEST | NLM_F_ACK;
    if add {
        request.header.flags |= NLM_F_CREATE | NLM_F_EXCL;
    }
    request.finalize();
    let mut bytes = vec![0; request.buffer_len()];
    request.serialize(&mut bytes);

    let mut socket = Socket::new(NETLINK_ROUTE)?;
    socket.bind_auto()?;
    socket.connect(&SocketAddr::new(0, 0))?;
    socket.set_non_blocking(true)?;
    // SAFETY: Socket owns the descriptor and keeps it open and nonblocking
    // until AsyncFd deregisters it.
    let socket = unsafe { AsyncFd::register(socket) }?;
    tokio::time::timeout(Duration::from_secs(1), async {
        socket
            .async_io(Interest::WRITABLE, |socket| socket.send(&bytes, 0))
            .await?;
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
            NetlinkPayload::Error(error) => Err(error.into()),
            _ => Err(io::Error::other("expected a netlink acknowledgement")),
        }
    })
    .await?
}
