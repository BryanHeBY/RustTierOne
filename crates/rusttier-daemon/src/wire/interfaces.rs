//! Observe Linux underlay address and interface changes through netlink.

use std::collections::BTreeSet;
use std::io;
use std::net::IpAddr;

use netlink_packet_core::{NetlinkBuffer, NetlinkMessage, NetlinkPayload};
use netlink_packet_route::{RouteNetlinkMessage, address::AddressAttribute, link::LinkFlags};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

use super::Binding;

pub(super) struct Monitor {
    socket: AsyncFd<Socket>,
    buffer: Vec<u8>,
}

#[derive(Default)]
pub(super) struct Changes {
    lost: bool,
    links: BTreeSet<u32>,
    addresses: BTreeSet<(u32, IpAddr)>,
}

impl Changes {
    pub fn invalidates(&self, binding: &Binding) -> bool {
        self.lost
            || self.links.contains(&binding.index)
            || self.addresses.contains(&(binding.index, binding.address))
    }

    fn add(&mut self, mut datagram: &[u8]) {
        while !datagram.is_empty() {
            let Ok(header) = NetlinkBuffer::new_checked(datagram) else {
                self.lost = true;
                return;
            };
            let length = header.length() as usize;
            let Ok(message) =
                NetlinkMessage::<RouteNetlinkMessage>::deserialize(&datagram[..length])
            else {
                self.lost = true;
                return;
            };
            match message.payload {
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelLink(link)) => {
                    self.links.insert(link.header.index);
                }
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(link))
                    if !link.header.flags.contains(LinkFlags::Up) =>
                {
                    self.links.insert(link.header.index);
                }
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelAddress(address)) => {
                    let mut local = None;
                    let mut address_attr = None;
                    for attribute in address.attributes {
                        match attribute {
                            AddressAttribute::Local(ip) => local = Some(ip),
                            AddressAttribute::Address(ip) => address_attr = Some(ip),
                            _ => {}
                        }
                    }
                    if let Some(ip) = local.or(address_attr) {
                        self.addresses.insert((address.header.index, ip));
                    } else {
                        self.links.insert(address.header.index);
                    }
                }
                NetlinkPayload::Overrun(_) => self.lost = true,
                _ => {}
            }
            datagram = &datagram[length.next_multiple_of(4).min(datagram.len())..];
        }
    }
}

impl Monitor {
    pub fn new() -> io::Result<Self> {
        let mut socket = Socket::new(NETLINK_ROUTE)?;
        socket.set_non_blocking(true)?;
        let groups = libc::RTMGRP_LINK | libc::RTMGRP_IPV4_IFADDR | libc::RTMGRP_IPV6_IFADDR;
        socket.bind(&SocketAddr::new(0, groups as u32))?;
        // SAFETY: Socket owns this descriptor and exposes the same descriptor
        // until AsyncFd drops or returns it.
        let socket = unsafe { AsyncFd::register_with_interest(socket, Interest::READABLE) }?;
        Ok(Self {
            socket,
            buffer: vec![0; 65536],
        })
    }

    pub async fn changed(&mut self) -> io::Result<Changes> {
        loop {
            let mut readable = self.socket.readable().await?;
            let mut changes = Changes::default();
            let mut notified = false;
            // Drain a bounded batch so deletion and recreation can be applied
            // together, while other daemon tasks still get time to run.
            for _ in 0..64 {
                let result = readable.try_io(|socket| {
                    socket
                        .get_ref()
                        .recv_from(&mut &mut self.buffer[..], libc::MSG_TRUNC)
                });
                match result {
                    Ok(Ok((length, source))) if source.port_number() == 0 => {
                        notified = true;
                        if let Some(payload) = self.buffer.get(..length) {
                            changes.add(payload);
                        } else {
                            changes.lost = true;
                        }
                    }
                    Ok(Ok(_)) => {}
                    Ok(Err(error)) if error.raw_os_error() == Some(libc::ENOBUFS) => {
                        changes.lost = true;
                    }
                    Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {}
                    Ok(Err(error)) => return Err(error),
                    Err(_) => break,
                }
            }
            if notified || changes.lost {
                return Ok(changes);
            }
        }
    }
}
