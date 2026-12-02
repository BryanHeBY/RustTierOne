use std::collections::BTreeSet;
use std::io;
use std::time::Duration;

use ipnet::IpNet;
use netlink_packet_core::{
    NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload,
};
use netlink_packet_route::address::{AddressAttribute, AddressMessage};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use netlink_sys::{Socket, SocketAddr, constants::NETLINK_ROUTE};
use rusttier::NetworkConfig;
use tokio::io::{Interest, unix::AsyncFd};

use crate::policy::NetworkPolicy;

#[derive(Default)]
pub(super) struct ManagedAddresses {
    pub(super) actual: Vec<IpNet>,
    pub(super) desired: BTreeSet<IpNet>,
    owned: BTreeSet<IpNet>,
    last_error: Option<String>,
}

impl ManagedAddresses {
    pub(super) fn configure(&mut self, config: &NetworkConfig, policy: &NetworkPolicy) {
        self.desired = config
            .assigned_addresses
            .iter()
            .filter_map(|prefix| IpNet::new(prefix.address, prefix.prefix_len).ok())
            .filter(|&net| net.prefix_len() != 0 && policy.allows(net))
            .collect();
    }

    pub(super) async fn reconcile(&mut self, index: u32, name: &str) -> io::Result<bool> {
        let mut actual = list(index, name)?;
        self.owned.retain(|net| actual.contains(net));
        let mut failure = None;
        let mut removed = false;
        for net in self
            .owned
            .difference(&self.desired)
            .copied()
            .collect::<Vec<_>>()
        {
            match change(index, net, false).await {
                Ok(()) => {
                    self.owned.remove(&net);
                    removed = true;
                }
                Err(error) if error.raw_os_error() == Some(libc::EADDRNOTAVAIL) => {
                    self.owned.remove(&net);
                    removed = true;
                }
                Err(error) => failure = Some(format!("could not remove {net}: {error}")),
            }
        }
        // A kernel may drop secondary IPv4 addresses along with their primary.
        if removed {
            actual = list(index, name)?;
            self.owned.retain(|net| actual.contains(net));
        }
        let mut added = false;
        for &net in &self.desired {
            if actual.contains(&net) {
                continue;
            }
            match change(index, net, true).await {
                Ok(()) => {
                    self.owned.insert(net);
                    actual.push(net);
                    added = true;
                }
                Err(error) if error.raw_os_error() == Some(libc::EEXIST) => {
                    // An administrator may have installed the address after the snapshot.
                    actual = list(index, name)?;
                    if !actual.contains(&net) {
                        failure = Some(format!("could not add {net}: {error}"));
                    }
                }
                Err(error) => failure = Some(format!("could not add {net}: {error}")),
            }
        }
        if failure != self.last_error {
            if let Some(error) = &failure {
                eprintln!("rusttierd addresses for {name}: {error}");
            }
            self.last_error = failure;
        }
        let changed = added || removed || actual != self.actual;
        self.actual = actual;
        Ok(changed)
    }
}

fn list(index: u32, name: &str) -> io::Result<Vec<IpNet>> {
    Ok(getifaddrs::getifaddrs()?
        .filter(|entry| match entry.index {
            Some(actual) => actual == index,
            None => entry.name.split(':').next() == Some(name),
        })
        .filter_map(|entry| {
            let ip = entry.address.ip_addr()?;
            let prefix = ipnet::ip_mask_to_prefix(entry.address.netmask()?).ok()?;
            IpNet::new(ip, prefix).ok()
        })
        .collect())
}

async fn change(index: u32, net: IpNet, add: bool) -> io::Result<()> {
    let mut address = AddressMessage::default();
    address.header.index = index;
    address.header.prefix_len = net.prefix_len();
    address.header.family = match net {
        IpNet::V4(_) => AddressFamily::Inet,
        IpNet::V6(_) => AddressFamily::Inet6,
    };
    address
        .attributes
        .push(AddressAttribute::Address(net.addr()));
    if let IpNet::V4(v4) = net {
        address.attributes.push(AddressAttribute::Local(net.addr()));
        if add {
            address
                .attributes
                .push(AddressAttribute::Broadcast(v4.broadcast()));
        }
    }

    let mut request = NetlinkMessage::from(if add {
        RouteNetlinkMessage::NewAddress(address)
    } else {
        RouteNetlinkMessage::DelAddress(address)
    });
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
            _ => Err(io::Error::other(
                "expected a netlink address acknowledgement",
            )),
        }
    })
    .await?
}
