//! Example host for an L3 TUN, with its own physical UDP socket.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;
use std::{fs, io};

use rusttier::{
    AddressPrefix, DirectoryStateStore, IpSender, NetworkStatus, NodeOptions, NodeRuntime,
    UdpTransport,
};
use tokio::net::UdpSocket;
use tokio::time::{MissedTickBehavior, interval};
use tun_rs::{DeviceBuilder, Layer};

const DEVICE_NAME: &str = "rusttier-ip";

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [home, underlay, network, options @ ..] = args.as_slice() else {
        return Err(
            "usage: tun-client STATE_DIR UNDERLAY_ADDRESS NETWORK_ID [IPV4_GATEWAY IPV6_GATEWAY] [--local-addresses=ADDR/PREFIX,...]"
                .into(),
        );
    };
    let (gateways, local_addresses) = match options.split_last() {
        Some((last, remaining)) if last.starts_with("--local-addresses=") => {
            let value = &last["--local-addresses=".len()..];
            let addresses = value
                .split(',')
                .map(parse_address)
                .collect::<io::Result<Vec<_>>>()?;
            (remaining, Some(addresses))
        }
        _ => (options, None),
    };
    let (gateway4, gateway6) = match gateways {
        [] => (None, None),
        [v4, v6] => (
            Some(v4.parse::<std::net::Ipv4Addr>()?),
            Some(v6.parse::<std::net::Ipv6Addr>()?),
        ),
        _ => return Err("provide both gateways or omit both".into()),
    };
    let network = u64::from_str_radix(network, 16)?;
    let socket = UdpSocket::bind(underlay.parse::<SocketAddr>()?).await?;
    let endpoint = socket.local_addr()?;
    let runtime = NodeRuntime::start(
        DirectoryStateStore::open(Path::new(home))?,
        UdpTransport(socket),
        NodeOptions::default(),
    )
    .await?;
    let node = runtime.handle();
    node.set_local_endpoints(vec![endpoint]).await?;
    node.join(network).await?;
    let mut ip = node.ip_port(network).await?;
    let mut configuration = ip.configuration();
    let config = configuration
        .wait_for(|current| {
            current
                .as_ref()
                .is_some_and(|config| config.status == NetworkStatus::Ok)
        })
        .await?
        .as_ref()
        .unwrap()
        .clone();

    let device = DeviceBuilder::new()
        .name(DEVICE_NAME)
        .layer(Layer::L3)
        .mtu(config.mtu.try_into()?)
        .build_async()?;
    let addresses = local_addresses
        .as_deref()
        .unwrap_or(&config.assigned_addresses);
    for address in addresses {
        match address.address {
            IpAddr::V4(ip) => device.add_address_v4(ip, address.prefix_len)?,
            IpAddr::V6(ip) => device.add_address_v6(ip, address.prefix_len)?,
        }
    }
    if local_addresses.is_some() {
        ip.set_local_addresses(local_addresses.clone()).await?;
    }

    let sender = ip.sender();
    let send = async {
        let mut packet = vec![0; config.mtu as usize];
        loop {
            let size = device.recv(&mut packet).await?;
            if size == 0 {
                return Ok::<_, io::Error>(());
            }
            let (destination, gateway) = match packet[0] >> 4 {
                4 if size >= 20 => (
                    Ipv4Addr::from(<[u8; 4]>::try_from(&packet[16..20]).unwrap()).into(),
                    gateway4.map(Into::into),
                ),
                6 if size >= 40 => (
                    Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap()).into(),
                    gateway6.map(Into::into),
                ),
                _ => continue,
            };
            let gateway = gateway.filter(|_| !on_link(destination, addresses));
            if let Err(error) = sender.enqueue(packet[..size].to_vec(), gateway)
                && error.kind() != io::ErrorKind::WouldBlock
            {
                return Err(error);
            }
        }
    };
    let receive = async {
        while let Some(packet) = ip.receive().await {
            if device.send(&packet).await? != packet.len() {
                return Err(io::ErrorKind::WriteZero.into());
            }
        }
        Ok::<_, io::Error>(())
    };
    tokio::select! {
        result = send => result?,
        result = receive => result?,
        result = monitor_multicast(&sender) => result?,
    }
    ip.shutdown().await?;
    runtime.shutdown().await?;
    Ok(())
}

fn on_link(destination: IpAddr, addresses: &[AddressPrefix]) -> bool {
    let local_scope = match destination {
        IpAddr::V4(ip) => ip.is_broadcast() || ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unicast_link_local(),
    };
    local_scope
        || destination.is_multicast()
        || addresses.iter().any(|prefix| {
            let shared_bits = match (destination, prefix.address) {
                (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a) ^ u32::from(b)).leading_zeros(),
                (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a) ^ u128::from(b)).leading_zeros(),
                _ => return false,
            };
            shared_bits >= u32::from(prefix.prefix_len)
        })
}

async fn monitor_multicast(sender: &IpSender) -> io::Result<()> {
    let mut tick = interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut previous = BTreeSet::new();
    loop {
        tick.tick().await;
        let groups = tokio::task::spawn_blocking(|| {
            Ok::<_, io::Error>(memberships(
                &read_optional("/proc/net/igmp")?,
                &read_optional("/proc/net/igmp6")?,
                DEVICE_NAME,
            ))
        })
        .await
        .map_err(io::Error::other)??;
        if groups != previous {
            sender.set_multicast_groups(groups.clone()).await?;
            previous = groups;
        }
    }
}

fn read_optional(path: &str) -> io::Result<String> {
    match fs::read_to_string(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        result => result,
    }
}

fn memberships(ipv4: &str, ipv6: &str, device: &str) -> BTreeSet<IpAddr> {
    let mut groups = BTreeSet::new();
    let mut selected = false;
    for line in ipv4.lines() {
        let mut fields = line.split_whitespace();
        if !line.starts_with('\t') {
            selected = fields.nth(1).map(|field| field.trim_end_matches(':')) == Some(device);
        } else if selected
            && let Some(raw) = fields
                .next()
                .and_then(|hex| u32::from_str_radix(hex, 16).ok())
        {
            // The kernel prints the IPv4 address as a native-endian word.
            groups.insert(Ipv4Addr::from(raw.to_ne_bytes()).into());
        }
    }
    for line in ipv6.lines() {
        let mut fields = line.split_whitespace();
        if fields.nth(1) == Some(device)
            && let Some(raw) = fields
                .next()
                .and_then(|hex| u128::from_str_radix(hex, 16).ok())
        {
            groups.insert(Ipv6Addr::from(raw).into());
        }
    }
    groups.retain(IpAddr::is_multicast);
    groups
}

fn parse_address(value: &str) -> io::Result<AddressPrefix> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid address prefix {value}"),
        )
    };
    let (address, prefix_len) = value.split_once('/').ok_or_else(invalid)?;
    Ok(AddressPrefix {
        address: address.parse().map_err(|_| invalid())?,
        prefix_len: prefix_len.parse().map_err(|_| invalid())?,
    })
}
