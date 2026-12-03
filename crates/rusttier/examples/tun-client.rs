//! Example host for an L3 TUN, with its own physical UDP socket.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;
use std::{fs, io};

use rusttier::{
    AddressPrefix, DirectoryStateStore, IpPort, IpSender, NetworkConfig, NetworkStatus,
    NodeOptions, NodeRuntime, UdpTransport,
};
use rusttier_linux::{IpNet, ManagedAddresses, interface_addresses};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::time::{MissedTickBehavior, interval};
use tun_rs::{AsyncDevice, DeviceBuilder, IDEAL_BATCH_SIZE, Layer, VIRTIO_NET_HDR_LEN};

const DEVICE_NAME: &str = "rusttier-ip";

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [home, underlay, network, options @ ..] = args.as_slice() else {
        return Err(
            "usage: tun-client STATE_DIR UNDERLAY_ADDRESS NETWORK_ID [IPV4_GATEWAY IPV6_GATEWAY] [--local-addresses=ADDR/PREFIX,...] [--follow-device-addresses] [--offload]"
                .into(),
        );
    };
    let (options, offload) = match options.split_last() {
        Some((last, remaining)) if last == "--offload" => (remaining, true),
        _ => (options, false),
    };
    let (options, follow_addresses) = match options.split_last() {
        Some((last, remaining)) if last == "--follow-device-addresses" => (remaining, true),
        _ => (options, false),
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
    if follow_addresses && local_addresses.is_none() {
        return Err("--follow-device-addresses requires initial --local-addresses".into());
    }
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

    let mtu = u16::try_from(config.mtu)?;
    let device = DeviceBuilder::new()
        .name(DEVICE_NAME)
        .layer(Layer::L3)
        .mtu(mtu)
        .offload(offload)
        .build_async()?;
    if offload && !device.tcp_gso() {
        return Err("the TUN device did not enable TCP segmentation offload".into());
    }
    let mut addresses = ManagedAddresses::default();
    addresses.set_desired(match local_addresses.as_deref() {
        Some(addresses) => desired_addresses(addresses)?,
        None => desired_addresses(&IpPort::default_local_addresses(&config))?,
    });
    let sender = ip.sender();
    let index = device.if_index()?;
    addresses
        .reconcile(index, DEVICE_NAME, log_address_error)
        .await?;
    let (initial, address_management) = if follow_addresses {
        let initial = observed_prefixes(index)?;
        sender
            .set_local_addresses(Some(overlay_addresses(&initial)))
            .await?;
        (initial, AddressManagement::Observe(sender.clone()))
    } else if let Some(local_addresses) = local_addresses {
        sender.set_local_addresses(Some(local_addresses)).await?;
        (
            addresses.actual().to_vec(),
            AddressManagement::Fixed(addresses),
        )
    } else {
        (
            addresses.actual().to_vec(),
            AddressManagement::Controller(addresses),
        )
    };
    let (prefixes, on_link_prefixes) = watch::channel(initial);
    let send = send_to_overlay(&device, &sender, on_link_prefixes, gateway4, gateway6);
    let receive = async {
        let mut framed = Vec::new();
        while let Some(packet) = ip.receive_guarded().await {
            let bytes = if offload {
                framed.clear();
                // The overlay delivers complete packets. No GSO or checksum flags are needed.
                framed.resize(VIRTIO_NET_HDR_LEN, 0);
                framed.extend_from_slice(packet.packet());
                &framed
            } else {
                packet.packet()
            };
            while packet.is_deliverable() {
                match device.try_send(bytes) {
                    Ok(written) if written == bytes.len() => break,
                    Ok(_) => return Err(io::ErrorKind::WriteZero.into()),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        tokio::select! {
                            () = packet.invalidated() => break,
                            ready = device.writable() => ready?,
                        }
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        Ok::<_, io::Error>(())
    };
    tokio::select! {
        result = send => result?,
        result = receive => result?,
        result = monitor_multicast(&sender) => result?,
        result = monitor_configuration(&device, configuration, address_management, prefixes, mtu) => result?,
    }
    ip.shutdown().await?;
    runtime.shutdown().await?;
    Ok(())
}

async fn send_to_overlay(
    device: &AsyncDevice,
    sender: &IpSender,
    on_link_prefixes: watch::Receiver<Vec<IpNet>>,
    gateway4: Option<Ipv4Addr>,
    gateway6: Option<Ipv6Addr>,
) -> io::Result<()> {
    // Size independently of the current MTU so a live increase cannot truncate a read.
    let mut raw = vec![0; VIRTIO_NET_HDR_LEN + usize::from(u16::MAX)];
    let batch = if device.tcp_gso() {
        IDEAL_BATCH_SIZE
    } else {
        1
    };
    let mut packets = vec![vec![0; rusttier_sys::ZT_MAX_MTU as usize]; batch];
    let mut lengths = vec![0; batch];
    let mut logged_segmentation = false;
    loop {
        let count = device
            .recv_multiple(&mut raw, &mut packets, &mut lengths, 0)
            .await?;
        if count > 1 && !logged_segmentation {
            eprintln!("TUN offload split an outgoing packet into {count} segments");
            logged_segmentation = true;
        }
        for (packet, &length) in packets.iter().zip(&lengths).take(count) {
            let (destination, gateway) = match (length, packet[0] >> 4) {
                (0, _) => return Ok(()),
                (20.., 4) => (
                    Ipv4Addr::from(<[u8; 4]>::try_from(&packet[16..20]).unwrap()).into(),
                    gateway4.map(Into::into),
                ),
                (40.., 6) => (
                    Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap()).into(),
                    gateway6.map(Into::into),
                ),
                _ => continue,
            };
            let gateway = gateway.filter(|_| !on_link(destination, &on_link_prefixes.borrow()));
            if let Err(error) = sender.enqueue(packet[..length].to_vec(), gateway)
                && error.kind() != io::ErrorKind::WouldBlock
            {
                return Err(error);
            }
        }
    }
}

enum AddressManagement {
    Controller(ManagedAddresses),
    Fixed(ManagedAddresses),
    Observe(IpSender),
}

async fn monitor_configuration(
    device: &AsyncDevice,
    mut configuration: watch::Receiver<Option<NetworkConfig>>,
    mut address_management: AddressManagement,
    prefixes: watch::Sender<Vec<IpNet>>,
    mut mtu: u16,
) -> io::Result<()> {
    let index = device.if_index()?;
    let mut scan = interval(Duration::from_secs(1));
    scan.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut status = Some(NetworkStatus::Ok);
    loop {
        tokio::select! {
            changed = configuration.changed() => {
                if changed.is_err() {
                    return Ok(());
                }
                let snapshot = configuration.borrow_and_update().clone();
                let next_status = snapshot.as_ref().map(|config| config.status);
                if status != next_status {
                    eprintln!("TUN network status changed to {next_status:?}");
                    status = next_status;
                }
                let config = snapshot.filter(|config| config.status == NetworkStatus::Ok);
                if let Some(config) = &config {
                    let new_mtu = u16::try_from(config.mtu).map_err(io::Error::other)?;
                    if new_mtu != mtu {
                        device.set_mtu(new_mtu)?;
                        mtu = new_mtu;
                    }
                }
                if let AddressManagement::Controller(addresses) = &mut address_management {
                    let assigned = config.as_ref().map(IpPort::default_local_addresses).unwrap_or_default();
                    addresses.set_desired(desired_addresses(&assigned)?);
                }
            }
            _ = scan.tick() => {}
        }
        match &mut address_management {
            AddressManagement::Controller(addresses) | AddressManagement::Fixed(addresses) => {
                if addresses
                    .reconcile(index, DEVICE_NAME, log_address_error)
                    .await?
                {
                    prefixes.send_replace(addresses.actual().to_vec());
                }
            }
            AddressManagement::Observe(sender) => {
                let next = observed_prefixes(index)?;
                if *prefixes.borrow() != next {
                    sender
                        .set_local_addresses(Some(overlay_addresses(&next)))
                        .await?;
                    prefixes.send_replace(next);
                }
            }
        }
    }
}

fn observed_prefixes(index: u32) -> io::Result<Vec<IpNet>> {
    let mut addresses = interface_addresses(index, DEVICE_NAME)?;
    addresses.retain(|prefix| !prefix.addr().is_unspecified() && !prefix.addr().is_multicast());
    addresses.sort_unstable();
    addresses.dedup();
    Ok(addresses)
}

fn overlay_addresses(addresses: &[IpNet]) -> Vec<AddressPrefix> {
    addresses
        .iter()
        .map(|prefix| AddressPrefix {
            address: prefix.addr(),
            prefix_len: prefix.prefix_len(),
        })
        .collect()
}

fn log_address_error(error: &str) {
    eprintln!("{DEVICE_NAME} addresses: {error}");
}

fn desired_addresses(addresses: &[AddressPrefix]) -> io::Result<BTreeSet<IpNet>> {
    addresses
        .iter()
        .map(|prefix| {
            IpNet::new(prefix.address, prefix.prefix_len)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
        })
        .collect()
}

fn on_link(destination: IpAddr, addresses: &[IpNet]) -> bool {
    let local_scope = match destination {
        IpAddr::V4(ip) => ip.is_broadcast() || ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unicast_link_local(),
    };
    local_scope
        || destination.is_multicast()
        || addresses.iter().any(|prefix| prefix.contains(&destination))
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
