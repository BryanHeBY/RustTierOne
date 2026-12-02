//! Example host for an L3 TUN, with its own physical UDP socket.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use rusttier::{
    AddressPrefix, DirectoryStateStore, NetworkStatus, NodeOptions, NodeRuntime, UdpTransport,
};
use tokio::net::UdpSocket;
use tun_rs::{DeviceBuilder, Layer};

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
        .name("rusttier-ip")
        .layer(Layer::L3)
        .mtu(config.mtu.try_into()?)
        .build_async()?;
    for address in local_addresses
        .as_deref()
        .unwrap_or(&config.assigned_addresses)
    {
        match address.address {
            IpAddr::V4(ip) => device.add_address_v4(ip, address.prefix_len)?,
            IpAddr::V6(ip) => device.add_address_v6(ip, address.prefix_len)?,
        }
    }
    if local_addresses.is_some() {
        ip.set_local_addresses(local_addresses).await?;
    }

    let sender = ip.sender();
    let send = async {
        let mut packet = vec![0; config.mtu as usize];
        loop {
            let size = device.recv(&mut packet).await?;
            if size == 0 {
                return Ok::<_, io::Error>(());
            }
            let data = packet[..size].to_vec();
            let gateway = match packet[0] >> 4 {
                4 if size >= 20 && !matches!(packet[16], 224..=239 | 255) => {
                    gateway4.map(Into::into)
                }
                6 if size >= 40 && packet[24] != 0xff => gateway6.map(Into::into),
                4 | 6 => None,
                _ => continue,
            };
            if let Err(error) = sender.enqueue(data, gateway)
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
    tokio::select! { result = send => result?, result = receive => result? }
    ip.shutdown().await?;
    runtime.shutdown().await?;
    Ok(())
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
