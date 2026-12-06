//! Render legacy peer records and the human-readable peer table.

use std::io::{self, Write};
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

use super::field;
use crate::args::Command;

pub(super) fn print_list(
    out: &mut impl Write,
    response: &Value,
    command: &Command,
) -> io::Result<()> {
    let peers = response
        .as_array()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "expected a peer list"))?;
    let pretty = matches!(command, Command::Peers { .. });
    let show_names = command.requests_peer_names()
        && (command.forces_name_column() || peers.iter().any(|peer| display_name(peer).is_some()));
    let show_ips = cfg!(feature = "peer-network-ips")
        && pretty
        && peers.iter().any(|peer| network_ips(peer).next().is_some());
    if pretty {
        writeln!(out, "200 peers")?;
        writeln!(
            out,
            "<ztaddr>   <ver>  <role> <lat> <link>   <lastTX> <lastRX> <path>{}{}",
            if show_names { " <name>" } else { "" },
            if show_ips { " <network-ips>" } else { "" }
        )?;
    } else {
        writeln!(
            out,
            "200 listpeers <ztaddr> <path> <latency> <version> <role>"
        )?;
    }
    // Both path timestamps share the daemon's Unix millisecond clock.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i128;
    let age = |timestamp: &Value| match timestamp.as_u64() {
        Some(timestamp) if timestamp != 0 => now - i128::from(timestamp),
        _ => -1,
    };
    let mut any_tunneled = false;
    for peer in peers {
        let tunneled = peer["tunneled"].as_bool() == Some(true);
        any_tunneled |= tunneled;
        let path = peer["paths"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|path| path["preferred"].as_bool() == Some(true))
            .map(|path| {
                (
                    field(&path["address"]),
                    age(&path["lastSend"]),
                    age(&path["lastReceive"]),
                )
            });
        let address = field(&peer["address"]);
        let role = field(&peer["role"]);
        let latency = peer["latency"].as_i64().unwrap_or_default();
        let major = peer["versionMajor"].as_i64().unwrap_or(-1);
        let version = if major >= 0 {
            let minor = peer["versionMinor"].as_i64().unwrap_or(-1);
            let revision = peer["versionRev"].as_i64().unwrap_or(-1);
            format!("{major}.{minor}.{revision}")
        } else {
            "-".into()
        };
        if pretty {
            write!(out, "{address} {version:<6} {role:<6} {latency:>5} ")?;
            match path {
                Some((endpoint, sent, received)) => {
                    let link = if tunneled { "RELAY " } else { "DIRECT   " };
                    write!(out, "{link}{sent:<8} {received:<8} {endpoint}")?;
                }
                None => write!(out, "RELAY")?,
            }
            if show_names {
                write!(out, "  {}", display_name(peer).unwrap_or("-"))?;
            }
            if show_ips {
                let mut addresses = network_ips(peer).peekable();
                write!(out, "  ")?;
                if addresses.peek().is_none() {
                    write!(out, "-")?;
                }
                for (index, (address, network)) in addresses.enumerate() {
                    if index != 0 {
                        write!(out, ", ")?;
                    }
                    write!(out, "{address}@{network}")?;
                }
            }
            writeln!(out)?;
        } else {
            let path = path.map_or_else(
                || "-".into(),
                |(endpoint, sent, received)| format!("{endpoint};{sent};{received}"),
            );
            writeln!(
                out,
                "200 listpeers {address} {path} {latency} {version} {role}"
            )?;
        }
    }
    if pretty && any_tunneled {
        writeln!(
            out,
            "NOTE: Currently tunneling through a TCP relay. Ensure that UDP is not blocked."
        )?;
    }
    Ok(())
}

fn network_ips(peer: &Value) -> impl Iterator<Item = (IpAddr, &str)> {
    peer["networkIps"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let ip = entry["address"].as_str()?.parse().ok()?;
            let network = entry["networkId"].as_str()?;
            (network.len() == 16 && network.bytes().all(|byte| byte.is_ascii_hexdigit()))
                .then_some((ip, network))
        })
}

fn display_name(peer: &Value) -> Option<&str> {
    peer["displayName"].as_str().filter(|name| {
        !name.is_empty()
            && !name.chars().any(|character| {
                character.is_control()
                    || matches!(character, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            })
    })
}
