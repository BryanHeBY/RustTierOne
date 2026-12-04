//! Renders management replies and errors in the legacy CLI and RustTier JSON formats.

use std::error::Error;
use std::io::{self, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

use crate::args::{BondCommand, Command};

mod bond;
mod network;

pub(super) fn legacy_name(command: &Command) -> Option<&str> {
    match command {
        Command::ApiPath(path) => Some(path.as_str()),
        Command::Info => Some("info"),
        Command::Status => Some("status"),
        Command::ListPeers => Some("listpeers"),
        Command::Peers { .. } => Some("peers"),
        Command::ListNetworks => Some("listnetworks"),
        Command::Get { .. } => Some("get"),
        Command::ListMoons => Some("listmoons"),
        Command::Join { .. } => Some("join"),
        Command::Leave { .. } => Some("leave"),
        Command::Set { .. } => Some("set"),
        Command::Orbit { .. } => Some("orbit"),
        Command::Deorbit { .. } => Some("deorbit"),
        Command::Bond(_) => Some("bond"),
        Command::ListBonds => Some("listbonds"),
        _ => None,
    }
}

pub(super) fn write_failure(
    out: &mut impl Write,
    command: &Command,
    name: &str,
    read_only: bool,
    status: u16,
    body: &[u8],
) -> io::Result<()> {
    match command {
        Command::ApiPath(_) => write_status_failure(out, name, status, body),
        Command::Bond(_) | Command::ListBonds => {
            bond::print_failure(out, command, name, status, body)
        }
        _ if status == 0 && read_only => write_connection_failure(out, body),
        _ => write_status_failure(out, name, status, body),
    }
}

fn write_status_failure(
    out: &mut impl Write,
    name: &str,
    status: u16,
    body: &[u8],
) -> io::Result<()> {
    write!(out, "{status} {name} ")?;
    out.write_all(body)?;
    writeln!(out)
}

pub(super) fn write_connection_failure(out: &mut impl Write, body: &[u8]) -> io::Result<()> {
    out.write_all(b"Error connecting to the ZeroTier service: ")?;
    out.write_all(body)?;
    writeln!(
        out,
        "\n\nPlease check that the service is running and that TCP port 9993 can be contacted via 127.0.0.1."
    )
}

pub(super) fn write_response(
    out: &mut impl Write,
    command: Command,
    upstream_json: bool,
    extended_json: bool,
    body: &[u8],
) -> Result<(), Box<dyn Error>> {
    let json = upstream_json || extended_json;
    // These commands forward the daemon body as-is. Reserializing changes script output.
    if matches!(command, Command::ApiPath(_) | Command::Set { .. })
        || (json
            && matches!(
                command,
                Command::Join { .. }
                    | Command::Leave { .. }
                    | Command::Deorbit { .. }
                    | Command::Bond(BondCommand::Rotate { .. })
            ))
    {
        out.write_all(body)?;
        return Ok(());
    }
    let response = serde_json::from_slice(body)?;
    match command {
        Command::Get { id, property } => {
            network::print_property(out, &response, &id, &property, extended_json)
        }
        // These commands only honor the extended --json switch.
        Command::Orbit { .. } | Command::Bond(BondCommand::SetMtu { .. }) => {
            print_response(out, command, extended_json, &response)
        }
        _ => print_response(out, command, json, &response),
    }
}

fn print_response(
    out: &mut impl Write,
    command: Command,
    json: bool,
    response: &Value,
) -> Result<(), Box<dyn Error>> {
    if matches!(command, Command::Orbit { .. }) && response.get("id").is_none() {
        return Err("Moon definition unavailable; provide a seed or install a .moon file".into());
    }
    if json
        || matches!(
            command,
            Command::Peer { .. }
                | Command::Network { .. }
                | Command::ListMoons
                | Command::Moon { .. }
        )
    {
        let formatter = serde_json::ser::PrettyFormatter::with_indent(b" ");
        let mut serializer = serde_json::Serializer::with_formatter(&mut *out, formatter);
        serde::Serialize::serialize(response, &mut serializer)?;
        writeln!(out)?;
        return Ok(());
    }

    match command {
        Command::Info | Command::Status => {
            let connectivity = if response["tcpFallbackActive"].as_bool() == Some(true) {
                "TUNNELED"
            } else if response["online"].as_bool() == Some(true) {
                "ONLINE"
            } else {
                "OFFLINE"
            };
            writeln!(
                out,
                "200 info {} {} {connectivity}",
                field(&response["address"]),
                field(&response["version"])
            )?;
        }
        Command::ListPeers | Command::Peers { .. } => {
            print_peers(
                out,
                response,
                matches!(command, Command::Peers { .. }),
                command.requests_peer_names(),
                command.forces_name_column(),
            )?;
        }
        Command::Bond(BondCommand::List) | Command::ListBonds => {
            bond::print_list(out, response.as_array().ok_or("expected a peer list")?)?;
        }
        Command::Bond(BondCommand::Show { id }) => bond::print_details(out, &id, response)?,
        Command::Bond(BondCommand::Rotate { .. }) => writeln!(out, "200 rotate OK")?,
        Command::Bond(BondCommand::SetMtu { .. }) => writeln!(out, "200 setmtu OK")?,
        Command::ListNetworks => network::print_list(out, response)?,
        Command::Join { .. } => writeln!(out, "200 join OK")?,
        Command::Orbit { seed: Some(_), .. } => writeln!(out, "200 orbit OK")?,
        Command::Orbit { id, seed: None } => writeln!(out, "Orbiting Moon {id}")?,
        Command::Deorbit { .. } => writeln!(out, "200 deorbit OK")?,
        Command::Leave { .. } => writeln!(out, "200 leave OK")?,
        Command::ApiPath(_)
        | Command::Dump { .. }
        | Command::Peer { .. }
        | Command::Network { .. }
        | Command::Get { .. }
        | Command::Set { .. }
        | Command::ListMoons
        | Command::Moon { .. } => unreachable!(),
    }
    Ok(())
}

fn print_peers(
    out: &mut impl Write,
    response: &Value,
    pretty: bool,
    names: bool,
    force_column: bool,
) -> io::Result<()> {
    let peers = response
        .as_array()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "expected a peer list"))?;
    let show_names =
        names && (force_column || peers.iter().any(|peer| display_name(peer).is_some()));
    if pretty {
        writeln!(out, "200 peers")?;
        writeln!(
            out,
            "<ztaddr>   <ver>  <role> <lat> <link>   <lastTX> <lastRX> <path>{}",
            if show_names { " <name>" } else { "" }
        )?;
    } else {
        writeln!(
            out,
            "200 listpeers <ztaddr> <path> <latency> <version> <role>"
        )?;
    }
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

fn display_name(peer: &Value) -> Option<&str> {
    peer["displayName"].as_str().filter(|name| {
        !name.is_empty()
            && !name.chars().any(|character| {
                character.is_control()
                    || matches!(character, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            })
    })
}

fn field(value: &Value) -> String {
    value
        .as_str()
        .filter(|value| !value.is_empty())
        .unwrap_or("-")
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn preserves_network_data_in_json_and_sanitizes_terminal_rows() {
        let response = json!([{"nwid": "123456789a000001", "name": "test\u{1b}\nnetwork"}]);
        let mut out = Vec::new();
        print_response(&mut out, Command::ListNetworks, false, &response).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert!(text.contains("test  network"));
        assert!(!text.contains('\u{1b}'));

        let mut out = Vec::new();
        print_response(&mut out, Command::ListNetworks, true, &response).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&out).unwrap(), response);
    }

    #[test]
    fn peer_table_distinguishes_relayed_paths_and_unavailable_ages() {
        let peers = json!([
            {"address": "123456789a", "role": "LEAF", "tunneled": true,
             "versionMajor": 1, "versionMinor": 16, "versionRev": 2, "latency": 12,
             "paths": [{"address": "192.0.2.1/9993", "preferred": false},
                       {"address": "2001:db8::1/9993", "preferred": true, "lastSend": 0}]},
            {"address": "123456789b", "role": "LEAF", "versionMajor": -1, "latency": -1}
        ]);
        let mut out = Vec::new();
        print_response(&mut out, Command::ListPeers, false, &peers).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("200 listpeers 123456789a 2001:db8::1/9993;-1;-1 12 1.16.2 LEAF\n"));
        assert!(text.contains("200 listpeers 123456789b - -1 - LEAF\n"));

        let mut out = Vec::new();
        print_response(
            &mut out,
            Command::Peers {
                #[cfg(feature = "peer-display-names")]
                names: false,
                #[cfg(feature = "peer-display-names")]
                no_names: false,
            },
            false,
            &peers,
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        let mut rows = text.lines().skip(2).map(|row| row.split_whitespace());
        assert!(rows.next().unwrap().eq([
            "123456789a",
            "1.16.2",
            "LEAF",
            "12",
            "RELAY",
            "-1",
            "-1",
            "2001:db8::1/9993"
        ]));
        assert!(
            rows.next()
                .unwrap()
                .eq(["123456789b", "-", "LEAF", "-1", "RELAY"])
        );
        assert!(text.contains("NOTE: Currently tunneling through a TCP relay."));
    }

    #[cfg(feature = "peer-display-names")]
    #[test]
    fn peer_name_modes_keep_both_ids_when_names_match() {
        let peers = json!([
            {"address":"123456789a","displayName":"家里 NAS"},
            {"address":"123456789b","displayName":"家里 NAS"},
            {"address":"123456789c","displayName":"bad\u{1b}name"}
        ]);
        let render = |command, response: &Value| {
            let mut output = Vec::new();
            print_response(&mut output, command, false, response).unwrap();
            String::from_utf8(output).unwrap()
        };
        let default = render(
            Command::Peers {
                names: false,
                no_names: false,
            },
            &peers,
        );
        assert_eq!(default.matches("家里 NAS").count(), 2);
        assert!(
            default
                .lines()
                .any(|line| line.starts_with("123456789a ") && line.ends_with("家里 NAS"))
        );
        assert!(
            default
                .lines()
                .any(|line| line.starts_with("123456789b ") && line.ends_with("家里 NAS"))
        );
        assert!(!default.contains('\u{1b}'));
        let hidden = render(
            Command::Peers {
                names: false,
                no_names: true,
            },
            &peers,
        );
        assert!(!hidden.contains("<name>") && !hidden.contains("家里 NAS"));
        assert!(
            render(
                Command::Peers {
                    names: true,
                    no_names: false
                },
                &json!([])
            )
            .contains("<name>")
        );
        assert!(!render(Command::ListPeers, &peers).contains("家里 NAS"));
    }
}
