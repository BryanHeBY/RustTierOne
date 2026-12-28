//! Renders management replies and errors in the legacy CLI and RustTier JSON formats.

use std::error::Error;
use std::io::{self, Write};

use serde_json::Value;

use crate::args::{BondCommand, Command};

mod bond;
mod network;
mod peer;

#[cfg(feature = "peer-speed-test")]
pub(super) fn speed_test(
    result: rusttier_management_client::peer_speed_test::MeasurementResult,
    json: bool,
    mode: rusttier_management_client::peer_speed_test::PeerMeasurementMode,
) -> Result<std::process::ExitCode, Box<dyn Error>> {
    use rusttier_management_client::peer_speed_test::{
        MeasurementResult, PeerMeasurementReply as Reply,
    };
    use std::process::ExitCode;

    let MeasurementResult {
        reply,
        confirmed,
        diagnostics,
    } = result;
    let partial = confirmed.as_ref();
    if json {
        println!(
            "{}",
            measurement_json(&reply, mode, partial, diagnostics.as_ref())?
        );
    } else {
        let failure = diagnostics.as_ref().and_then(|d| d.path_failure());
        match (&reply, failure) {
            (Reply::Complete { report }, _) => {
                let path = report.moon_endpoint.as_ref().map_or_else(
                    || format!("{} current peer path", report.peer_id),
                    |target| {
                        format!(
                            "{} at {} ({})",
                            report.peer_id, target.endpoint, target.address
                        )
                    },
                );
                print!(
                    "{path}, authorized by network {}: {:.1} ms",
                    report.network_id, report.rtt_ms,
                );
                if let Some(jitter) = report.jitter_ms {
                    print!(", jitter {jitter:.1} ms");
                }
                print_transfers(report);
                println!();
            }
            (_, Some(failure)) => println!("{}", failure.message()),
            (Reply::SharedNetworkRequired, _) => {
                println!("Specify a shared authorized network with --network.")
            }
            (Reply::Unauthorized, _) => {
                println!("Could not verify both peers' credentials on the selected network.")
            }
            (Reply::Unavailable, _) => {
                println!("The selected path or speed test responder is unavailable.")
            }
            (Reply::Busy, _) => println!("The peer speed test is busy."),
            (Reply::TimedOut, _) => println!("The peer speed test timed out."),
            (Reply::Cancelled, _) => println!("The peer speed test was cancelled."),
            (Reply::InvalidOptions, _) => println!("The speed test limits are invalid."),
            (Reply::MeasurementUnconfirmed, _) => {
                println!("The peer did not confirm the independent measurement.")
            }
        }
        if let Some(diagnostics) = diagnostics {
            println!(
                "Moon stage: {}, reason: {}, attempts: {} of {} candidates",
                terminal_text(&diagnostics.stage),
                terminal_text(&diagnostics.reason),
                diagnostics.attempted_count,
                diagnostics.candidate_count
            );
            if let Some((label, path)) = diagnostics
                .selected_path
                .map(|p| ("Selected", p))
                .or_else(|| diagnostics.attempted_path.map(|p| ("Last attempted", p)))
            {
                println!(
                    "{label} path: {} -> {} (interface {}, socket {})",
                    path.local,
                    path.remote,
                    terminal_text(path.interface.as_deref().unwrap_or("unknown")),
                    path.socket_id
                );
            }
        }
        if let Some(report) = partial.filter(|_| reply.allows_partial()) {
            print!("Confirmed partial result for {}", report.peer_id);
            print_transfers(report);
            println!();
        }
    }
    Ok(if matches!(reply, Reply::Complete { .. }) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

#[cfg(feature = "peer-speed-test")]
fn print_transfers(report: &rusttier_management_client::peer_speed_test::PeerMeasurementReport) {
    for (name, transfer) in [("download", &report.download), ("upload", &report.upload)] {
        if let Some(transfer) = transfer {
            print!(
                ", {name} {:.2} Mbit/s ({:.2} s)",
                transfer.bits_per_second / 1e6,
                transfer.duration_ms / 1000.,
            );
        }
    }
}

#[cfg(feature = "peer-speed-test")]
fn measurement_json(
    reply: &rusttier_management_client::peer_speed_test::PeerMeasurementReply,
    mode: rusttier_management_client::peer_speed_test::PeerMeasurementMode,
    partial: Option<&rusttier_management_client::peer_speed_test::PeerMeasurementReport>,
    diagnostics: Option<&rusttier_management_client::peer_speed_test::MoonMeasurementDiagnostics>,
) -> Result<String, Box<dyn Error>> {
    use rusttier_management_client::peer_speed_test::{
        PeerMeasurementMode, PeerMeasurementReply, PeerSpeedTestReply, PeerSpeedTestReport,
    };
    // Preserve the established both-direction schema for peers and older services.
    if let (PeerMeasurementMode::Both, PeerMeasurementReply::Complete { report }) = (mode, reply) {
        let upload = report.upload.as_ref().ok_or("Missing upload measurement")?;
        let download = report
            .download
            .as_ref()
            .ok_or("Missing download measurement")?;
        if diagnostics.is_none() {
            let legacy = PeerSpeedTestReply::Complete {
                report: PeerSpeedTestReport {
                    peer_id: report.peer_id.clone(),
                    network_id: report.network_id.clone(),
                    rtt_ms: report.rtt_ms,
                    upload: upload.clone(),
                    download: download.clone(),
                    moon_endpoint: report.moon_endpoint.clone(),
                },
            };
            return Ok(serde_json::to_string_pretty(&legacy)?);
        }
    }
    // A confirmed direction is supplementary. Keep the terminal failure
    // and unsuccessful exit status, even when the download was measured.
    let mut value = serde_json::to_value(reply)?;
    if let Some(report) = partial.filter(|_| reply.allows_partial()) {
        value["confirmed"] = serde_json::to_value(report)?;
    }
    if let Some(diagnostics) = diagnostics {
        value["diagnostics"] = serde_json::to_value(diagnostics)?;
    }
    Ok(serde_json::to_string_pretty(&value)?)
}

#[cfg(all(test, feature = "peer-speed-test"))]
#[test]
fn full_json_keeps_legacy_report_and_ping_omits_unmeasured_rates() {
    use rusttier_management_client::peer_speed_test::{
        PeerMeasurementMode, PeerMeasurementReply, PeerMeasurementReport, PeerSpeedTestReply,
        PeerSpeedTestTransfer,
    };
    let transfer = PeerSpeedTestTransfer {
        bytes_received: 8,
        bytes_sent: 9,
        duration_ms: 2.5,
        bits_per_second: 25600.,
    };
    let mut report = PeerMeasurementReport {
        peer_id: "123456789a".into(),
        network_id: "123456789a000001".into(),
        rtt_ms: 4.,
        jitter_ms: Some(0.25),
        upload: Some(transfer.clone()),
        download: Some(transfer.clone()),
        moon_endpoint: None,
    };
    let full = measurement_json(
        &PeerMeasurementReply::Complete {
            report: Box::new(report.clone()),
        },
        PeerMeasurementMode::Both,
        None,
        None,
    )
    .unwrap();
    let PeerSpeedTestReply::Complete { report: legacy } = serde_json::from_str(&full).unwrap()
    else {
        panic!("existing JSON consumers must still see a completed speed test");
    };
    assert_eq!(legacy.upload, transfer);
    assert_eq!(legacy.download, transfer);
    assert!(!full.contains("jitterMs"));

    let diagnostics = rusttier_management_client::peer_speed_test::MoonMeasurementDiagnostics {
        candidate_count: 3,
        attempted_count: 1,
        selected_path: Some(
            rusttier_management_client::peer_speed_test::MoonMeasurementPath {
                remote: "192.0.2.2:9993".parse().unwrap(),
                local: "192.0.2.1:4444".parse().unwrap(),
                socket_id: 11,
                interface: Some("test0".into()),
            },
        ),
        stage: "complete".into(),
        reason: "complete".into(),
        ..Default::default()
    };
    let moon = measurement_json(
        &PeerMeasurementReply::Complete {
            report: Box::new(report.clone()),
        },
        PeerMeasurementMode::Both,
        None,
        Some(&diagnostics),
    )
    .unwrap();
    let value: Value = serde_json::from_str(&moon).unwrap();
    assert_eq!(value["report"]["jitterMs"], 0.25);
    assert_eq!(value["diagnostics"]["selectedPath"]["socketId"], 11);
    assert_eq!(value["diagnostics"]["selectedPath"]["interface"], "test0");

    report.upload = None;
    for reply in [
        PeerMeasurementReply::TimedOut,
        PeerMeasurementReply::MeasurementUnconfirmed,
        PeerMeasurementReply::Unauthorized,
        PeerMeasurementReply::Cancelled,
    ] {
        let json =
            measurement_json(&reply, PeerMeasurementMode::Both, Some(&report), None).unwrap();
        assert_eq!(
            serde_json::from_str::<PeerMeasurementReply>(&json).unwrap(),
            reply
        );
        let value: Value = serde_json::from_str(&json).unwrap();
        if reply.allows_partial() {
            assert_eq!(value["confirmed"]["download"]["bytesReceived"], 8);
            assert!(value["confirmed"].get("upload").is_none());
        } else {
            assert!(value.get("confirmed").is_none());
        }
    }
    report.download = None;
    let ping = measurement_json(
        &PeerMeasurementReply::Complete {
            report: Box::new(report),
        },
        PeerMeasurementMode::Ping,
        None,
        None,
    )
    .unwrap();
    let value: Value = serde_json::from_str(&ping).unwrap();
    assert_eq!(value["report"]["jitterMs"], 0.25);
    assert!(value["report"].get("download").is_none());
    assert!(value["report"].get("upload").is_none());
}

#[cfg(all(test, feature = "peer-speed-test"))]
#[test]
fn moon_failure_json_keeps_the_daemon_reason_without_inventing_a_report() {
    use rusttier_management_client::peer_speed_test::{
        MoonMeasurementDiagnostics, PeerMeasurementMode, PeerMeasurementReply,
    };
    let diagnostics = MoonMeasurementDiagnostics {
        stage: "verify-endpoint".into(),
        reason: "no-direct-path".into(),
        ..Default::default()
    };
    let json = measurement_json(
        &PeerMeasurementReply::Unavailable,
        PeerMeasurementMode::Both,
        None,
        Some(&diagnostics),
    )
    .unwrap();
    let value: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(value["outcome"], "unavailable");
    assert_eq!(value["diagnostics"]["reason"], "no-direct-path");
    assert_eq!(value["diagnostics"]["selectedPath"], Value::Null);
    assert_eq!(value["diagnostics"]["candidateCount"], 0);
    assert!(value.get("report").is_none());
    assert!(value.get("confirmed").is_none());
}

#[cfg(feature = "peer-speed-test")]
pub(super) fn speed_test_support(
    reply: rusttier_management_client::peer_speed_test::PeerSpeedTestSupport,
    json: bool,
) -> Result<std::process::ExitCode, Box<dyn Error>> {
    use rusttier_management_client::peer_speed_test::PeerSpeedTestSupport as Support;
    use std::process::ExitCode;

    if json {
        println!("{}", serde_json::to_string_pretty(&reply)?);
    } else {
        println!(
            "{}",
            match reply {
                Support::Confirmed {
                    moon_endpoint: true,
                } => "Confirmed support for peer path and specific Moon endpoint speed tests.",
                Support::Confirmed {
                    moon_endpoint: false,
                } => "Confirmed support for peer path speed tests.",
                Support::Unconfirmed => "The peer's speed test support is unconfirmed.",
                Support::SharedNetworkRequired =>
                    "Specify a shared authorized network with --network.",
                Support::Unauthorized =>
                    "Could not verify both peers' credentials on the selected network.",
                Support::Busy => "The support check is busy.",
            }
        );
    }
    Ok(if matches!(reply, Support::Confirmed { .. }) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

pub(super) fn legacy_name(command: &Command) -> Option<&str> {
    match command {
        Command::ApiPath(path) => Some(path.as_str()),
        Command::Info => Some("info"),
        Command::Status => Some("status"),
        Command::ListPeers => Some("listpeers"),
        Command::Peers { .. } => Some("peers"),
        Command::ListNetworks => Some("listnetworks"),
        Command::Get { .. } => Some("get"),
        Command::ListMoons { .. } => Some("listmoons"),
        Command::Join { .. } => Some("join"),
        Command::Leave { .. } => Some("leave"),
        Command::Enable { .. } => Some("enable"),
        Command::Disable { .. } => Some("disable"),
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
    let mut response: Value = serde_json::from_slice(body)?;
    if json {
        // The upstream CLI sorts object keys. Cargo may enable preserve_order
        // through other workspace binaries, so enforce the order at this boundary.
        response.sort_all_objects();
    }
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
            Command::Capabilities
                | Command::Peer { .. }
                | Command::Network { .. }
                | Command::ListMoons { .. }
                | Command::Moon { .. }
                | Command::ReloadMoon { .. }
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
            peer::print_list(out, response, &command)?;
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
        Command::Enable { .. } => writeln!(out, "200 enable OK")?,
        Command::Disable { .. } => writeln!(out, "200 disable OK")?,
        #[cfg(feature = "peer-display-names")]
        Command::Name { .. } | Command::PeerAlias { .. } => unreachable!(),
        #[cfg(feature = "moon-endpoints")]
        Command::ProbeMoon { .. } | Command::MoonPreference { .. } => unreachable!(),
        #[cfg(any(target_os = "linux", target_os = "android"))]
        Command::PortForward(_) => unreachable!(),
        #[cfg(feature = "network-probe")]
        Command::Probe { .. } => unreachable!(),
        #[cfg(feature = "peer-speed-test")]
        Command::SpeedTest { .. }
        | Command::SpeedTestResponder { .. }
        | Command::SpeedTestSupport { .. } => unreachable!(),
        #[cfg(all(feature = "moon-endpoints", feature = "peer-speed-test"))]
        Command::SpeedTestMoon { .. } => unreachable!(),
        Command::ApiPath(_)
        | Command::Capabilities
        | Command::Dump { .. }
        | Command::Migrate(_)
        | Command::Service(_)
        | Command::Peer { .. }
        | Command::Network { .. }
        | Command::Get { .. }
        | Command::Set { .. }
        | Command::ListMoons { .. }
        | Command::ReloadMoon { .. }
        | Command::Moon { .. } => unreachable!(),
    }
    Ok(())
}

fn field(value: &Value) -> String {
    terminal_text(
        value
            .as_str()
            .filter(|value| !value.is_empty())
            .unwrap_or("-"),
    )
}

fn terminal_text(value: &str) -> String {
    value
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
    fn upstream_json_sorts_nested_objects_and_preserves_array_order() {
        let mut out = Vec::new();
        write_response(
            &mut out,
            Command::ListNetworks,
            true,
            false,
            br#"[{"z":1,"a":2,"inner":{"z":3,"a":[2,1]}}]"#,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "[\n {\n  \"a\": 2,\n  \"inner\": {\n   \"a\": [\n    2,\n    1\n   ],\n   \"z\": 3\n  },\n  \"z\": 1\n }\n]\n"
        );
    }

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

    #[test]
    fn peers_only_lists_address_claims_when_the_feature_is_enabled() {
        let peers = json!([{
            "address": "123456789a",
            "networkIps": [
                {"address":"10.42.0.8", "networkId":"123456789abc0001"},
                {"address":"fd42::8", "networkId":"123456789abc0001"},
                {"address":"10.42.0.8", "networkId":"123456789abc0002"},
            ],
        }]);
        let mut output = Vec::new();
        print_response(
            &mut output,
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
        let output = String::from_utf8(output).unwrap();
        assert_eq!(
            output.contains(
                "10.42.0.8@123456789abc0001, fd42::8@123456789abc0001, 10.42.0.8@123456789abc0002"
            ),
            cfg!(feature = "peer-network-ips")
        );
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
