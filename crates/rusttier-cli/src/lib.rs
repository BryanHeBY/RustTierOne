//! Runs RustTier's management CLI against the local ZeroTier-compatible HTTP API.

#![warn(missing_docs)]

mod args;
mod dump;
pub mod migration;
mod output;

use std::error::Error;
use std::ffi::OsString;
use std::io;
use std::process::ExitCode;

use http_body_util::Full;
use hyper::body::Bytes;
use hyper::{Method, Request, StatusCode};

use args::{BondCommand, Command, Options, hex_id};
pub use rusttier_management_client::default_state_dir;
use rusttier_management_client::{ManagementClient, service};

/// Maximum supported size of the daemon's local.conf file.
pub const MAX_LOCAL_CONFIG_BYTES: u64 = 4 * 1024 * 1024;

/// Run the management CLI with an argument list that starts with the program name.
///
/// The argument parser exits the process for requests such as `--help` and for
/// malformed arguments. Commands write to stdout and stderr and return their
/// exit status. Legacy API failures use stdout to match ZeroTier One.
///
/// # Panics
///
/// This entry point creates and runs a current-thread Tokio runtime. Invoke it
/// from a synchronous entry point outside any running Tokio runtime.
#[tokio::main(flavor = "current_thread")]
pub async fn run_from(args: impl IntoIterator<Item = OsString>) -> ExitCode {
    let options = args::parse(args);
    if options.upstream_version {
        println!("{}", env!("RUSTTIER_UPSTREAM_VERSION"));
        return ExitCode::SUCCESS;
    }
    match run(options).await {
        Ok(code) => code,
        Err(error) => {
            eprintln!("rusttier-cli: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run(options: Options) -> Result<ExitCode, Box<dyn Error>> {
    let mut command = match (options.command, options.path) {
        (Some(command), None) => command,
        (None, Some(path)) => Command::ApiPath(path),
        _ => return Err("expected one command or API path".into()),
    };

    if let Command::Migrate(mode) = command {
        if !options.host.is_loopback() || options.port.is_some() || options.token.is_some() {
            return Err("migration works on local state directories; omit the host, port and token overrides".into());
        }
        return Ok(migration::run(
            mode,
            &options.state_dir,
            options.json || options.upstream_json,
        )
        .await?);
    }
    if let Command::Service(operation) = command {
        if !options.host.is_loopback() || options.port.is_some() || options.token.is_some() {
            return Err("service commands manage the local installation; omit the host, port and token overrides".into());
        }
        let json = options.json || options.upstream_json;
        tokio::task::spawn_blocking(move || service_command(operation, json)).await??;
        return Ok(ExitCode::SUCCESS);
    }

    // Membership commands historically write malformed IDs to stdout with status 2.
    if let Command::Join { id } | Command::Leave { id } = &mut command {
        let Ok(network) = hex_id::<16>(id) else {
            println!("invalid network id");
            return Ok(ExitCode::from(2));
        };
        *id = network;
    }
    let network_update = match &command {
        Command::Set { setting, value, .. } => Some(setting.resolve(*value)?),
        _ => None,
    };
    let client = match ManagementClient::from_credentials(
        options.host,
        &options.state_dir,
        options.port,
        options.token.as_deref(),
    ) {
        Ok(client) => client,
        Err(error) => {
            eprintln!("rusttier-cli: {error}");
            return Ok(ExitCode::from(2));
        }
    };

    if let Command::Dump { output } = &command {
        return dump::export(&client, &options.state_dir, output.as_deref(), options.json).await;
    }
    #[cfg(feature = "moon-endpoints")]
    if let Command::MoonPreference {
        id,
        root,
        endpoint,
        auto,
    } = &command
    {
        use rusttier_management_client::moon_probe::MoonPreference;
        let preference = root
            .clone()
            .zip(endpoint.clone())
            .map(|(root, endpoint)| MoonPreference { root, endpoint });
        let current = if *auto || preference.is_some() {
            client.set_moon_preference(id, preference.as_ref()).await?
        } else {
            client.moon_preference(id).await?
        };
        if options.json || options.upstream_json {
            println!("{}", serde_json::to_string_pretty(&current)?);
        } else if let Some(current) = current {
            println!(
                "Prefer {} for {} (automatic fallback)",
                current.endpoint, current.root
            );
        } else {
            println!("Automatic endpoint selection");
        }
        return Ok(ExitCode::SUCCESS);
    }
    #[cfg(feature = "peer-display-names")]
    if let Command::Name { .. } | Command::PeerAlias { .. } = &command {
        match &command {
            Command::Name { name, clear } => {
                peer_name(
                    &client,
                    None,
                    name,
                    *clear,
                    options.json || options.upstream_json,
                )
                .await?;
            }
            Command::PeerAlias { id, name, clear } => {
                peer_name(
                    &client,
                    Some(id),
                    name,
                    *clear,
                    options.json || options.upstream_json,
                )
                .await?;
            }
            _ => unreachable!(),
        }
        return Ok(ExitCode::SUCCESS);
    }
    #[cfg(feature = "moon-endpoints")]
    if let Command::ProbeMoon {
        id,
        root,
        endpoint,
        transport,
    } = &command
    {
        use rusttier_management_client::moon_probe::{
            MoonProbeOutcome, MoonProbeRequest, MoonProbeTransport,
        };
        let selection = MoonProbeRequest {
            root: root.clone(),
            endpoint: endpoint.clone(),
            transport: transport.map(|value| match value {
                args::MoonTransport::Udp => MoonProbeTransport::Udp,
                args::MoonTransport::Tcp => MoonProbeTransport::Tcp,
            }),
        };
        let replies = match client.probe_moon(id, &selection).await {
            Ok(replies) => replies,
            Err(error) => {
                eprintln!("rusttier-cli: {error}");
                return Ok(ExitCode::from(2));
            }
        };
        if options.json || options.upstream_json {
            println!("{}", serde_json::to_string(&replies)?);
        } else {
            for reply in &replies {
                print!("{} {}", reply.root, reply.endpoint);
                if let Some(address) = reply.address {
                    print!(" [{address}]");
                }
                print!(" {}", reply.outcome);
                if let Some(ms) = reply.elapsed_ms {
                    print!(" ({ms} ms)");
                }
                if let Some(detail) = &reply.detail {
                    print!(" ({detail})");
                }
                println!();
            }
        }
        return Ok(
            if replies
                .iter()
                .any(|reply| reply.outcome == MoonProbeOutcome::Verified)
            {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            },
        );
    }
    #[cfg(feature = "network-probe")]
    if let Command::Probe {
        id,
        address,
        tcp_port,
    } = &command
    {
        use rusttier_management_client::probe::{ProbeOutcome, ProbeTarget};
        let reply = client
            .probe_network(
                id,
                ProbeTarget {
                    address: *address,
                    port: *tcp_port,
                },
            )
            .await?;
        if options.json || options.upstream_json {
            println!("{}", serde_json::to_string(&reply)?);
        } else {
            let endpoint = tcp_port.map_or_else(
                || address.to_string(),
                |port| std::net::SocketAddr::new(*address, port.get()).to_string(),
            );
            print!("{endpoint} {}", reply.outcome);
            if let Some(interface) = reply.interface {
                print!(" via {interface}");
            }
            if let Some(elapsed) = reply.elapsed_ms {
                print!(" ({elapsed:.1} ms)");
            }
            if let Some(detail) = reply.detail {
                print!(" ({detail})");
            }
            println!();
        }
        return Ok(if reply.outcome == ProbeOutcome::Reachable {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }

    #[cfg(feature = "peer-speed-test")]
    if let Command::SpeedTest { peer, limits } = &command {
        let mode = limits.measurement_mode()?;
        let (reply, partial) = client
            .peer_measurement_with_partial(peer, &limits.request(), mode, |_| {})
            .await?;
        return output::speed_test(
            reply,
            partial.as_ref(),
            options.json || options.upstream_json,
            mode,
        );
    }
    #[cfg(feature = "peer-speed-test")]
    if let Command::SpeedTestResponder { enabled } = &command {
        let setting = match enabled {
            Some(enabled) => client.set_peer_speed_test_responder(*enabled).await?,
            None => client.peer_speed_test_responder().await?.ok_or(
                "This daemon does not support a persistent speed-test responder setting; update the daemon",
            )?,
        };
        if options.json || options.upstream_json {
            println!("{}", serde_json::to_string(&setting)?);
        } else {
            println!("{}", setting.enabled);
        }
        return Ok(ExitCode::SUCCESS);
    }
    #[cfg(feature = "peer-speed-test")]
    if let Command::SpeedTestSupport { peer, network } = &command {
        let reply = client
            .peer_speed_test_support(peer, network.as_deref())
            .await?;
        return output::speed_test_support(reply, options.json || options.upstream_json);
    }
    #[cfg(all(feature = "moon-endpoints", feature = "peer-speed-test"))]
    if let Command::SpeedTestMoon {
        id,
        root,
        endpoint,
        address,
        limits,
    } = &command
    {
        use rusttier_management_client::peer_speed_test::MoonSpeedTestRequest;

        let mode = limits.measurement_mode()?;
        let (reply, partial) = client
            .moon_measurement_with_partial(
                id,
                &MoonSpeedTestRequest {
                    root: root.clone(),
                    endpoint: endpoint.clone(),
                    address: *address,
                    options: limits.request(),
                },
                mode,
                |_| {},
            )
            .await?;
        return output::speed_test(
            reply,
            partial.as_ref(),
            options.json || options.upstream_json,
            mode,
        );
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Command::PortForward(command) = command {
        port_forward_command(&client, command, options.json || options.upstream_json).await?;
        return Ok(ExitCode::SUCCESS);
    }

    let names = command.requests_peer_names()
        && (!options.upstream_json || options.json || command.forces_name_column());
    let ips = cfg!(feature = "peer-network-ips")
        && (!options.upstream_json || options.json)
        && matches!(command, Command::Peers { .. } | Command::Peer { .. });
    let request = management_request(&client, &command, network_update, names, ips)?;
    let response = if let Some(name) = output::legacy_name(&command) {
        let read_only = request.method() == Method::GET;
        let (status, body) = client.request_legacy(request).await;
        if status != StatusCode::OK.as_u16() {
            output::write_failure(
                &mut io::stdout().lock(),
                &command,
                name,
                read_only,
                status,
                &body,
            )?;
            return Ok(ExitCode::FAILURE);
        }
        body
    } else {
        client.request_success(request).await?
    };

    output::write_response(
        &mut io::stdout().lock(),
        command,
        options.upstream_json,
        options.json,
        &response,
    )?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
async fn port_forward_command(
    client: &ManagementClient,
    command: args::PortForwardCommand,
    json: bool,
) -> Result<(), Box<dyn Error>> {
    use args::PortForwardCommand;
    use rusttier_management_client::port_forwarding::{
        PortForwardConfig, PortForwardProtocol, PortForwardRule, PortForwardStatus,
    };

    let current = client
        .port_forwarding()
        .await?
        .ok_or("This daemon does not support RT-interface port forwarding; update the daemon")?;
    let status: PortForwardStatus = match command {
        PortForwardCommand::Show => current,
        PortForwardCommand::Enable => {
            let mut next = current.config;
            next.enabled = true;
            client.set_port_forwarding(&next).await?
        }
        PortForwardCommand::Disable => {
            let mut next = current.config;
            next.enabled = false;
            client.set_port_forwarding(&next).await?
        }
        PortForwardCommand::Add {
            proto,
            listen: (listen_port, listen_port_end),
            target,
            label,
            disabled,
        } => {
            let mut next = current.config;
            let rule = PortForwardRule {
                protocol: proto.into(),
                listen_port,
                listen_port_end,
                target_address: target.ip(),
                target_port: target.port(),
                enabled: !disabled,
                label,
            }
            .normalized()?;
            next.rules.retain(|existing| {
                !(existing.protocol == rule.protocol
                    && existing.listen_port == rule.listen_port
                    && existing.listen_end() == rule.listen_end())
            });
            next.rules.push(rule);
            let next = next.normalized()?;
            client.set_port_forwarding(&next).await?
        }
        PortForwardCommand::Remove {
            proto,
            listen: (listen_port, listen_port_end),
        } => {
            let mut next = current.config;
            let proto: PortForwardProtocol = proto.into();
            let listen_end = listen_port_end.unwrap_or(listen_port);
            let before = next.rules.len();
            next.rules.retain(|existing| {
                !(existing.protocol == proto
                    && existing.listen_port == listen_port
                    && existing.listen_end() == listen_end)
            });
            if next.rules.len() == before {
                return Err("no matching forwarding rule found".into());
            }
            client.set_port_forwarding(&next).await?
        }
        PortForwardCommand::Sources { cidrs, clear } => {
            let mut next = current.config;
            next.allowed_sources = if clear { Vec::new() } else { cidrs };
            let next = next.normalized()?;
            client.set_port_forwarding(&next).await?
        }
        PortForwardCommand::Clear => {
            client
                .set_port_forwarding(&PortForwardConfig::default())
                .await?
        }
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&status)?);
        return Ok(());
    }
    println!("Scope: listeners bind only on active RustTier virtual interfaces.");
    println!(
        "Status: {} ({} active listeners)",
        if status.config.enabled {
            "enabled"
        } else {
            "disabled"
        },
        status.active.active_listeners
    );
    if !status.active.bound_endpoints.is_empty() {
        let eps: Vec<String> = status
            .active
            .bound_endpoints
            .iter()
            .map(|ep| format!("{} {}", ep.interface, ep.address))
            .collect();
        println!("Bound interfaces: {}", eps.join(", "));
    }
    if status.config.allowed_sources.is_empty() {
        println!("Allowed sources: any peer on joined RustTier networks");
    } else {
        println!(
            "Allowed sources: {}",
            status.config.allowed_sources.join(", ")
        );
    }
    if status.config.rules.is_empty() {
        println!("Rules: (none)");
    } else {
        println!("Rules:");
        for rule in &status.config.rules {
            let proto = match rule.protocol {
                PortForwardProtocol::Tcp => "tcp",
                PortForwardProtocol::Udp => "udp",
                PortForwardProtocol::Both => "both",
            };
            let listen = match rule.listen_port_end {
                Some(end) => format!("{}-{end}", rule.listen_port),
                None => rule.listen_port.to_string(),
            };
            let target = match rule.target_end() {
                Some(end) if end != rule.target_port => {
                    format!("{}:{}-{end}", rule.target_address, rule.target_port)
                }
                _ => format!("{}:{}", rule.target_address, rule.target_port),
            };
            let state = if rule.enabled { "on" } else { "off" };
            if rule.label.is_empty() {
                println!("  [{state}] {proto:<4} {listen} -> {target}");
            } else {
                println!(
                    "  [{state}] {proto:<4} {listen} -> {target} ({})",
                    rule.label
                );
            }
        }
    }
    for warning in &status.active.warnings {
        println!("Warning: {warning}");
    }
    for error in &status.active.rule_errors {
        println!("Error: {error}");
    }
    if let Some(error) = &status.active.last_error {
        println!("Last error: {error}");
    }
    Ok(())
}

#[cfg(feature = "peer-display-names")]
async fn peer_name(
    client: &ManagementClient,
    id: Option<&str>,
    name: &Option<String>,
    clear: bool,
    json: bool,
) -> Result<(), Box<dyn Error>> {
    use rusttier_management_client::peer_names::PeerNameEdit;

    if clear || name.is_some() {
        let edit = match id {
            Some(id) => PeerNameEdit::PeerAlias {
                id: id.to_owned(),
                name: name.clone(),
            },
            None => PeerNameEdit::DisplayName { name: name.clone() },
        };
        client.edit_peer_names(&edit).await?;
    }
    let settings = client.peer_name_settings().await?;
    let value = match id {
        Some(id) => settings.peer_aliases.get(id).map(String::as_str),
        None => settings.display_name.as_deref(),
    };
    if json {
        println!("{}", serde_json::to_string(&value)?);
    } else if let Some(value) = value {
        println!("{value}");
    }
    Ok(())
}

fn service_command(command: args::ServiceCommand, json: bool) -> io::Result<()> {
    use service::{Operation, StartupPolicy};

    let operation = command.operation();
    let status = operation.map(service::operate).transpose()?;
    let reports_startup = matches!(
        operation,
        None | Some(Operation::Enable | Operation::Disable)
    );
    if !json
        && !reports_startup
        && let Some(status) = status
    {
        println!("{status}");
        return Ok(());
    }
    let startup = if reports_startup {
        service::startup_policy()?
    } else {
        service::startup_policy().unwrap_or(StartupPolicy::Unknown)
    };
    if json {
        println!(
            "{}",
            serde_json::json!({ "status": status, "startup": startup })
        );
    } else {
        println!("{startup}");
    }
    Ok(())
}

fn management_request(
    client: &ManagementClient,
    command: &Command,
    network_update: Option<(&str, bool)>,
    names: bool,
    ips: bool,
) -> Result<Request<Full<Bytes>>, Box<dyn Error>> {
    let peer_query = match (names, ips) {
        (true, true) => "?names=true&ips=true",
        (true, false) => "?names=true",
        (false, true) => "?ips=true",
        (false, false) => "",
    };
    let (method, endpoint) = match command {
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
        Command::ApiPath(path) => (Method::GET, path.to_string()),
        Command::Info | Command::Status => (Method::GET, "/status".into()),
        Command::Capabilities => (Method::GET, "/capabilities".into()),
        Command::Dump { .. } | Command::Migrate(_) | Command::Service(_) => unreachable!(),
        Command::ListPeers => (Method::GET, "/peer".into()),
        Command::Peers { .. } => (Method::GET, format!("/peer{peer_query}")),
        Command::Peer { id } => (Method::GET, format!("/peer/{id}{peer_query}")),
        Command::Bond(BondCommand::List) | Command::ListBonds => (Method::GET, "/peer".into()),
        Command::Bond(BondCommand::Show { id }) => (Method::GET, format!("/bond/show/{id}")),
        Command::Bond(BondCommand::Rotate { id }) => (Method::POST, format!("/bond/rotate/{id}")),
        Command::Bond(BondCommand::SetMtu {
            mtu,
            interface,
            address,
        }) => (
            Method::POST,
            format!("/bond/setmtu/{mtu}/{interface}/{address}"),
        ),
        Command::ListNetworks | Command::Get { .. } => (Method::GET, "/network".into()),
        Command::Network { id } => (Method::GET, format!("/network/{id}")),
        Command::Join { id } | Command::Set { id, .. } => (Method::POST, format!("/network/{id}")),
        Command::Leave { id } => (Method::DELETE, format!("/network/{id}")),
        Command::Enable { target } | Command::Disable { target } => (
            Method::PUT,
            if target == "all" {
                "/network/enabled".into()
            } else {
                format!("/network/{target}/enabled")
            },
        ),
        Command::ListMoons { managed } => (
            Method::GET,
            if *managed { "/moon/managed" } else { "/moon" }.into(),
        ),
        Command::Moon { id, managed } => (
            Method::GET,
            if *managed {
                format!("/moon/managed/{id}")
            } else {
                moon_path(id)
            },
        ),
        Command::ReloadMoon { id } => (Method::POST, format!("{}/reload", moon_path(id))),
        Command::Orbit { id, .. } => (Method::POST, moon_path(id)),
        Command::Deorbit { id } => (Method::DELETE, moon_path(id)),
    };
    let payload = if method == Method::POST {
        Some(match (network_update, command) {
            (Some((property, value)), _) => Bytes::from(serde_json::to_vec(
                &serde_json::json!({ (property): value }),
            )?),
            (
                None,
                Command::Orbit {
                    seed: Some(seed), ..
                },
            ) => Bytes::from(serde_json::to_vec(&serde_json::json!({ "seed": seed }))?),
            _ => Bytes::from_static(b"{}"),
        })
    } else if method == Method::PUT {
        Some(Bytes::from(serde_json::to_vec(&serde_json::json!({
            "enabled": matches!(command, Command::Enable { .. }),
        }))?))
    } else {
        None
    };
    Ok(client.request(method, &endpoint, payload)?)
}

fn moon_path(id: &str) -> String {
    // The original management API takes a ten-digit ID, even though its
    // JSON snapshots and Moon filenames represent it with sixteen digits.
    let id = if id.len() == 16 && id.starts_with("000000") {
        &id[6..]
    } else {
        id
    };
    format!("/moon/{id}")
}
