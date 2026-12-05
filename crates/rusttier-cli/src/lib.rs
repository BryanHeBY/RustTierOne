//! Runs RustTier's management CLI against the local ZeroTier-compatible HTTP API.

#![warn(missing_docs)]

mod args;
mod client;
mod dump;
mod output;
#[cfg(windows)]
mod windows;

use std::error::Error;
use std::ffi::OsString;
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

use http_body_util::Full;
use hyper::body::Bytes;
use hyper::{Method, Request, StatusCode};

use args::{BondCommand, Command, Options, hex_id};
use client::ManagementClient;

/// Maximum supported size of the daemon's local.conf file.
pub const MAX_LOCAL_CONFIG_BYTES: u64 = 4 * 1024 * 1024;

/// Resolve the default directory shared by the local client and daemon.
pub fn default_state_dir() -> PathBuf {
    if let Some(directory) = state_dir_override(|name| std::env::var_os(name)) {
        return directory;
    }
    #[cfg(windows)]
    return windows::common_app_data()
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join("RustTierOne");
    #[cfg(not(windows))]
    PathBuf::from("/var/lib/rusttier-one")
}

fn state_dir_override(mut read_variable: impl FnMut(&str) -> Option<OsString>) -> Option<PathBuf> {
    ["RUSTTIER_HOME", "ZEROTIER_HOME"]
        .into_iter()
        .find_map(|name| read_variable(name).filter(|value| !value.is_empty()))
        .map(PathBuf::from)
}

#[cfg(test)]
#[test]
fn rusttier_home_overrides_the_zerotier_compatibility_variable() {
    let preferred = state_dir_override(|name| Some(name.into()));
    assert_eq!(preferred, Some(PathBuf::from("RUSTTIER_HOME")));
    let compatible =
        state_dir_override(|name| Some(if name == "RUSTTIER_HOME" { "" } else { name }.into()));
    assert_eq!(compatible, Some(PathBuf::from("ZEROTIER_HOME")));
    assert!(state_dir_override(|_| None).is_none());
}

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

    let names = command.requests_peer_names()
        && (!options.upstream_json || options.json || command.forces_name_column());
    let request = management_request(&client, &command, network_update, names)?;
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

fn management_request(
    client: &ManagementClient,
    command: &Command,
    network_update: Option<(&str, bool)>,
    names: bool,
) -> Result<Request<Full<Bytes>>, Box<dyn Error>> {
    let (method, endpoint) = match command {
        Command::ApiPath(path) => (Method::GET, path.to_string()),
        Command::Info | Command::Status => (Method::GET, "/status".into()),
        Command::Dump { .. } => unreachable!(),
        Command::ListPeers | Command::Peers { .. } => (
            Method::GET,
            if names { "/peer?names=true" } else { "/peer" }.into(),
        ),
        Command::Peer { id } => (
            Method::GET,
            format!("/peer/{id}{}", if names { "?names=true" } else { "" }),
        ),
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
        Command::ListMoons => (Method::GET, "/moon".into()),
        Command::Moon { id } => (Method::GET, moon_path(id)),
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
