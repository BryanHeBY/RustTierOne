//! Exports diagnostics from the management API and local interfaces with secrets redacted.

use std::error::Error;
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::net::UdpSocket;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::ExitCode;

use getifaddrs::{AddressFamily, InterfaceFlags, Interfaces};
use hyper::{Method, StatusCode};
use serde_json::{Value, json};

use crate::{client::ManagementClient, output::write_connection_failure};

pub(super) async fn export(
    client: &ManagementClient,
    state_dir: &Path,
    output: Option<&Path>,
    json_output: bool,
) -> Result<ExitCode, Box<dyn Error>> {
    let request = |endpoint| client.request(Method::GET, endpoint, None);
    let get = |request| async move {
        let (status, body) = client.request_legacy(request).await;
        if status == StatusCode::OK.as_u16() {
            Ok(body)
        } else {
            Err(body)
        }
    };
    let (status, networks, peers) = match tokio::try_join!(
        get(request("/status")?),
        get(request("/network")?),
        get(request("/peer")?),
    ) {
        Ok(responses) => responses,
        Err(body) => {
            write_connection_failure(&mut io::stdout().lock(), &body)?;
            return Ok(ExitCode::FAILURE);
        }
    };
    let mut status: Value = serde_json::from_slice(&status)?;
    let mut networks: Value = serde_json::from_slice(&networks)?;
    if let Some(networks) = networks.as_array_mut() {
        for network in networks.iter_mut().filter_map(Value::as_object_mut) {
            network.remove("authenticationURL");
        }
    }
    let peers: Value = serde_json::from_slice(&peers)?;
    // The daemon snapshot and the file on disk can each contain Vault credentials.
    redact_vault_token(&mut status, "/config/settings/vault");
    let config_path = state_dir.join("local.conf");
    let config = match read_local_config(&config_path) {
        Ok(config) => Some(match serde_json::from_str::<Value>(&config) {
            Ok(mut parsed) => {
                redact_vault_token(&mut parsed, "/settings/vault");
                serde_json::to_string_pretty(&parsed)?
            }
            Err(_) => "local.conf could not be parsed".into(),
        }),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => Some(format!("could not read {}: {error}", config_path.display())),
    };
    let report = json!({
        "platform": std::env::consts::OS,
        "status": status,
        "networks": networks,
        "peers": peers,
        "localConfig": config,
        "interfaces": interfaces()?,
    });
    let destination = output.or_else(|| (!json_output).then_some(Path::new("zerotier_dump.txt")));
    if let Some(path) = destination {
        let dir = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        // Publish the complete report atomically with NamedTempFile's private permissions.
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        write_report(&mut file, &report, json_output)?;
        file.persist(path)?;
        if !json_output {
            println!("Writing dump to: {}", std::path::absolute(path)?.display());
        }
    } else {
        write_report(&mut io::stdout().lock(), &report, json_output)?;
    }
    Ok(ExitCode::SUCCESS)
}

fn read_local_config(path: &Path) -> io::Result<String> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular file",
        ));
    }
    let mut config = String::new();
    file.take(crate::MAX_LOCAL_CONFIG_BYTES + 1)
        .read_to_string(&mut config)?;
    if config.len() as u64 > crate::MAX_LOCAL_CONFIG_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "local.conf exceeds the size limit",
        ));
    }
    Ok(config)
}

fn redact_vault_token(value: &mut Value, path: &str) {
    if let Some(vault) = value.pointer_mut(path).and_then(Value::as_object_mut) {
        vault.remove("vaultToken");
    }
}

fn write_report(
    out: &mut impl Write,
    report: &Value,
    json_output: bool,
) -> Result<(), Box<dyn Error>> {
    if json_output {
        serde_json::to_writer_pretty(&mut *out, report)?;
        writeln!(out)?;
        return Ok(());
    }
    let platform = match std::env::consts::OS {
        "linux" => "Linux",
        "macos" => "macOS",
        "windows" => "Windows",
        platform => platform,
    };
    writeln!(out, "platform: {platform}")?;
    writeln!(
        out,
        "zerotier version: {}",
        env!("RUSTTIER_UPSTREAM_VERSION")
    )?;
    for key in ["status", "networks", "peers"] {
        writeln!(out, "\n{key}\n{}", "-".repeat(key.len()))?;
        serde_json::to_writer_pretty(&mut *out, &report[key])?;
        writeln!(out)?;
    }
    writeln!(out, "\nlocal.conf\n----------")?;
    writeln!(
        out,
        "{}",
        report["localConfig"].as_str().unwrap_or("None Present")
    )?;
    writeln!(out, "\nNetwork Interfaces\n------------------\n")?;
    for (index, interface) in report["interfaces"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
    {
        writeln!(out, "Interface {index}\n-----------")?;
        writeln!(out, "Name: {}", interface["name"].as_str().unwrap_or("-"))?;
        if let Some(mtu) = interface["mtu"].as_u64() {
            writeln!(out, "MTU: {mtu}")?;
        }
        if let Some(mac) = interface["mac"].as_str() {
            writeln!(out, "MAC: {mac}")?;
        }
        writeln!(out, "Addresses: ")?;
        for address in interface["addresses"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            let address = address.split_once('/').map_or(address, |(ip, _)| ip);
            writeln!(out, "{address}")?;
        }
    }
    Ok(())
}

fn interfaces() -> io::Result<Vec<Value>> {
    let interfaces: Interfaces = getifaddrs::getifaddrs()?.collect();
    let socket = UdpSocket::bind(("127.0.0.1", 0)).ok();
    Ok(interfaces
        .into_iter()
        .filter(|(_, interface)| !interface.flags.contains(InterfaceFlags::LOOPBACK))
        .map(|(index, interface)| {
            let mac = interface
                .address
                .get(AddressFamily::Mac)
                .and_then(|address| address.mac_addr())
                .map(|octets| {
                    octets
                        .iter()
                        .map(|octet| format!("{octet:02x}"))
                        .collect::<Vec<_>>()
                        .join(":")
                });
            let addresses = interface
                .address
                .iter()
                .flatten()
                .filter_map(|entry| {
                    let ip = entry.ip_addr()?;
                    Some(match entry.netmask() {
                        Some(std::net::IpAddr::V4(mask)) => {
                            format!("{ip}/{}", u32::from(mask).count_ones())
                        }
                        Some(std::net::IpAddr::V6(mask)) => {
                            format!("{ip}/{}", u128::from(mask).count_ones())
                        }
                        None => ip.to_string(),
                    })
                })
                .collect::<Vec<_>>();
            json!({
                "index": index,
                "name": interface.name,
                "mtu": socket.as_ref().and_then(|socket| interface_mtu(socket, &interface.name)),
                "mac": mac,
                "addresses": addresses,
            })
        })
        .collect())
}

#[cfg(target_os = "linux")]
fn interface_mtu(socket: &UdpSocket, name: &str) -> Option<u32> {
    if name.len() >= libc::IFNAMSIZ {
        return None;
    }
    // SAFETY: Zeroing this C request initializes the name and its result union.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (output, input) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *output = input as libc::c_char;
    }
    // SAFETY: SIOCGIFMTU writes the MTU into this request for the live ioctl socket.
    #[allow(
        clippy::unnecessary_cast,
        reason = "musl takes ioctl requests as c_int"
    )]
    let result = unsafe {
        libc::ioctl(
            socket.as_raw_fd(),
            libc::SIOCGIFMTU as libc::Ioctl,
            &mut request,
        )
    };
    if result != 0 {
        return None;
    }
    // SAFETY: A successful SIOCGIFMTU initialized this union member.
    unsafe { request.ifr_ifru.ifru_mtu.try_into().ok() }
}

#[cfg(not(target_os = "linux"))]
fn interface_mtu(_: &UdpSocket, _: &str) -> Option<u32> {
    None
}
