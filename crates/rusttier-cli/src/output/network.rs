//! Formats joined-network rows, authentication status, and property queries.

use std::error::Error;
use std::io::Write;
use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;

use super::field;

pub(super) fn print_list(out: &mut impl Write, response: &Value) -> Result<(), Box<dyn Error>> {
    writeln!(
        out,
        "200 listnetworks <nwid> <name> <mac> <status> <type> <dev> <ZT assigned ips>"
    )?;
    for network in response.as_array().ok_or("expected a network list")? {
        let addresses: Vec<_> = network["assignedAddresses"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|address| address.is_string())
            .map(field)
            .collect();
        writeln!(
            out,
            "200 listnetworks {} {} {} {} {} {} {}",
            field(&network["nwid"]),
            field(&network["name"]),
            field(&network["mac"]),
            field(&network["status"]),
            field(&network["type"]),
            field(&network["portDeviceName"]),
            if addresses.is_empty() {
                "-".into()
            } else {
                addresses.join(",")
            }
        )?;
        if network["ssoEnabled"].as_bool() == Some(true) {
            if network["status"].as_str() == Some("AUTHENTICATION_REQUIRED") {
                writeln!(
                    out,
                    "    AUTH EXPIRED, URL: {}",
                    field(&network["authenticationURL"])
                )?;
            } else if network["status"].as_str() == Some("OK") {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default();
                if let Some(remaining) = network["authenticationExpiryTime"]
                    .as_u64()
                    .and_then(|expires| Duration::from_millis(expires).checked_sub(now))
                {
                    writeln!(
                        out,
                        "    AUTH OK, expires in: {} seconds",
                        remaining.as_secs()
                    )?;
                }
            }
        }
    }
    Ok(())
}

pub(super) fn print_property(
    out: &mut impl Write,
    networks: &Value,
    id: &str,
    property: &str,
    json: bool,
) -> Result<(), Box<dyn Error>> {
    let network = networks
        .as_array()
        .ok_or("expected a network list")?
        .iter()
        .find(|network| network["id"].as_str() == Some(id));
    let Some(network) = network else {
        let message = "unknown network ID, check that you are a member of the network";
        if json {
            return Err(message.into());
        }
        // The original text command reports this diagnostic after a successful /network request.
        eprintln!("{message}");
        return Ok(());
    };
    if matches!(property, "ip" | "ip4" | "ip6" | "ip6plane" | "ip6prefix") {
        return print_addresses(out, network, property, json);
    }

    let value = network.get(property);
    if json {
        let value = value.ok_or_else(|| format!("unknown network property {property}"))?;
        serde_json::to_writer_pretty(&mut *out, value)?;
        writeln!(out)?;
    } else {
        match value {
            Some(Value::Bool(value)) => writeln!(out, "{}", u8::from(*value))?,
            Some(Value::Number(value)) => writeln!(out, "{value}")?,
            Some(Value::String(text)) if text.is_empty() => writeln!(out)?,
            Some(value @ Value::String(text)) if text != "-" => writeln!(out, "{}", field(value))?,
            _ => writeln!(out, "error, unknown property name")?,
        }
    }
    Ok(())
}

fn print_addresses(
    out: &mut impl Write,
    network: &Value,
    property: &str,
    json: bool,
) -> Result<(), Box<dyn Error>> {
    let assigned = network["assignedAddresses"]
        .as_array()
        .ok_or("expected a list of assigned addresses")?;
    let mut addresses = Vec::new();
    for entry in assigned.iter().filter_map(Value::as_str) {
        let address = entry.split_once('/').map_or(entry, |(address, _)| address);
        let Ok(ip) = address.parse::<IpAddr>() else {
            continue;
        };
        match (property, ip) {
            ("ip", _) | ("ip4", IpAddr::V4(_)) | ("ip6", IpAddr::V6(_)) => {
                addresses.push(address);
            }
            ("ip6plane" | "ip6prefix", IpAddr::V6(ip)) if ip.octets()[0] == 0xfc => {
                // ZeroTier One's ip6prefix keeps the first 24 characters of
                // the assigned 6PLANE address as printed by the daemon.
                addresses.push(if property == "ip6prefix" {
                    &address[..address.len().min(24)]
                } else {
                    address
                });
            }
            _ => {}
        }
    }
    if json {
        serde_json::to_writer_pretty(&mut *out, &addresses)?;
        writeln!(out)?;
    } else {
        writeln!(out, "{}", addresses.join("\n"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn selects_only_6plane_addresses_for_legacy_prefix_queries() {
        let network = json!({"assignedAddresses": [
            "10.0.0.1/24", "fd00::1/64", "fc12:3456:789a:bcde:f012::1/40", "invalid"
        ]});
        let mut out = Vec::new();
        print_addresses(&mut out, &network, "ip6plane", false).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "fc12:3456:789a:bcde:f012::1\n"
        );

        let mut out = Vec::new();
        print_addresses(&mut out, &network, "ip6prefix", true).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&out).unwrap(),
            json!(["fc12:3456:789a:bcde:f012"])
        );
    }
}
