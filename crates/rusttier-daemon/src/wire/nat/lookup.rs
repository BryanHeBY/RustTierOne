//! Query UPnP mapping ownership by port, with incremental enumeration for older gateways.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;
use std::time::Duration;

use igd_next::aio::{Gateway, tokio::Tokio};
use igd_next::{GetGenericPortMappingEntryError, PortMappingEntry, PortMappingProtocol};
use tokio::time::timeout;
use xmltree::Element;

pub(super) type FoundMappings = HashMap<u16, Option<PortMappingEntry>>;

const TABLE_LIMIT: u32 = 1024;
const MAX_RESPONSE_BYTES: usize = 16 * 1024;
const SPECIFIC_LOOKUP_BUDGET: Duration = Duration::from_millis(400);

pub(super) async fn find_ports(
    gateway: &Gateway<Tokio>,
    ports: &HashSet<u16>,
    found: &mut FoundMappings,
    cursor: &mut u32,
) -> bool {
    if gateway
        .control_schema
        .contains_key("GetSpecificPortMappingEntry")
    {
        // Leave time for enumeration even if the advertised action stalls.
        let _ = timeout(SPECIFIC_LOOKUP_BUDGET, async {
            for &port in ports {
                let Some(result) = specific_port(gateway, port).await else {
                    break;
                };
                found.insert(port, result);
            }
        })
        .await;
        if found.len() == ports.len() {
            return true;
        }
    }

    let full_scan = *cursor == 0;
    while *cursor < TABLE_LIMIT {
        match gateway.get_generic_port_mapping_entry(*cursor).await {
            Ok(entry) => {
                *cursor += 1;
                if entry.remote_host.is_empty()
                    && entry.protocol == PortMappingProtocol::UDP
                    && ports.contains(&entry.external_port)
                {
                    found.insert(entry.external_port, Some(entry));
                    if found.len() == ports.len() {
                        *cursor = 0;
                        return true;
                    }
                }
            }
            Err(GetGenericPortMappingEntryError::SpecifiedArrayIndexInvalid) => {
                *cursor = 0;
                // A table can change between slices. Only an uninterrupted
                // complete enumeration is enough to confirm absence.
                return full_scan;
            }
            Err(_) => return false,
        }
    }
    *cursor = 0;
    false
}

async fn specific_port(gateway: &Gateway<Tokio>, port: u16) -> Option<Option<PortMappingEntry>> {
    static HTTP: LazyLock<Option<reqwest::Client>> = LazyLock::new(|| {
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .ok()
    });
    let service = gateway.service_type.as_str();
    if !matches!(
        service,
        "urn:schemas-upnp-org:service:WANIPConnection:1"
            | "urn:schemas-upnp-org:service:WANIPConnection:2"
            | "urn:schemas-upnp-org:service:WANPPPConnection:1"
    ) {
        return None;
    }
    let message = format!(
        r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:GetSpecificPortMappingEntry xmlns:u="{service}"><NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort><NewProtocol>UDP</NewProtocol></u:GetSpecificPortMappingEntry></s:Body></s:Envelope>"#
    );
    let mut response = HTTP
        .as_ref()?
        .post(gateway.to_string())
        .header("Content-Type", "text/xml; charset=\"utf-8\"")
        .header(
            "SOAPAction",
            format!("\"{service}#GetSpecificPortMappingEntry\""),
        )
        .body(message)
        .send()
        .await
        .ok()?;
    let success = response.status().is_success();
    let mut payload = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if chunk.len() > MAX_RESPONSE_BYTES - payload.len() {
            return None;
        }
        payload.extend_from_slice(&chunk);
    }
    let envelope = Element::parse(payload.as_slice()).ok()?;
    let body = envelope.get_child("Body")?;
    if !success {
        let error = body
            .get_child("Fault")?
            .get_child("detail")?
            .get_child("UPnPError")?
            .get_child("errorCode")?
            .get_text()?;
        return (error.trim() == "714").then_some(None);
    }
    let mapping = body.get_child("GetSpecificPortMappingEntryResponse")?;
    let value = |field| mapping.get_child(field)?.get_text();
    Some(Some(PortMappingEntry {
        external_port: port,
        remote_host: String::new(),
        protocol: PortMappingProtocol::UDP,
        internal_port: value("NewInternalPort")?.trim().parse().ok()?,
        internal_client: value("NewInternalClient")?.trim().to_owned(),
        enabled: value("NewEnabled").is_some_and(|value| matches!(value.trim(), "1" | "true")),
        port_mapping_description: mapping
            .get_child("NewPortMappingDescription")?
            .get_text()
            .unwrap_or_default()
            .into_owned(),
        lease_duration: value("NewLeaseDuration")?.trim().parse().ok()?,
    }))
}
