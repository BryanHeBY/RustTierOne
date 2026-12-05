//! Resolve Vault configuration and bind credentials to the intended origin.

use std::io;

use reqwest::Url;
use reqwest::header::HeaderValue;
use serde::Deserialize;
use serde_json::{Map, Value};
use zeroize::Zeroizing;

pub(super) const DEFAULT_PATH: &str = "cubbyhole/zerotier";

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Settings {
    #[serde(rename = "vaultURL")]
    address: String,
    #[serde(rename = "vaultToken")]
    token: String,
    #[serde(rename = "vaultPath")]
    path: String,
    #[serde(rename = "vaultKvVersion")]
    version: Option<u8>,
}

pub fn redact(config: &mut Map<String, Value>) {
    if let Some(vault) = config
        .get_mut("settings")
        .and_then(|settings| settings.get_mut("vault"))
        .and_then(Value::as_object_mut)
    {
        vault.remove("vaultToken");
    }
}

pub fn merge_token(previous: Option<&Value>, next: &mut Map<String, Value>) -> io::Result<()> {
    let Some(previous) = previous else {
        return Ok(());
    };
    let origin = |value: Option<&Value>| {
        parse_address(value.and_then(Value::as_str).unwrap_or_default())
            .ok()
            .map(|url| url.origin())
    };
    let previous_origin = origin(previous.get("vaultURL"));
    let next_origin = origin(next.get("vaultURL"));
    let same_origin = previous_origin == next_origin
        && (previous_origin.is_some()
            || (!previous
                .as_object()
                .is_some_and(|vault| vault.contains_key("vaultURL"))
                && !next.contains_key("vaultURL")));
    if !same_origin
        && next
            .get("vaultToken")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "changing the Vault origin requires an explicit token",
        ));
    }
    if same_origin && let Some(token) = previous.get("vaultToken") {
        next.entry("vaultToken").or_insert_with(|| token.clone());
    }
    Ok(())
}

pub(super) struct Credentials {
    pub(super) endpoint: Url,
    pub(super) token: HeaderValue,
    pub(super) versioned: bool,
}

impl Credentials {
    pub(super) fn resolve(settings: Option<&Settings>) -> io::Result<Option<Self>> {
        let explicit = settings.is_some();
        let defaults = Settings::default();
        let settings = settings.unwrap_or(&defaults);
        let environment = |name| std::env::var(name).ok().filter(|value| !value.is_empty());
        let environment_address = environment("VAULT_ADDR");
        let address = environment_address.as_deref().unwrap_or(&settings.address);
        if !explicit && address.is_empty() {
            return Ok(None);
        }
        if address.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Vault address and token are required",
            ));
        }
        let mut endpoint = parse_address(address)?;
        // Pair an environment token with its environment address. A file token
        // is only transferable to an environment override of the same origin.
        let token = Zeroizing::new(if environment_address.is_some() {
            environment("VAULT_TOKEN")
                .or_else(|| {
                    parse_address(&settings.address)
                        .ok()
                        .filter(|url| url.origin() == endpoint.origin())
                        .map(|_| settings.token.clone())
                })
                .unwrap_or_default()
        } else {
            settings.token.clone()
        });
        if token.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Vault address and token are required",
            ));
        }
        let versioned = match settings.version.unwrap_or(1) {
            1 => false,
            2 => true,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Vault KV version must be 1 or 2",
                ));
            }
        };
        let mut path = environment("VAULT_PATH").unwrap_or_else(|| settings.path.clone());
        if versioned && path.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Vault KV v2 requires an explicit data path",
            ));
        }
        if path.is_empty() {
            path = DEFAULT_PATH.into();
        }
        let path = path.trim_matches('/');
        if path.is_empty() || path.split('/').any(|part| matches!(part, "" | "." | "..")) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Vault path",
            ));
        }
        endpoint
            .path_segments_mut()
            .map_err(|_| invalid_address())?
            .pop_if_empty()
            .push("v1")
            .extend(path.split('/'));
        let mut token = HeaderValue::from_str(&token)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid Vault token"))?;
        token.set_sensitive(true);
        Ok(Some(Self {
            endpoint,
            token,
            versioned,
        }))
    }
}

fn invalid_address() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid Vault address")
}

fn parse_address(address: &str) -> io::Result<Url> {
    let url = Url::parse(address).map_err(|_| invalid_address())?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid_address());
    }
    Ok(url)
}

pub fn validate(settings: Option<&Settings>) -> io::Result<()> {
    Credentials::resolve(settings).map(|_| ())
}
