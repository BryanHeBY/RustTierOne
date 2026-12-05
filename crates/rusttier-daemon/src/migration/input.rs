//! Validate ZeroTier's persisted identity and collect the records safe to import.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use rusttier::Identity;
use rusttier_management_client::migration::Report;
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::config::LocalConfig;
use crate::credentials;

const MAX_RECORDS: usize = 4096;
const MAX_POLICY: u64 = 256 * 1024;
const MAX_WORLD: u64 = 8480;

// Runtime ports, active tokens, custom roots, Vault credentials, and physical
// trust assignments belong to the destination installation.
const SETTINGS: &[&str] = &[
    "allowSecondaryPort",
    "portMappingEnabled",
    "lowBandwidthMode",
    "allowTcpFallbackRelay",
    "tcpFallbackRelay",
    "forceTcpRelay",
];

pub(super) struct Import {
    pub address: String,
    pub previous_address: Option<String>,
    pub previous_address_verified: bool,
    pub secret: Zeroizing<String>,
    pub public: String,
    pub networks: BTreeMap<String, Option<Vec<u8>>>,
    pub moons: BTreeMap<String, Vec<u8>>,
    pub local_config: Option<Vec<u8>>,
    pub settings: Vec<String>,
}

impl Import {
    pub fn read(source: &Path, destination: &Path) -> io::Result<Self> {
        let source_key = identity(source)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("identity.secret not found in {}", source.display()),
            )
        })?;
        for name in [
            "identity.vault.public",
            "identity.vault.registration",
            "identity.vault.rotation",
        ] {
            if destination.join(name).try_exists()? {
                return Err(io::Error::other(
                    "the destination has Vault-managed identity state",
                ));
            }
        }
        let (previous_address, previous_address_verified) = previous_identity(destination)?;
        let (local_config, settings) = import_settings(source, destination)?;
        Ok(Self {
            address: source_key.address().to_string(),
            previous_address,
            previous_address_verified,
            secret: Zeroizing::new(source_key.secret_string().map_err(io::Error::other)?),
            public: source_key.public_string().map_err(io::Error::other)?,
            networks: networks(source)?,
            moons: moons(source)?,
            local_config,
            settings,
        })
    }

    pub fn report(
        &self,
        source: PathBuf,
        destination: PathBuf,
        source_running: bool,
        can_activate: bool,
    ) -> Report {
        Report {
            source,
            destination,
            address: self.address.clone(),
            previous_address: self.previous_address.clone(),
            previous_address_verified: self.previous_address_verified,
            networks: self.networks.keys().cloned().collect(),
            moons: self.moons.keys().cloned().collect(),
            settings: self.settings.clone(),
            source_running,
            can_activate,
            backup: None,
            applied: false,
            activated: false,
        }
    }
}

fn read(path: &Path, limit: u64) -> io::Result<Option<Vec<u8>>> {
    let file = match credentials::open_nofollow(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > limit {
        return Err(invalid(
            path,
            "expected a regular file within the size limit",
        ));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(invalid(path, "file exceeds the size limit"));
    }
    Ok(Some(bytes))
}

fn invalid(path: &Path, reason: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("{}: {reason}", path.display()),
    )
}

fn identity(home: &Path) -> io::Result<Option<Identity>> {
    let path = home.join("identity.secret");
    let Some(bytes) = read(&path, 2047)?.map(Zeroizing::new) else {
        return Ok(None);
    };
    let secret = std::str::from_utf8(&bytes).map_err(|_| invalid(&path, "invalid identity"))?;
    let identity = secret
        .parse::<Identity>()
        .map_err(|_| invalid(&path, "invalid identity"))?;
    if !identity.has_private_key() || !identity.validate().map_err(io::Error::other)? {
        return Err(invalid(&path, "invalid private identity"));
    }
    Ok(Some(identity))
}

fn previous_identity(home: &Path) -> io::Result<(Option<String>, bool)> {
    let path = home.join("identity.public");
    match identity(home) {
        Ok(None) => Ok((None, false)),
        Ok(Some(secret)) => {
            if let Some(public) = read(&path, 2047)?
                && public.trim_ascii()
                    != secret.public_string().map_err(io::Error::other)?.as_bytes()
            {
                return Err(invalid(
                    &path,
                    "does not match the destination identity.secret",
                ));
            }
            Ok((Some(secret.address().to_string()), true))
        }
        #[cfg(windows)]
        // LocalSystem may grant an unelevated preview access to the public copy only.
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            let public = read(&path, 2047)?
                .and_then(|bytes| String::from_utf8(bytes).ok())
                .and_then(|text| text.parse::<Identity>().ok())
                .filter(|key| !key.has_private_key() && key.validate().unwrap_or(false))
                .ok_or(error)?;
            Ok((Some(public.address().to_string()), false))
        }
        Err(error) => Err(error),
    }
}

fn files(directory: &Path) -> io::Result<Vec<PathBuf>> {
    let metadata = match fs::symlink_metadata(directory) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let home = directory.parent().expect("state directory parent");
    // Windows canonicalization can add a verbatim prefix to both paths.
    if !metadata.is_dir() || !directory.canonicalize()?.starts_with(home.canonicalize()?) {
        return Err(invalid(
            directory,
            "expected a directory within the ZeroTier state root",
        ));
    }
    let mut paths = fs::read_dir(directory)?
        .take(MAX_RECORDS + 1)
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<io::Result<Vec<_>>>()?;
    if paths.len() > MAX_RECORDS {
        return Err(invalid(directory, "too many records"));
    }
    paths.sort_unstable();
    Ok(paths)
}

fn id_from_path(path: &Path, suffix: &str) -> Option<String> {
    let id = path.file_name()?.to_str()?.strip_suffix(suffix)?;
    (id.len() == 16 && id.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| id.to_ascii_lowercase())
}

fn networks(home: &Path) -> io::Result<BTreeMap<String, Option<Vec<u8>>>> {
    let paths = files(&home.join("networks.d"))?;
    let mut networks = BTreeMap::new();
    for path in &paths {
        if let Some(id) = id_from_path(path, ".conf") {
            // Empty files remember membership while asking the controller for a new
            // configuration, including fresh authorization and SSO state.
            if !fs::symlink_metadata(path)?.is_file() {
                return Err(invalid(path, "expected a regular membership file"));
            }
            networks.insert(id, None);
        }
    }
    for path in paths {
        if let Some(id) = id_from_path(&path, ".local.conf")
            && let Some(policy) = networks.get_mut(&id)
        {
            let Some(bytes) = read(&path, MAX_POLICY)? else {
                continue;
            };
            crate::policy::NetworkPolicy::parse(
                std::str::from_utf8(&bytes)
                    .map_err(|_| invalid(&path, "invalid network policy encoding"))?,
            )?;
            if policy.as_ref().is_some_and(|old| *old != bytes) {
                return Err(invalid(&path, "conflicting policies for the same network"));
            }
            *policy = Some(bytes);
        }
    }
    Ok(networks)
}

fn moons(home: &Path) -> io::Result<BTreeMap<String, Vec<u8>>> {
    let mut moons = BTreeMap::new();
    for path in files(&home.join("moons.d"))? {
        if let Some(id) = id_from_path(&path, ".moon") {
            let Some(bytes) = read(&path, MAX_WORLD)? else {
                continue;
            };
            if rusttier::moon_id(&bytes)
                .map(|id| format!("{id:016x}"))
                .ok()
                .as_deref()
                != Some(&id)
            {
                return Err(invalid(&path, "invalid Moon definition or mismatched ID"));
            }
            if moons.get(&id).is_some_and(|old| *old != bytes) {
                return Err(invalid(&path, "conflicting definitions for the same Moon"));
            }
            moons.insert(id, bytes);
        }
    }
    Ok(moons)
}

fn config(home: &Path) -> io::Result<Map<String, Value>> {
    let path = home.join("local.conf");
    let Some(bytes) = read(&path, 4 * 1024 * 1024)?.map(Zeroizing::new) else {
        return Ok(Map::new());
    };
    if bytes.is_empty() {
        return Ok(Map::new());
    }
    serde_json::from_slice(&bytes).map_err(|_| invalid(&path, "invalid local.conf JSON"))
}

fn import_settings(
    source: &Path,
    destination: &Path,
) -> io::Result<(Option<Vec<u8>>, Vec<String>)> {
    let source = config(source)?;
    let mut destination = config(destination)?;
    let parsed = LocalConfig::from_source(destination.clone())?;
    if crate::vault::Vault::configure(parsed.settings.vault.as_ref())?.is_some() {
        return Err(io::Error::other(
            "the destination is configured to use Vault",
        ));
    }
    let Some(settings) = source.get("settings").and_then(Value::as_object) else {
        return Ok((None, Vec::new()));
    };
    let current = destination
        .entry("settings")
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid destination settings")
        })?;
    let mut names = Vec::new();
    for &name in SETTINGS {
        if let Some(value) = settings.get(name)
            && !current.contains_key(name)
        {
            current.insert(name.into(), value.clone());
            names.push(name.into());
        }
    }
    if names.is_empty() {
        return Ok((None, names));
    }
    LocalConfig::from_source(destination.clone())?.underlay(None)?;
    let encoded = serde_json::to_vec_pretty(&destination).map_err(io::Error::other)?;
    Ok((Some(encoded), names))
}
