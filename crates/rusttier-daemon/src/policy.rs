use std::collections::HashMap;
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ipnet::IpNet;
use rusttier::{AddressScope, address_scope};
use serde::Deserialize;
use tokio::sync::watch;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkPolicy {
    pub managed: bool,
    pub global: bool,
    pub default_route: bool,
    pub dns: bool,
    whitelist: Vec<IpNet>,
    load_failed: bool,
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            managed: true,
            global: false,
            default_route: false,
            dns: false,
            whitelist: Vec::new(),
            load_failed: false,
        }
    }
}

#[derive(Default, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyUpdate {
    allow_managed: Option<bool>,
    allow_global: Option<bool>,
    allow_default: Option<bool>,
    #[serde(rename = "allowDNS")]
    allow_dns: Option<bool>,
}

impl NetworkPolicy {
    pub fn allows(&self, network: IpNet) -> bool {
        if !self.managed
            || (!self.whitelist.is_empty()
                && !self
                    .whitelist
                    .iter()
                    .any(|parent| parent.contains(&network)))
        {
            return false;
        }
        if network.prefix_len() == 0 && network.addr().is_unspecified() {
            return self.default_route;
        }
        match address_scope(network.addr()) {
            AddressScope::None
            | AddressScope::Loopback
            | AddressScope::LinkLocal
            | AddressScope::Multicast => false,
            AddressScope::Global => self.global,
            AddressScope::Private | AddressScope::PseudoPrivate | AddressScope::Shared => true,
        }
    }

    fn parse(contents: &str) -> io::Result<Self> {
        let mut policy = Self::default();
        let mut saved_whitelist = Vec::new();
        for (key, value) in contents.lines().filter_map(|line| line.split_once('=')) {
            let value = value.trim();
            let enabled = matches!(value.as_bytes().first(), Some(b'1' | b't' | b'T'));
            match key.trim() {
                "allowManaged" if value.is_empty() => {}
                // ZeroTier One uses the first byte for legacy values up to five bytes.
                "allowManaged" if value.len() <= 5 => policy.managed = enabled,
                "allowManaged" => {
                    policy.whitelist = parse_whitelist(value)?;
                    policy.managed = true;
                }
                "allowManagedWhitelist" if !value.is_empty() => {
                    saved_whitelist = parse_whitelist(value)?;
                }
                "allowGlobal" => policy.global = enabled,
                "allowDefault" => policy.default_route = enabled,
                "allowDNS" => policy.dns = enabled,
                _ => {}
            }
        }
        if policy.whitelist.is_empty() {
            policy.whitelist = saved_whitelist;
        }
        Ok(policy)
    }

    fn serialize(&self) -> String {
        let whitelist = self
            .whitelist
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let managed = match (self.managed, whitelist.is_empty()) {
            (true, false) => whitelist.as_str(),
            (true, true) => "1",
            (false, _) => "0",
        };
        let mut config = format!(
            "allowManaged={managed}\nallowGlobal={}\nallowDefault={}\nallowDNS={}\n",
            u8::from(self.global),
            u8::from(self.default_route),
            u8::from(self.dns)
        );
        // A stock daemon can still read the enable flag and the enabled CIDR list.
        if !self.managed && !whitelist.is_empty() {
            config.push_str("allowManagedWhitelist=");
            config.push_str(&whitelist);
            config.push('\n');
        }
        config
    }
}

fn read_policy(path: &Path) -> io::Result<NetworkPolicy> {
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "network policy must be a regular file",
        ));
    }
    let mut contents = String::new();
    file.read_to_string(&mut contents)?;
    NetworkPolicy::parse(&contents)
}

fn parse_whitelist(value: &str) -> io::Result<Vec<IpNet>> {
    value
        .split(',')
        .map(|cidr| cidr.trim().parse())
        .collect::<Result<_, _>>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid allowManaged CIDR list"))
}

#[derive(Clone)]
pub struct NetworkPolicies {
    directory: Arc<PathBuf>,
    policies: Arc<watch::Sender<HashMap<u64, NetworkPolicy>>>,
}

impl NetworkPolicies {
    pub fn open(state: &Path) -> io::Result<Self> {
        let directory = state.join("networks.d");
        let mut policies = HashMap::new();
        match fs::read_dir(&directory) {
            Ok(entries) => {
                for entry in entries {
                    let entry = entry?;
                    let filename = entry.file_name();
                    if let Some(stem) = filename
                        .to_str()
                        .and_then(|name| name.strip_suffix(".local.conf"))
                        && stem.len() == 16
                        && stem.bytes().all(|byte| byte.is_ascii_hexdigit())
                        && let Ok(id) = u64::from_str_radix(stem, 16)
                    {
                        let path = entry.path();
                        let policy = read_policy(&path).unwrap_or_else(|error| {
                            eprintln!(
                                "rusttierd disabled managed settings for {id:016x}: {}: {error}",
                                path.display()
                            );
                            NetworkPolicy {
                                managed: false,
                                load_failed: true,
                                ..NetworkPolicy::default()
                            }
                        });
                        policies.insert(id, policy);
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        Ok(Self {
            directory: Arc::new(directory),
            policies: Arc::new(watch::Sender::new(policies)),
        })
    }

    pub fn get(&self, network: u64) -> NetworkPolicy {
        self.policies
            .borrow()
            .get(&network)
            .cloned()
            .unwrap_or_default()
    }

    pub fn subscribe(&self) -> watch::Receiver<HashMap<u64, NetworkPolicy>> {
        self.policies.subscribe()
    }

    // The management API serializes network operations, including file writes.
    pub fn update(&self, network: u64, update: PolicyUpdate) -> io::Result<()> {
        if update == PolicyUpdate::default() {
            return Ok(());
        }
        let previous = self.get(network);
        let path = self.path(network);
        let current = if previous.load_failed {
            read_policy(&path)?
        } else {
            previous.clone()
        };
        let mut next = current.clone();
        if let Some(managed) = update.allow_managed {
            next.managed = managed;
        }
        next.global = update.allow_global.unwrap_or(current.global);
        next.default_route = update.allow_default.unwrap_or(current.default_route);
        next.dns = update.allow_dns.unwrap_or(current.dns);
        if next != current {
            fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(self.directory.as_ref())?;
            super::write_private(&path, next.serialize().as_bytes())?;
        }
        if next != previous {
            self.policies.send_modify(|policies| {
                policies.insert(network, next);
            });
        }
        Ok(())
    }

    pub fn remove(&self, network: u64) -> io::Result<()> {
        match fs::remove_file(self.path(network)) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        self.policies
            .send_if_modified(|policies| policies.remove(&network).is_some());
        Ok(())
    }

    fn path(&self, network: u64) -> PathBuf {
        self.directory.join(format!("{network:016x}.local.conf"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_gates_prefixes_and_persists_existing_allowlist() {
        let unrestricted = NetworkPolicy::default();
        let allows = |policy: &NetworkPolicy, cidr: &str| policy.allows(cidr.parse().unwrap());
        assert!(allows(&unrestricted, "10.12.34.56/8"));
        assert!(allows(&unrestricted, "10.12.34.56/7"));
        assert!(allows(&unrestricted, "240.0.0.0/4"));
        assert!(allows(&unrestricted, "100.64.1.1/24"));
        assert!(allows(&unrestricted, "fd12::12:3456/64"));
        assert!(!allows(&unrestricted, "2001:4860::1/64"));
        assert!(!allows(&unrestricted, "127.0.0.1/32"));

        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("networks.d");
        fs::create_dir(&path).unwrap();
        fs::write(
            path.join("0123456789abcdef.local.conf"),
            "allowManaged=10.0.0.0/8,fd12::/16\n",
        )
        .unwrap();
        let id = 0x0123456789abcdef;
        let policies = NetworkPolicies::open(temp.path()).unwrap();
        let policy = policies.get(id);
        assert!(allows(&policy, "10.0.0.0/9"));
        assert!(!allows(&policy, "192.168.50.0/24"));
        assert!(!allows(&policy, "10.12.34.56/7"));
        assert!(allows(&policy, "fd12::/24"));

        policies
            .update(
                id,
                PolicyUpdate {
                    allow_dns: Some(true),
                    ..Default::default()
                },
            )
            .unwrap();
        let reopened = NetworkPolicies::open(temp.path()).unwrap();
        assert!(reopened.get(id).dns);
        assert!(!allows(&reopened.get(id), "fd34::/16"));

        let set_managed = |policies: &NetworkPolicies, managed| {
            policies
                .update(
                    id,
                    PolicyUpdate {
                        allow_managed: Some(managed),
                        ..Default::default()
                    },
                )
                .unwrap();
        };
        set_managed(&reopened, false);
        let disabled = NetworkPolicies::open(temp.path()).unwrap();
        assert!(!allows(&disabled.get(id), "10.0.0.0/9"));
        assert!(!disabled.get(id).managed);
        set_managed(&disabled, true);
        let enabled = NetworkPolicies::open(temp.path()).unwrap();
        assert!(allows(&enabled.get(id), "10.0.0.0/9"));
        assert!(!allows(&enabled.get(id), "192.168.50.0/24"));
        assert!(enabled.get(id).dns);
        enabled.remove(id).unwrap();
        assert_eq!(
            NetworkPolicies::open(temp.path()).unwrap().get(id),
            unrestricted
        );
    }
}
