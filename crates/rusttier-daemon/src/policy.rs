use std::collections::HashMap;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ipnet::IpNet;
use serde::Deserialize;
use tokio::sync::watch;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkPolicy {
    pub managed: bool,
    pub global: bool,
    pub default_route: bool,
    pub dns: bool,
    whitelist: Vec<IpNet>,
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            managed: true,
            global: false,
            default_route: false,
            dns: false,
            whitelist: Vec::new(),
        }
    }
}

#[derive(Default, Deserialize)]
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
        let network = network.trunc();
        if !self.managed
            || (!self.whitelist.is_empty()
                && !self
                    .whitelist
                    .iter()
                    .any(|parent| parent.contains(&network)))
        {
            return false;
        }
        if network.prefix_len() == 0 {
            return self.default_route;
        }
        match network.addr() {
            IpAddr::V4(addr) => {
                let range_contains = |base, bits| {
                    network.prefix_len() >= bits
                        && (u32::from(addr) >> (32 - bits))
                            == (u32::from(Ipv4Addr::from(base)) >> (32 - bits))
                };
                if addr.octets()[0] == 0
                    || addr.is_loopback()
                    || addr.is_link_local()
                    || addr.is_multicast()
                    || addr.octets()[0] == 255
                {
                    return false;
                }
                self.global
                    || [
                        ([10, 0, 0, 0], 8),
                        ([100, 64, 0, 0], 10),
                        ([172, 16, 0, 0], 12),
                        ([192, 0, 2, 0], 24),
                        ([192, 168, 0, 0], 16),
                        ([198, 18, 0, 0], 15),
                        ([198, 51, 100, 0], 24),
                        ([203, 0, 113, 0], 24),
                    ]
                    .into_iter()
                    .any(|(base, bits)| range_contains(base, bits))
                    || (network.prefix_len() >= 8
                        && matches!(addr.octets()[0], 6 | 11 | 21 | 22 | 25 | 26 | 28..=30 | 51 | 55 | 56 | 240..=254))
            }
            IpAddr::V6(addr) => {
                if addr.is_unspecified()
                    || addr.is_loopback()
                    || addr.is_unicast_link_local()
                    || addr.is_multicast()
                    || addr.to_ipv4_mapped().is_some_and(|addr| addr.is_loopback())
                {
                    return false;
                }
                self.global || (addr.is_unique_local() && network.prefix_len() >= 7)
            }
        }
    }

    fn parse(contents: &str) -> io::Result<Self> {
        let mut policy = Self::default();
        for (key, value) in contents.lines().filter_map(|line| line.split_once('=')) {
            let value = value.trim();
            let boolean = || match value.to_ascii_lowercase().as_str() {
                "1" | "true" | "t" => Some(true),
                "0" | "false" | "f" => Some(false),
                _ => None,
            };
            match key.trim() {
                "allowManaged" if value.is_empty() => {}
                "allowManaged" if boolean().is_some() => policy.managed = boolean().unwrap(),
                "allowManaged" => {
                    policy.whitelist = value
                        .split(',')
                        .map(|cidr| cidr.trim().parse())
                        .collect::<Result<_, _>>()
                        .map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "invalid allowManaged CIDR list",
                            )
                        })?;
                    policy.managed = true;
                }
                "allowGlobal" => policy.global = boolean().unwrap_or(false),
                "allowDefault" => policy.default_route = boolean().unwrap_or(false),
                "allowDNS" => policy.dns = boolean().unwrap_or(false),
                _ => {}
            }
        }
        Ok(policy)
    }

    fn serialize(&self) -> String {
        let managed = if self.managed && !self.whitelist.is_empty() {
            self.whitelist
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        } else {
            u8::from(self.managed).to_string()
        };
        format!(
            "allowManaged={managed}\nallowGlobal={}\nallowDefault={}\nallowDNS={}\n",
            u8::from(self.global),
            u8::from(self.default_route),
            u8::from(self.dns)
        )
    }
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
                        && entry.file_type()?.is_file()
                        && let Ok(id) = u64::from_str_radix(stem, 16)
                    {
                        let contents = fs::read_to_string(entry.path())?;
                        policies.insert(id, NetworkPolicy::parse(&contents)?);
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
        let current = self.get(network);
        let mut next = current.clone();
        if let Some(managed) = update.allow_managed {
            next.managed = managed;
            next.whitelist.clear();
        }
        next.global = update.allow_global.unwrap_or(current.global);
        next.default_route = update.allow_default.unwrap_or(current.default_route);
        next.dns = update.allow_dns.unwrap_or(current.dns);
        if next != current {
            fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(self.directory.as_ref())?;
            super::write_private(&self.path(network), next.serialize().as_bytes())?;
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
        assert!(!allows(&unrestricted, "10.12.34.56/7"));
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
        reopened.remove(id).unwrap();
        assert_eq!(
            NetworkPolicies::open(temp.path()).unwrap().get(id),
            unrestricted
        );
    }
}
