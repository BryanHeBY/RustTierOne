//! Persist per-network client settings and publish updates to TAP consumers.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use ipnet::IpNet;
#[cfg(any(target_os = "linux", test))]
use rusttier::{AddressScope, address_scope};
use rusttier::{StateDirectoryWatch, is_state_alias};
use serde_json::Value;
use tokio::sync::watch;

use crate::credentials::{FileVersion, ensure_state_subdirectory, read_config};

const MAX_POLICY_BYTES: usize = 256 * 1024;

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

pub(crate) struct PolicyFlags {
    pub managed: bool,
    pub global: bool,
    pub default_route: bool,
    pub dns: bool,
}

#[derive(Default, PartialEq)]
pub struct PolicyUpdate {
    allow_managed: Option<bool>,
    allow_global: Option<bool>,
    allow_default: Option<bool>,
    allow_dns: Option<bool>,
}

impl PolicyUpdate {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    pub fn from_body(body: &[u8]) -> Self {
        // ZeroTier accepts a network join regardless of the request body.
        // Only recognized JSON booleans update the saved local policy.
        let values: Value = serde_json::from_slice(body).unwrap_or_default();
        let flag = |name| values.get(name).and_then(Value::as_bool);
        Self {
            allow_managed: flag("allowManaged"),
            allow_global: flag("allowGlobal"),
            allow_default: flag("allowDefault"),
            allow_dns: flag("allowDNS"),
        }
    }
}

impl NetworkPolicy {
    fn flags(&self) -> PolicyFlags {
        PolicyFlags {
            managed: self.managed,
            global: self.global,
            default_route: self.default_route,
            dns: self.dns,
        }
    }

    #[cfg(any(windows, target_os = "macos"))]
    pub(crate) fn allowed_prefixes(&self) -> &[IpNet] {
        &self.whitelist
    }

    #[cfg(any(target_os = "linux", test))]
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

    pub(crate) fn parse(contents: &str) -> io::Result<Self> {
        let mut policy = Self::default();
        let mut saved_whitelist = Vec::new();
        for (key, value) in contents.lines().filter_map(|line| line.split_once('=')) {
            let value = value.trim();
            let enabled = matches!(value.as_bytes().first(), Some(b'1' | b't' | b'T'));
            match key.trim() {
                "allowManaged" if value.is_empty() => {}
                // ZeroTier One uses the first byte for legacy values up to five bytes.
                "allowManaged" if value.len() <= 5 && !value.contains('/') => {
                    policy.managed = enabled
                }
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
        let mut whitelist = self
            .whitelist
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        // The stock reader interprets values up to five bytes as booleans.
        // Write a single short IPv6 prefix (for example ::/0) in full form.
        if whitelist.len() <= 5
            && let [IpNet::V6(prefix)] = self.whitelist.as_slice()
        {
            let address = prefix
                .addr()
                .segments()
                .map(|segment| format!("{segment:x}"))
                .join(":");
            whitelist = format!("{address}/{}", prefix.prefix_len());
        }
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
    let bytes = read_config(path, MAX_POLICY_BYTES as u64)?;
    let contents = std::str::from_utf8(&bytes)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    NetworkPolicy::parse(contents)
}

fn load_policy_or_disable(path: &Path, id: u64) -> NetworkPolicy {
    match read_policy(path) {
        Ok(policy) => policy,
        Err(error) if error.kind() == io::ErrorKind::NotFound => NetworkPolicy::default(),
        Err(error) => {
            eprintln!(
                "rusttier-one disabled managed settings for {id:016x}: {}: {error}",
                path.display()
            );
            NetworkPolicy {
                managed: false,
                load_failed: true,
                ..NetworkPolicy::default()
            }
        }
    }
}

fn parse_whitelist(value: &str) -> io::Result<Vec<IpNet>> {
    value
        .split(',')
        .map(|cidr| cidr.trim().parse())
        .collect::<Result<_, _>>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid allowManaged CIDR list"))
}

fn policy_path(directory: &Path, id: u64) -> PathBuf {
    directory.join(format!("{id:016x}.local.conf"))
}

fn saved_policy_paths(directory: &Path) -> io::Result<HashMap<u64, Vec<PathBuf>>> {
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(HashMap::new()),
        Err(error) => return Err(error),
    };
    let mut by_network = HashMap::<u64, Vec<PathBuf>>::new();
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
            by_network.entry(id).or_default().push(entry.path());
        }
    }
    for (&id, paths) in &mut by_network {
        let canonical = policy_path(directory, id);
        paths.sort_unstable_by(|a, b| (a != &canonical, a).cmp(&(b != &canonical, b)));
    }
    Ok(by_network)
}

fn remove_policy_files(
    directory: &Path,
    paths: impl IntoIterator<Item = PathBuf>,
    keep: Option<&Path>,
) -> io::Result<()> {
    let mut removed = false;
    for path in paths {
        // Both names can address the replacement on a case-insensitive filesystem.
        if let Some(keep) = keep
            && rusttier::state_files::same_record(keep, &path)?
        {
            continue;
        }
        match fs::remove_file(path) {
            Ok(()) => removed = true,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    if removed {
        rusttier::state_files::sync_directory(directory)?;
    }
    Ok(())
}

#[derive(Clone)]
pub struct NetworkPolicies {
    directory: Arc<PathBuf>,
    files: Arc<Mutex<PolicyFiles>>,
    policies: Arc<Mutex<HashMap<u64, watch::Sender<NetworkPolicy>>>>,
}

pub struct PolicySubscription {
    policies: NetworkPolicies,
    network: u64,
    receiver: Option<watch::Receiver<NetworkPolicy>>,
}

impl PolicySubscription {
    pub fn borrow_and_update(&mut self) -> watch::Ref<'_, NetworkPolicy> {
        self.receiver.as_mut().unwrap().borrow_and_update()
    }

    pub async fn changed(&mut self) -> Result<(), watch::error::RecvError> {
        self.receiver.as_mut().unwrap().changed().await
    }

    #[cfg(test)]
    fn has_changed(&self) -> bool {
        self.receiver.as_ref().unwrap().has_changed().unwrap()
    }
}

impl Drop for PolicySubscription {
    fn drop(&mut self) {
        let mut policies = self.policies.policies.lock().unwrap();
        // Serialize dropping the receiver with a new subscription or another drop.
        drop(self.receiver.take());
        if policies.get(&self.network).is_some_and(|sender| {
            sender.receiver_count() == 0 && *sender.borrow() == NetworkPolicy::default()
        }) {
            policies.remove(&self.network);
        }
    }
}

struct PolicyFiles {
    version: Option<FileVersion>,
    paths: HashMap<u64, Vec<PathBuf>>,
    watch: Option<StateDirectoryWatch>,
}

impl NetworkPolicies {
    pub fn open(state: &Path) -> io::Result<Self> {
        let directory = state.join("networks.d");
        let mut policies = HashMap::new();
        let version = FileVersion::read(&directory)?;
        let watch = StateDirectoryWatch::new(&directory).ok();
        let paths = saved_policy_paths(&directory)?;
        for (&id, paths) in &paths {
            let policy = load_policy_or_disable(&paths[0], id);
            if policy != NetworkPolicy::default() {
                policies.insert(id, watch::Sender::new(policy));
            }
        }
        let paths = aliases_only(&directory, paths);
        Ok(Self {
            directory: Arc::new(directory),
            files: Arc::new(Mutex::new(PolicyFiles {
                version,
                paths,
                watch,
            })),
            policies: Arc::new(Mutex::new(policies)),
        })
    }

    fn files_for(&self, network: u64, refresh: bool) -> io::Result<Vec<PathBuf>> {
        let mut files = self.files.lock().unwrap();
        let version = FileVersion::read(&self.directory)?;
        let changed = if let Some(watch) = &mut files.watch {
            !watch.watches(&self.directory)
                || watch
                    .changed(|name| is_state_alias(name, b".local.conf"))
                    .unwrap_or(true)
        } else {
            files.version != version
        };
        if refresh || changed {
            files.watch = StateDirectoryWatch::new(&self.directory).ok();
            files.paths = aliases_only(&self.directory, saved_policy_paths(&self.directory)?);
            files.version = version;
        }
        Ok(files.paths.get(&network).cloned().unwrap_or_default())
    }

    #[cfg(test)]
    fn get(&self, network: u64) -> NetworkPolicy {
        self.policies
            .lock()
            .unwrap()
            .get(&network)
            .map(|sender| sender.borrow().clone())
            .unwrap_or_default()
    }

    pub fn flags(&self, network: u64) -> PolicyFlags {
        self.policies
            .lock()
            .unwrap()
            .get(&network)
            .map(|sender| sender.borrow().flags())
            .unwrap_or_else(|| NetworkPolicy::default().flags())
    }

    // The management API serializes this read with updates and leave for the
    // same network. Publish before joining so the first TAP uses these values.
    pub fn load_for_join(&self, network: u64) -> io::Result<()> {
        let canonical = policy_path(&self.directory, network);
        let aliases = self.files_for(network, cfg!(windows))?;
        let path = if FileVersion::read(&canonical)?.is_some() {
            &canonical
        } else {
            aliases.first().unwrap_or(&canonical)
        };
        self.publish(network, load_policy_or_disable(path, network));
        Ok(())
    }

    pub fn subscribe(&self, network: u64) -> PolicySubscription {
        let receiver = self
            .policies
            .lock()
            .unwrap()
            .entry(network)
            .or_default()
            .subscribe();
        PolicySubscription {
            policies: self.clone(),
            network,
            receiver: Some(receiver),
        }
    }

    // The management API serializes network operations, including file writes.
    pub fn update(&self, network: u64, update: PolicyUpdate) -> io::Result<()> {
        if update.is_empty() {
            return Ok(());
        }
        let path = policy_path(&self.directory, network);
        // Windows directory timestamps can lag a visible rename or creation.
        let refresh_aliases = cfg!(windows);
        let files = self.files_for(network, refresh_aliases)?;
        let version = FileVersion::read(&path)?;
        let source = if version.is_some() {
            &path
        } else {
            files.first().unwrap_or(&path)
        };
        let alias_versions = files
            .iter()
            .map(|file| FileVersion::read(file))
            .collect::<io::Result<Vec<_>>>()?;
        let current = match read_policy(source) {
            Ok(policy) => policy,
            Err(error) if error.kind() == io::ErrorKind::NotFound && files.is_empty() => {
                NetworkPolicy::default()
            }
            Err(error) => return Err(error),
        };
        let mut next = current.clone();
        if let Some(managed) = update.allow_managed {
            next.managed = managed;
        }
        next.global = update.allow_global.unwrap_or(current.global);
        next.default_route = update.allow_default.unwrap_or(current.default_route);
        next.dns = update.allow_dns.unwrap_or(current.dns);
        let staging = if next != current || source != &path {
            let contents = next.serialize();
            if contents.len() > MAX_POLICY_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::FileTooLarge,
                    "network policy exceeds the size limit",
                ));
            }
            ensure_state_subdirectory(&self.directory)?;
            Some(crate::credentials::stage_private(
                &path,
                contents.as_bytes(),
            )?)
        } else {
            None
        };
        if staging.is_some() || !files.is_empty() {
            let observed = self.files_for(network, refresh_aliases)?;
            if observed != files
                || FileVersion::read(&path)? != version
                || observed
                    .iter()
                    .map(|file| FileVersion::read(file))
                    .collect::<io::Result<Vec<_>>>()?
                    != alias_versions
            {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "network policy changed during the update",
                ));
            }
        }
        if let Some(staging) = staging {
            staging.persist(&path)?;
            rusttier::state_files::sync_directory(&self.directory)?;
        }
        if !files.is_empty() {
            remove_policy_files(&self.directory, files, Some(&path))?;
        }
        self.publish(network, next);
        Ok(())
    }

    fn publish(&self, network: u64, next: NetworkPolicy) {
        let mut policies = self.policies.lock().unwrap();
        if next == NetworkPolicy::default()
            && policies
                .get(&network)
                .is_none_or(|sender| sender.receiver_count() == 0)
        {
            policies.remove(&network);
        } else {
            policies
                .entry(network)
                .or_default()
                .send_if_modified(|policy| {
                    if *policy == next {
                        return false;
                    }
                    *policy = next;
                    true
                });
        }
    }

    pub fn remove(&self, network: u64) -> io::Result<()> {
        // Remove fallback names before the preferred file.
        remove_policy_files(
            &self.directory,
            self.files_for(network, true)?
                .into_iter()
                .rev()
                .chain([policy_path(&self.directory, network)]),
            None,
        )?;
        let mut policies = self.policies.lock().unwrap();
        if let Some(sender) = policies.get(&network) {
            if sender.receiver_count() == 0 {
                policies.remove(&network);
            } else {
                sender.send_if_modified(|policy| {
                    let default = NetworkPolicy::default();
                    if *policy == default {
                        return false;
                    }
                    *policy = default;
                    true
                });
            }
        }
        Ok(())
    }
}

fn aliases_only(
    directory: &Path,
    mut paths: HashMap<u64, Vec<PathBuf>>,
) -> HashMap<u64, Vec<PathBuf>> {
    paths.retain(|&id, entries| {
        let canonical = policy_path(directory, id);
        entries.retain(|entry| entry != &canonical);
        !entries.is_empty()
    });
    paths
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_ipv6_whitelists_round_trip_through_updates() {
        for value in ["::/0", "::/1", "0:0:0:0:0:0:0:0/0", "::/1,8000::/1"] {
            let home = tempfile::tempdir().unwrap();
            let directory = home.path().join("networks.d");
            fs::create_dir(&directory).unwrap();
            let path = policy_path(&directory, 1);
            fs::write(&path, format!("allowManaged={value}\n")).unwrap();
            let expected = read_policy(&path).unwrap().whitelist;
            for (managed, body) in [
                (true, br#"{"allowDNS":true}"#.as_slice()),
                (false, br#"{"allowManaged":false}"#),
                (true, br#"{"allowManaged":true}"#),
            ] {
                let policies = NetworkPolicies::open(home.path()).unwrap();
                policies.update(1, PolicyUpdate::from_body(body)).unwrap();
                let saved = fs::read_to_string(&path).unwrap();
                let managed_value = saved.lines().next().unwrap().split_once('=').unwrap().1;
                assert!(!managed || managed_value.len() > 5);
                let restored = NetworkPolicies::open(home.path()).unwrap().get(1);
                assert_eq!(restored.whitelist, expected);
                assert_eq!(restored.managed, managed);
                assert!(restored.dns);
            }
        }
    }

    #[test]
    fn first_join_uses_files_added_after_startup() {
        let home = tempfile::tempdir().unwrap();
        let directory = home.path().join("networks.d");
        fs::create_dir(&directory).unwrap();
        let policies = NetworkPolicies::open(home.path()).unwrap();
        let id = 0x0123456789abcdef;
        let alternate = directory.join("0123456789ABCDEF.local.conf");
        fs::write(&alternate, "allowDNS=1\n").unwrap();
        policies.load_for_join(id).unwrap();
        assert!(policies.subscribe(id).borrow_and_update().dns);
        assert!(policies.flags(id).dns);
        policies
            .update(id, PolicyUpdate::from_body(br#"{"allowDNS":false}"#))
            .unwrap();
        assert!(!policies.flags(id).dns);
        policies.remove(id).unwrap();
        policies.load_for_join(id).unwrap();
        assert!(policies.flags(id).managed && !policies.flags(id).dns);
    }

    #[test]
    fn notices_an_alternate_added_after_indexing_an_existing_directory() {
        let home = tempfile::tempdir().unwrap();
        let directory = home.path().join("networks.d");
        fs::create_dir(&directory).unwrap();
        let policies = NetworkPolicies::open(home.path()).unwrap();
        let id = 0x0123456789abcdef;
        let alternate = directory.join("0123456789ABCDEF.local.conf");
        fs::write(&alternate, "allowDNS=1\n").unwrap();
        policies
            .update(
                id,
                PolicyUpdate {
                    allow_global: Some(true),
                    ..PolicyUpdate::default()
                },
            )
            .unwrap();
        let saved = read_policy(&policy_path(&directory, id)).unwrap();
        assert!(saved.global && saved.dns);
    }

    #[test]
    fn policy_updates_merge_on_disk_edits_after_open() {
        let home = tempfile::tempdir().unwrap();
        let directory = home.path().join("networks.d");
        fs::create_dir(&directory).unwrap();
        let path = policy_path(&directory, 1);
        fs::write(&path, "allowDNS=0\n").unwrap();
        let policies = NetworkPolicies::open(home.path()).unwrap();
        let mut update = policies.subscribe(1);
        fs::write(&path, "allowDNS=1\n").unwrap();
        policies
            .update(
                1,
                PolicyUpdate {
                    allow_global: Some(true),
                    ..PolicyUpdate::default()
                },
            )
            .unwrap();
        assert!(update.has_changed());
        assert!(update.borrow_and_update().dns);
        assert!(read_policy(&path).unwrap().global);
        assert!(read_policy(&path).unwrap().dns);
    }

    #[test]
    fn changing_one_network_only_notifies_its_subscribers() {
        let home = tempfile::tempdir().unwrap();
        let policies = NetworkPolicies::open(home.path()).unwrap();
        let mut changed = policies.subscribe(1);
        let unchanged = policies.subscribe(2);
        policies
            .update(
                1,
                PolicyUpdate {
                    allow_dns: Some(true),
                    ..PolicyUpdate::default()
                },
            )
            .unwrap();
        assert!(changed.has_changed());
        assert!(changed.borrow_and_update().dns);
        assert!(!unchanged.has_changed());
        policies.remove(1).unwrap();
        assert!(changed.has_changed());
        assert!(!changed.borrow_and_update().dns);
        assert!(!unchanged.has_changed());
    }

    #[test]
    fn retires_only_the_last_subscription_to_a_default_policy() {
        let home = tempfile::tempdir().unwrap();
        let policies = NetworkPolicies::open(home.path()).unwrap();
        let subscriptions: Vec<_> = (0..512).map(|id| policies.subscribe(id)).collect();
        let second = policies.subscribe(1);
        drop(second);
        assert_eq!(policies.policies.lock().unwrap().len(), 512);
        policies
            .update(2, PolicyUpdate::from_body(br#"{"allowDNS":true}"#))
            .unwrap();
        drop(subscriptions);
        assert_eq!(policies.policies.lock().unwrap().len(), 1);
        assert!(policies.get(2).dns);
        assert!(policies.subscribe(2).borrow_and_update().dns);
        policies.remove(2).unwrap();
        assert!(policies.policies.lock().unwrap().is_empty());
        assert_eq!(
            *policies.subscribe(1).borrow_and_update(),
            NetworkPolicy::default()
        );
    }

    #[test]
    fn only_publishes_policies_that_fit_the_reader_limit() {
        for desired in (MAX_POLICY_BYTES - 1)..=(MAX_POLICY_BYTES + 1) {
            for managed in [true, false] {
                let home = tempfile::tempdir().unwrap();
                let directory = home.path().join("networks.d");
                fs::create_dir(&directory).unwrap();
                let id = 0x0123456789abcdef;
                let canonical = policy_path(&directory, id);
                let source = if managed {
                    canonical.clone()
                } else {
                    directory.join("0123456789ABCDEF.local.conf")
                };
                let mut expected = NetworkPolicy {
                    managed,
                    dns: true,
                    ..NetworkPolicy::default()
                };
                let base = expected.serialize().len();
                let base = if managed {
                    base - "1,".len()
                } else {
                    base + "allowManagedWhitelist=".len()
                };
                let count = (desired - base).div_ceil(19);
                let shortened = base + count * 19 - desired;
                for index in 0..count {
                    let first = if index < shortened { 10 } else { 100 };
                    let second = 100 + index / 10_000;
                    let third = 100 + (index / 100) % 100;
                    let fourth = 100 + index % 100;
                    expected.whitelist.push(
                        format!("{first}.{second}.{third}.{fourth}/32")
                            .parse()
                            .unwrap(),
                    );
                }
                let serialized = expected.serialize();
                assert_eq!(serialized.len(), desired);
                let original = serialized.replace("allowDNS=1\n", "");
                fs::write(&source, &original).unwrap();
                let policies = NetworkPolicies::open(home.path()).unwrap();
                let result = policies.update(id, PolicyUpdate::from_body(br#"{"allowDNS":true}"#));
                if desired <= MAX_POLICY_BYTES {
                    result.unwrap();
                    assert_eq!(
                        NetworkPolicies::open(home.path()).unwrap().get(id),
                        expected
                    );
                    assert_eq!(fs::read_to_string(canonical).unwrap(), serialized);
                } else {
                    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::FileTooLarge);
                    assert!(!policies.get(id).dns);
                    assert_eq!(fs::read_to_string(source).unwrap(), original);
                }
            }
        }
    }

    #[test]
    fn policy_updates_and_leave_retire_alternate_filenames() {
        let home = tempfile::tempdir().unwrap();
        let directory = home.path().join("networks.d");
        fs::create_dir(&directory).unwrap();
        let id = 0x0123456789abcdef;
        let canonical = directory.join("0123456789abcdef.local.conf");
        let uppercase = directory.join("0123456789ABCDEF.local.conf");
        let mixed = directory.join("0123456789ABcdef.local.conf");
        let backup = directory.join("0123456789ABCDEF.local.conf.bak");
        fs::write(&uppercase, "allowManaged=10.0.0.0/8\n").unwrap();
        fs::write(&backup, "original backup").unwrap();
        let distinct_names = !canonical.exists();
        let policies = NetworkPolicies::open(home.path()).unwrap();
        assert!(!policies.get(id).allows("192.168.0.0/16".parse().unwrap()));

        policies
            .update(
                id,
                PolicyUpdate {
                    allow_dns: Some(true),
                    ..PolicyUpdate::default()
                },
            )
            .unwrap();
        assert!(canonical.is_file());
        if distinct_names {
            assert!(!uppercase.exists());
            fs::write(&mixed, "allowManaged=0\n").unwrap();
        }
        let reopened = NetworkPolicies::open(home.path()).unwrap();
        let loaded = reopened.get(id);
        assert!(loaded.dns);
        assert!(loaded.allows("10.12.34.56/32".parse().unwrap()));

        reopened.remove(id).unwrap();
        assert!(!canonical.exists() && !uppercase.exists() && !mixed.exists());
        assert_eq!(
            NetworkPolicies::open(home.path()).unwrap().get(id),
            NetworkPolicy::default()
        );
        assert_eq!(fs::read_to_string(backup).unwrap(), "original backup");
    }

    #[test]
    fn update_recovers_a_repaired_alternate_policy() {
        let home = tempfile::tempdir().unwrap();
        let directory = home.path().join("networks.d");
        fs::create_dir(&directory).unwrap();
        let id = 0x0123456789abcdef;
        let canonical = directory.join("0123456789abcdef.local.conf");
        let alternate = directory.join("0123456789ABCDEF.local.conf");
        fs::write(&alternate, "allowManaged=10.0.0.0/99\n").unwrap();
        let distinct_names = !canonical.exists();
        let policies = NetworkPolicies::open(home.path()).unwrap();
        assert!(policies.get(id).load_failed);
        fs::write(&alternate, "allowManaged=10.0.0.0/8\n").unwrap();
        policies
            .update(
                id,
                PolicyUpdate {
                    allow_managed: Some(true),
                    ..PolicyUpdate::default()
                },
            )
            .unwrap();
        let reopened = NetworkPolicies::open(home.path()).unwrap();
        let loaded = reopened.get(id);
        assert!(loaded.allows("10.12.34.56/32".parse().unwrap()));
        assert!(!loaded.allows("192.168.0.0/16".parse().unwrap()));
        assert!(canonical.is_file());
        if distinct_names {
            assert!(!alternate.exists());
        }
    }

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
