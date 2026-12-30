//! Resolve Android package policies into merged or complemented Linux UID ranges
//! and keep daemon-owned policy rules synchronized with `/data/system/packages.list`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rusttier_management_client::per_app_routing::{
    PerAppRoutingActive, PerAppRoutingConfig, PerAppRoutingMode, PerAppRoutingStatus,
    PerAppUidRange,
};
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;

use crate::credentials::FileVersion;
use crate::routes::{ManagedRulePriority, ManagedTable, PolicyRuleTarget, PolicyRules};

/// Highest valid Linux UID accepted by `FRA_UID_RANGE` (`INVALID_UID` is `u32::MAX`).
pub const MAX_VALID_UID: u32 = u32::MAX - 1;

/// Android multi-user UID stride (`uid = user_id * 100_000 + app_id`).
pub const ANDROID_PER_USER_RANGE: u32 = 100_000;

const MAX_PACKAGES_LIST_BYTES: u64 = 8 * 1024 * 1024;

/// Locations of Android's package catalog and multi-user profile directories.
#[derive(Clone, Debug)]
pub struct PackageCatalogPaths {
    pub packages_list: PathBuf,
    pub users_dir: PathBuf,
}

impl Default for PackageCatalogPaths {
    fn default() -> Self {
        Self {
            packages_list: PathBuf::from("/data/system/packages.list"),
            users_dir: PathBuf::from("/data/user"),
        }
    }
}

/// Result of translating a package-based routing policy into kernel `uidrange` rules.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedPolicy {
    pub target: PolicyRuleTarget,
    pub resolved_packages: usize,
    pub unresolved_packages: Vec<String>,
    pub shared_uid_packages: Vec<String>,
    pub uid_ranges: Vec<PerAppUidRange>,
}

/// Sort, deduplicate, drop invalid UIDs, and coalesce adjacent UIDs into inclusive ranges.
pub fn merge_uids(uids: impl IntoIterator<Item = u32>) -> Vec<PerAppUidRange> {
    let mut sorted: Vec<u32> = uids
        .into_iter()
        .filter(|uid| *uid <= MAX_VALID_UID)
        .collect();
    sorted.sort_unstable();
    sorted.dedup();
    let mut ranges: Vec<PerAppUidRange> = Vec::new();
    for uid in sorted {
        if let Some(last) = ranges.last_mut()
            && last.end < MAX_VALID_UID
            && uid == last.end + 1
        {
            last.end = uid;
        } else {
            ranges.push(PerAppUidRange {
                start: uid,
                end: uid,
            });
        }
    }
    ranges
}

/// Return the sorted positive complement of `excluded` within `[0, MAX_VALID_UID]`.
pub fn complement_uid_ranges(excluded: &[PerAppUidRange]) -> Vec<PerAppUidRange> {
    let mut cursor: u32 = 0;
    let mut exhausted = false;
    let mut result = Vec::new();
    for range in excluded {
        if exhausted {
            break;
        }
        let start = range.start.min(MAX_VALID_UID);
        let end = range.end.min(MAX_VALID_UID);
        if end < cursor {
            continue;
        }
        if start > cursor {
            result.push(PerAppUidRange {
                start: cursor,
                end: start - 1,
            });
        }
        if end == MAX_VALID_UID {
            exhausted = true;
        } else {
            cursor = end + 1;
        }
    }
    if !exhausted {
        result.push(PerAppUidRange {
            start: cursor,
            end: MAX_VALID_UID,
        });
    }
    result
}

/// Parse Android's `/data/system/packages.list` into package-to-appId and appId-to-packages maps.
pub fn parse_packages_list(content: &str) -> (BTreeMap<String, u32>, BTreeMap<u32, Vec<String>>) {
    let mut by_package = BTreeMap::new();
    let mut by_uid: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    for line in content.lines() {
        let mut fields = line.split_whitespace();
        let (Some(package), Some(raw_uid)) = (fields.next(), fields.next()) else {
            continue;
        };
        if !PerAppRoutingConfig::is_valid_package_name(package) {
            continue;
        }
        let Ok(uid) = raw_uid.parse::<u32>() else {
            continue;
        };
        if uid > MAX_VALID_UID {
            continue;
        }
        if by_package.insert(package.to_owned(), uid).is_none() {
            by_uid.entry(uid).or_default().push(package.to_owned());
        }
    }
    (by_package, by_uid)
}

/// Discover Android user IDs from numeric subdirectories under `users_dir`, always including `0`.
pub fn discover_user_ids(users_dir: &Path) -> Vec<u32> {
    let mut users = BTreeSet::new();
    users.insert(0);
    if let Ok(entries) = fs::read_dir(users_dir) {
        for entry in entries.flatten() {
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if let Ok(user_id) = name.parse::<u32>()
                && entry.file_type().is_ok_and(|ft| ft.is_dir())
            {
                users.insert(user_id);
            }
        }
    }
    users.into_iter().collect()
}

/// Resolve a validated [`PerAppRoutingConfig`] against the local Android package catalog.
pub fn resolve_policy(
    paths: &PackageCatalogPaths,
    config: &PerAppRoutingConfig,
) -> io::Result<ResolvedPolicy> {
    if config.mode == PerAppRoutingMode::All {
        return Ok(ResolvedPolicy {
            target: PolicyRuleTarget::All,
            resolved_packages: 0,
            unresolved_packages: Vec::new(),
            shared_uid_packages: Vec::new(),
            uid_ranges: Vec::new(),
        });
    }
    let bytes = crate::credentials::read_config(&paths.packages_list, MAX_PACKAGES_LIST_BYTES)?;
    let content = std::str::from_utf8(&bytes)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let (by_package, by_uid) = parse_packages_list(content);
    let user_ids = if config.all_users {
        discover_user_ids(&paths.users_dir)
    } else {
        vec![0]
    };

    let mut uids = BTreeSet::new();
    let mut resolved_packages = 0usize;
    let mut unresolved_packages = Vec::new();
    let mut shared_uid_packages = Vec::new();

    for package in &config.packages {
        let Some(&app_id) = by_package.get(package) else {
            unresolved_packages.push(package.clone());
            continue;
        };
        resolved_packages += 1;
        if by_uid.get(&app_id).is_some_and(|owners| owners.len() > 1) {
            shared_uid_packages.push(package.clone());
        }
        if app_id < ANDROID_PER_USER_RANGE {
            for &user_id in &user_ids {
                if let Some(uid) = user_id
                    .checked_mul(ANDROID_PER_USER_RANGE)
                    .and_then(|base| base.checked_add(app_id))
                    .filter(|uid| *uid <= MAX_VALID_UID)
                {
                    uids.insert(uid);
                }
            }
        } else {
            uids.insert(app_id);
        }
    }

    match config.mode {
        PerAppRoutingMode::All => unreachable!(),
        PerAppRoutingMode::Allow => {
            if config.include_root {
                uids.insert(0);
            }
            let uid_ranges = merge_uids(uids);
            let target =
                PolicyRuleTarget::UidRanges(uid_ranges.iter().map(|r| (r.start, r.end)).collect());
            Ok(ResolvedPolicy {
                target,
                resolved_packages,
                unresolved_packages,
                shared_uid_packages,
                uid_ranges,
            })
        }
        PerAppRoutingMode::Exclude => {
            if config.include_root {
                uids.remove(&0);
            }
            let excluded = merge_uids(uids);
            if excluded.is_empty() {
                return Ok(ResolvedPolicy {
                    target: PolicyRuleTarget::All,
                    resolved_packages,
                    unresolved_packages,
                    shared_uid_packages,
                    uid_ranges: Vec::new(),
                });
            }
            let uid_ranges = complement_uid_ranges(&excluded);
            let target =
                PolicyRuleTarget::UidRanges(uid_ranges.iter().map(|r| (r.start, r.end)).collect());
            Ok(ResolvedPolicy {
                target,
                resolved_packages,
                unresolved_packages,
                shared_uid_packages,
                uid_ranges,
            })
        }
    }
}

/// Both package app IDs and the set of Android profiles affect the resulting UID ranges.
#[derive(PartialEq)]
struct CatalogVersion {
    packages: Option<FileVersion>,
    users: Option<FileVersion>,
}

impl CatalogVersion {
    fn read(paths: &PackageCatalogPaths, all_users: bool) -> io::Result<Self> {
        Ok(Self {
            packages: FileVersion::read(&paths.packages_list)?,
            users: if all_users {
                FileVersion::read(&paths.users_dir)?
            } else {
                None
            },
        })
    }
}

struct PolicyControllerState {
    rules: Option<PolicyRules>,
    paths: PackageCatalogPaths,
    current_target: PolicyRuleTarget,
    source_addresses: BTreeSet<IpAddr>,
    forwarding_grants: BTreeSet<crate::subnet_forward::ForwardingGrant>,
    source_sync_dirty: bool,
    forwarding_sync_dirty: bool,
    status: PerAppRoutingStatus,
    catalog_version: Option<CatalogVersion>,
}

/// Synchronizes daemon-owned policy rules with configuration updates, package installs,
/// and live local TAP addresses used for inbound return routing.
#[derive(Clone)]
pub(crate) struct PolicyRuleController {
    inner: Arc<Mutex<PolicyControllerState>>,
}

impl PolicyRuleController {
    pub(crate) async fn install(
        table: ManagedTable,
        priority: ManagedRulePriority,
        initial_config: PerAppRoutingConfig,
        initial_sources: BTreeSet<IpAddr>,
        paths: PackageCatalogPaths,
    ) -> io::Result<Self> {
        let config = initial_config
            .normalized()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let (catalog_version, resolution) = resolve_blocking(paths.clone(), config.clone()).await;
        let (target, active) = match resolution {
            Ok(resolved) => (
                resolved.target,
                PerAppRoutingActive {
                    enforced: true,
                    table: Some(table.raw()),
                    priority: Some(priority.raw()),
                    resolved_packages: resolved.resolved_packages,
                    unresolved_packages: resolved.unresolved_packages,
                    shared_uid_packages: resolved.shared_uid_packages,
                    uid_ranges: resolved.uid_ranges,
                    rule_count: 0,
                    return_route_sources: initial_sources.iter().copied().collect(),
                    last_error: None,
                },
            ),
            Err(error) => {
                // Fail closed at boot when packages.list is temporarily unavailable.
                eprintln!("rusttier-one could not resolve initial per-app routing policy: {error}");
                (
                    PolicyRuleTarget::UidRanges(Vec::new()),
                    PerAppRoutingActive {
                        enforced: true,
                        table: Some(table.raw()),
                        priority: Some(priority.raw()),
                        return_route_sources: initial_sources.iter().copied().collect(),
                        last_error: Some(error.to_string()),
                        ..Default::default()
                    },
                )
            }
        };
        let (rules, rule_count) =
            PolicyRules::install_with_target(table, priority, target.clone(), &initial_sources)
                .await?;
        let mut active = active;
        active.rule_count = rule_count;
        Ok(Self {
            inner: Arc::new(Mutex::new(PolicyControllerState {
                rules: Some(rules),
                paths,
                current_target: target,
                source_addresses: initial_sources,
                forwarding_grants: BTreeSet::new(),
                source_sync_dirty: false,
                forwarding_sync_dirty: false,
                status: PerAppRoutingStatus { config, active },
                catalog_version,
            })),
        })
    }

    pub(crate) async fn status(&self) -> PerAppRoutingStatus {
        self.inner.lock().await.status.clone()
    }

    /// A failed resolution can leave the requested config visible but not enforced.
    pub(crate) async fn apply_if_changed(
        &self,
        config: PerAppRoutingConfig,
    ) -> Result<PerAppRoutingStatus, Box<(io::Error, PerAppRoutingStatus)>> {
        let status = self.status().await;
        if status.config == config && status.active.last_error.is_none() {
            return Ok(status);
        }
        self.apply(config).await
    }

    pub(crate) async fn apply(
        &self,
        config: PerAppRoutingConfig,
    ) -> Result<PerAppRoutingStatus, Box<(io::Error, PerAppRoutingStatus)>> {
        let normalized = match config.normalized() {
            Ok(value) => value,
            Err(message) => {
                let status = self.status().await;
                return Err(Box::new((
                    io::Error::new(io::ErrorKind::InvalidInput, message),
                    status,
                )));
            }
        };
        let mut state = self.inner.lock().await;
        let paths = state.paths.clone();
        let (catalog_version, resolution) = resolve_blocking(paths, normalized.clone()).await;
        let resolved = match resolution {
            Ok(value) => value,
            Err(error) => {
                state.catalog_version = catalog_version;
                state.status.config = normalized;
                state.status.active.last_error = Some(error.to_string());
                return Err(Box::new((error, state.status.clone())));
            }
        };
        let sources = state.source_addresses.clone();
        let forwards = state.forwarding_grants.clone();
        let Some(rules) = state.rules.as_mut() else {
            let error = io::Error::other("policy rule controller is closed");
            return Err(Box::new((error, state.status.clone())));
        };
        let table = rules.table().raw();
        let priority = rules.priority().raw();
        match rules
            .reconcile_all(&resolved.target, &sources, &forwards)
            .await
        {
            Ok(rule_count) => {
                state.catalog_version = catalog_version;
                state.current_target = resolved.target;
                state.source_sync_dirty = false;
                state.forwarding_sync_dirty = false;
                state.status = PerAppRoutingStatus {
                    config: normalized,
                    active: PerAppRoutingActive {
                        enforced: true,
                        table: Some(table),
                        priority: Some(priority),
                        resolved_packages: resolved.resolved_packages,
                        unresolved_packages: resolved.unresolved_packages,
                        shared_uid_packages: resolved.shared_uid_packages,
                        uid_ranges: resolved.uid_ranges,
                        rule_count,
                        return_route_sources: sources.into_iter().collect(),
                        last_error: None,
                    },
                };
                Ok(state.status.clone())
            }
            Err(error) => {
                let count = rules.installed_count();
                state.source_sync_dirty = true;
                state.forwarding_sync_dirty = true;
                state.status.active.rule_count = count;
                state.status.active.last_error = Some(error.to_string());
                Err(Box::new((error, state.status.clone())))
            }
        }
    }

    pub(crate) async fn set_source_addresses(&self, sources: BTreeSet<IpAddr>) -> io::Result<()> {
        let mut state = self.inner.lock().await;
        if state.rules.is_none() {
            return Ok(());
        }
        if !state.source_sync_dirty && state.source_addresses == sources {
            return Ok(());
        }
        let target = state.current_target.clone();
        let forwards = state.forwarding_grants.clone();
        let rules = state.rules.as_mut().unwrap();
        match rules.reconcile_all(&target, &sources, &forwards).await {
            Ok(rule_count) => {
                let was_dirty = state.source_sync_dirty;
                state.source_addresses = sources;
                state.source_sync_dirty = false;
                state.status.active.rule_count = rule_count;
                state.status.active.return_route_sources =
                    state.source_addresses.iter().copied().collect();
                if was_dirty {
                    state.status.active.last_error = None;
                }
                Ok(())
            }
            Err(error) => {
                let count = rules.installed_count();
                state.source_sync_dirty = true;
                state.status.active.rule_count = count;
                state.status.active.last_error = Some(error.to_string());
                Err(error)
            }
        }
    }

    pub(crate) async fn set_forwarding_grants(
        &self,
        grants: BTreeSet<crate::subnet_forward::ForwardingGrant>,
    ) -> io::Result<()> {
        let mut state = self.inner.lock().await;
        if state.rules.is_none()
            || (!state.forwarding_sync_dirty && state.forwarding_grants == grants)
        {
            return Ok(());
        }
        let target = state.current_target.clone();
        let sources = state.source_addresses.clone();
        let rules = state.rules.as_mut().unwrap();
        match rules.reconcile_all(&target, &sources, &grants).await {
            Ok(rule_count) => {
                let was_dirty = state.forwarding_sync_dirty;
                state.forwarding_grants = grants;
                state.forwarding_sync_dirty = false;
                state.status.active.rule_count = rule_count;
                if was_dirty {
                    state.status.active.last_error = None;
                }
                Ok(())
            }
            Err(error) => {
                let count = rules.installed_count();
                state.forwarding_sync_dirty = true;
                state.status.active.rule_count = count;
                state.status.active.last_error = Some(error.to_string());
                Err(error)
            }
        }
    }

    pub(crate) fn spawn_source_sync(
        &self,
        mut rx: watch::Receiver<BTreeSet<IpAddr>>,
    ) -> JoinHandle<()> {
        let controller = self.clone();
        tokio::spawn(async move {
            let mut retry = tokio::time::interval(Duration::from_secs(5));
            retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut dirty;
            let mut last_error: Option<String> = None;
            loop {
                let current = rx.borrow_and_update().clone();
                match controller.set_source_addresses(current).await {
                    Ok(()) => {
                        dirty = false;
                        last_error = None;
                    }
                    Err(error) => {
                        dirty = true;
                        let message = error.to_string();
                        if last_error.as_deref() != Some(message.as_str()) {
                            eprintln!("rusttier-one could not sync return-route rules: {message}");
                            last_error = Some(message);
                        }
                    }
                }
                tokio::select! {
                    changed = rx.changed() => {
                        if changed.is_err() {
                            return;
                        }
                    }
                    _ = retry.tick(), if dirty => {}
                }
            }
        })
    }

    pub(crate) async fn refresh_if_catalog_changed(&self) -> io::Result<()> {
        let (config, paths) = {
            let state = self.inner.lock().await;
            if state.rules.is_none() || state.status.config.mode == PerAppRoutingMode::All {
                return Ok(());
            }
            (state.status.config.clone(), state.paths.clone())
        };
        let current_version =
            tokio::task::spawn_blocking(move || CatalogVersion::read(&paths, config.all_users))
                .await
                .map_err(io::Error::other)??;
        if self.inner.lock().await.catalog_version == Some(current_version) {
            return Ok(());
        }
        self.apply(config)
            .await
            .map(|_| ())
            .map_err(|boxed| boxed.0)
    }

    pub(crate) async fn remove_checked(&self) -> io::Result<()> {
        let rules = {
            let mut state = self.inner.lock().await;
            state.status.active.enforced = false;
            state.status.active.rule_count = 0;
            state.status.active.return_route_sources.clear();
            state.source_addresses.clear();
            state.forwarding_grants.clear();
            state.source_sync_dirty = false;
            state.rules.take()
        };
        if let Some(rules) = rules {
            rules.remove_checked().await?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) async fn remove(&self) {
        self.remove_checked().await.expect("owned policy removed");
    }
}

async fn resolve_blocking(
    paths: PackageCatalogPaths,
    config: PerAppRoutingConfig,
) -> (Option<CatalogVersion>, io::Result<ResolvedPolicy>) {
    let result = tokio::task::spawn_blocking(move || {
        let version = CatalogVersion::read(&paths, config.all_users).ok();
        let resolved = resolve_policy(&paths, &config);
        // A transient read error must remain retryable even if mtime never changes.
        (if resolved.is_ok() { version } else { None }, resolved)
    })
    .await;
    match result {
        Ok(pair) => pair,
        Err(error) => (None, Err(io::Error::other(error))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn catalog_tracks_user_changes_and_only_acknowledges_successful_resolution() {
        let dir = tempfile::tempdir().unwrap();
        let paths = PackageCatalogPaths {
            packages_list: dir.path().join("packages.list"),
            users_dir: dir.path().join("user"),
        };
        let config = PerAppRoutingConfig {
            mode: PerAppRoutingMode::Allow,
            packages: vec!["example.app".into()],
            ..Default::default()
        };
        fs::create_dir(&paths.users_dir).unwrap();
        fs::write(&paths.packages_list, [0xff]).unwrap();
        let (version, result) = resolve_blocking(paths.clone(), config.clone()).await;
        assert!(result.is_err());
        assert!(version.is_none());
        fs::write(&paths.packages_list, "example.app 10010 0 /data/user/0").unwrap();
        let (version, result) = resolve_blocking(paths.clone(), config.clone()).await;
        assert_eq!(result.unwrap().uid_ranges.len(), 1);
        let owner_only = CatalogVersion::read(&paths, false).unwrap();
        fs::create_dir(paths.users_dir.join("10")).unwrap();
        assert!(CatalogVersion::read(&paths, true).unwrap() != version.unwrap());
        assert!(CatalogVersion::read(&paths, false).unwrap() == owner_only);
        let (_, result) = resolve_blocking(paths, config).await;
        assert_eq!(result.unwrap().uid_ranges.len(), 2);
    }

    fn range(start: u32, end: u32) -> PerAppUidRange {
        PerAppUidRange { start, end }
    }

    #[test]
    fn merges_and_complements_uid_ranges_across_boundaries() {
        assert_eq!(
            merge_uids([10202, 10200, 10201, 10201, 10300, u32::MAX]),
            vec![range(10200, 10202), range(10300, 10300)]
        );
        assert_eq!(complement_uid_ranges(&[]), vec![range(0, MAX_VALID_UID)]);
        assert_eq!(
            complement_uid_ranges(&[range(10200, 10200), range(10205, 10206)]),
            vec![
                range(0, 10199),
                range(10201, 10204),
                range(10207, MAX_VALID_UID),
            ]
        );
        assert_eq!(
            complement_uid_ranges(&[range(0, 0), range(MAX_VALID_UID, MAX_VALID_UID)]),
            vec![range(1, MAX_VALID_UID - 1)]
        );
        assert!(complement_uid_ranges(&[range(0, MAX_VALID_UID)]).is_empty());
    }

    #[test]
    fn resolves_packages_for_all_allow_and_exclude_with_multi_user_and_shared_uids() {
        let dir = tempfile::tempdir().unwrap();
        let packages_list = dir.path().join("packages.list");
        let users_dir = dir.path().join("user");
        fs::create_dir_all(users_dir.join("0")).unwrap();
        fs::create_dir_all(users_dir.join("10")).unwrap();
        fs::create_dir_all(users_dir.join("999")).unwrap();
        fs::write(
            &packages_list,
            "\
com.example.alpha 10200 0 /data/user/0/com.example.alpha default
com.example.beta 10201 0 /data/user/0/com.example.beta default
com.android.sys.a 1000 0 /data/user/0/com.android.sys.a platform
com.android.sys.b 1000 0 /data/user/0/com.android.sys.b platform
",
        )
        .unwrap();
        let paths = PackageCatalogPaths {
            packages_list,
            users_dir,
        };

        let all = resolve_policy(&paths, &PerAppRoutingConfig::default()).unwrap();
        assert_eq!(all.target, PolicyRuleTarget::All);
        assert!(all.uid_ranges.is_empty());

        let allow_empty = resolve_policy(
            &paths,
            &PerAppRoutingConfig {
                mode: PerAppRoutingMode::Allow,
                packages: vec!["com.missing.app".into()],
                include_root: false,
                all_users: true,
            },
        )
        .unwrap();
        assert_eq!(allow_empty.target, PolicyRuleTarget::UidRanges(Vec::new()));
        assert_eq!(allow_empty.unresolved_packages, vec!["com.missing.app"]);

        let allow = resolve_policy(
            &paths,
            &PerAppRoutingConfig {
                mode: PerAppRoutingMode::Allow,
                packages: vec![
                    "com.android.sys.a".into(),
                    "com.example.alpha".into(),
                    "com.example.beta".into(),
                    "com.missing.app".into(),
                ],
                include_root: true,
                all_users: true,
            },
        )
        .unwrap();
        assert_eq!(allow.resolved_packages, 3);
        assert_eq!(allow.unresolved_packages, vec!["com.missing.app"]);
        assert_eq!(allow.shared_uid_packages, vec!["com.android.sys.a"]);
        assert_eq!(
            allow.uid_ranges,
            vec![
                range(0, 0),
                range(1000, 1000),
                range(10200, 10201),
                range(1_001_000, 1_001_000),
                range(1_010_200, 1_010_201),
                range(99_901_000, 99_901_000),
                range(99_910_200, 99_910_201),
            ]
        );

        let exclude = resolve_policy(
            &paths,
            &PerAppRoutingConfig {
                mode: PerAppRoutingMode::Exclude,
                packages: vec!["com.example.alpha".into()],
                include_root: false,
                all_users: false,
            },
        )
        .unwrap();
        assert_eq!(
            exclude.uid_ranges,
            vec![range(0, 10199), range(10201, MAX_VALID_UID)]
        );
    }
}
