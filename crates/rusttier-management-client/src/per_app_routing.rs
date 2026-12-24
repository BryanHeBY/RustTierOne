//! Configure and inspect daemon-managed per-app UID policy routing.

use std::collections::BTreeSet;
use std::error::Error;
use std::net::IpAddr;

use hyper::body::Bytes;
use hyper::{Method, StatusCode};
use serde::{Deserialize, Serialize};

use crate::{ManagementClient, success_body};

/// Maximum number of package names accepted in a per-app routing policy.
pub const MAX_PER_APP_PACKAGES: usize = 4096;

/// Maximum byte length of a single Android package name.
pub const MAX_PACKAGE_NAME_LEN: usize = 255;

/// Effective scope of per-app UID policy routing.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PerAppRoutingMode {
    /// Route traffic from all UIDs through the daemon's custom routing table.
    #[default]
    All,
    /// Route only traffic from UIDs matching `packages` (plus root when `include_root` is true).
    Allow,
    /// Route traffic from all UIDs except those matching `packages`.
    Exclude,
}

fn default_true() -> bool {
    true
}

/// Persistent per-app routing policy stored in `local.conf`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct PerAppRoutingConfig {
    /// Selected routing scope.
    pub mode: PerAppRoutingMode,
    /// Android package names associated with `Allow` or `Exclude` mode.
    pub packages: Vec<String>,
    /// Whether UID 0 (`root`) is permitted to use the custom routing table in `Allow` mode
    /// (and never excluded in `Exclude` mode). Defaults to `false`.
    pub include_root: bool,
    /// Whether package app IDs expand across all Android users discovered on the device.
    #[serde(default = "default_true")]
    pub all_users: bool,
}

impl Default for PerAppRoutingConfig {
    fn default() -> Self {
        Self {
            mode: PerAppRoutingMode::All,
            packages: Vec::new(),
            include_root: false,
            all_users: true,
        }
    }
}

impl PerAppRoutingConfig {
    /// Check whether `name` is a valid Android package identifier.
    pub fn is_valid_package_name(name: &str) -> bool {
        !name.is_empty()
            && name.len() <= MAX_PACKAGE_NAME_LEN
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'.')
    }

    /// Validate, deduplicate, sort, and canonicalize this policy.
    ///
    /// When `mode` is [`PerAppRoutingMode::All`], `packages` is cleared so the stored
    /// configuration stays canonical.
    pub fn normalized(self) -> Result<Self, String> {
        if self.packages.len() > MAX_PER_APP_PACKAGES {
            return Err(format!(
                "per-app routing supports at most {MAX_PER_APP_PACKAGES} packages"
            ));
        }
        let mut unique = BTreeSet::new();
        for package in self.packages {
            if !Self::is_valid_package_name(&package) {
                return Err(format!("invalid package name {package:?}"));
            }
            unique.insert(package);
        }
        let packages = match self.mode {
            PerAppRoutingMode::All => Vec::new(),
            PerAppRoutingMode::Allow | PerAppRoutingMode::Exclude => unique.into_iter().collect(),
        };
        Ok(Self {
            mode: self.mode,
            packages,
            include_root: self.include_root,
            all_users: self.all_users,
        })
    }
}

/// Inclusive Linux UID interval applied via `FRA_UID_RANGE`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct PerAppUidRange {
    /// First UID included in the interval.
    pub start: u32,
    /// Last UID included in the interval.
    pub end: u32,
}

/// Live kernel state reported alongside a [`PerAppRoutingConfig`].
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct PerAppRoutingActive {
    /// Whether the daemon is actively managing policy rules for a custom route table.
    pub enforced: bool,
    /// Custom routing table number targeted by the policy rules.
    pub table: Option<u8>,
    /// Policy rule priority shared by all daemon-owned rules.
    pub priority: Option<u32>,
    /// Number of configured packages resolved to at least one UID.
    pub resolved_packages: usize,
    /// Configured packages missing from the local package catalog.
    pub unresolved_packages: Vec<String>,
    /// Configured packages sharing a UID with another installed package.
    pub shared_uid_packages: Vec<String>,
    /// Active inclusive UID ranges currently applied to the kernel.
    pub uid_ranges: Vec<PerAppUidRange>,
    /// Number of active policy rules targeting the custom table.
    pub rule_count: usize,
    /// Local TAP addresses with source-based return-route rules targeting the custom table.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub return_route_sources: Vec<IpAddr>,
    /// Last policy-resolution or netlink reconciliation error, if any.
    pub last_error: Option<String>,
}

/// Combined policy configuration and confirmed kernel readback returned by the daemon.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct PerAppRoutingStatus {
    /// Configured per-app routing policy.
    #[serde(flatten)]
    pub config: PerAppRoutingConfig,
    /// Live kernel enforcement status.
    pub active: PerAppRoutingActive,
}

impl ManagementClient {
    /// Read the daemon's current per-app UID routing configuration and live kernel state.
    ///
    /// Returns `None` when the daemon does not expose this endpoint or does not support it.
    pub async fn per_app_routing(&self) -> Result<Option<PerAppRoutingStatus>, Box<dyn Error>> {
        let response = self
            .send(self.request(Method::GET, "/config/per-app-routing", None)?)
            .await?;
        if matches!(
            response.status(),
            StatusCode::NOT_FOUND | StatusCode::NOT_IMPLEMENTED
        ) {
            return Ok(None);
        }
        Ok(Some(serde_json::from_slice(
            &success_body(response).await?,
        )?))
    }

    /// Persist and immediately reconcile a per-app UID routing configuration on the daemon.
    pub async fn set_per_app_routing(
        &self,
        config: &PerAppRoutingConfig,
    ) -> Result<PerAppRoutingStatus, Box<dyn Error>> {
        let body = Bytes::from(serde_json::to_vec(config)?);
        let response = self
            .send(self.request(Method::PUT, "/config/per-app-routing", Some(body))?)
            .await?;
        Ok(serde_json::from_slice(&success_body(response).await?)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_round_trip_match_camel_case_wire_contract() {
        let parsed: PerAppRoutingConfig =
            serde_json::from_str(r#"{"mode":"allow","packages":["com.example.a"]}"#).unwrap();
        assert_eq!(parsed.mode, PerAppRoutingMode::Allow);
        assert!(!parsed.include_root);
        assert!(parsed.all_users);

        let status = PerAppRoutingStatus {
            config: parsed.clone().normalized().unwrap(),
            active: PerAppRoutingActive {
                enforced: true,
                table: Some(250),
                priority: Some(9500),
                resolved_packages: 1,
                uid_ranges: vec![PerAppUidRange {
                    start: 10345,
                    end: 10345,
                }],
                rule_count: 2,
                ..Default::default()
            },
        };
        let encoded = serde_json::to_value(&status).unwrap();
        assert_eq!(encoded["mode"], "allow");
        assert_eq!(encoded["includeRoot"], false);
        assert_eq!(encoded["allUsers"], true);
        assert_eq!(encoded["active"]["enforced"], true);
        assert_eq!(encoded["active"]["table"], 250);
        assert_eq!(encoded["active"]["priority"], 9500);
        assert_eq!(encoded["active"]["ruleCount"], 2);
        assert!(encoded["active"].get("returnRouteSources").is_none());
        let decoded: PerAppRoutingStatus = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded, status);

        let with_sources = PerAppRoutingStatus {
            config: parsed.normalized().unwrap(),
            active: PerAppRoutingActive {
                return_route_sources: vec![
                    "10.244.4.55".parse().unwrap(),
                    "fd18:1234::55".parse().unwrap(),
                ],
                ..status.active
            },
        };
        let encoded = serde_json::to_value(&with_sources).unwrap();
        assert_eq!(
            encoded["active"]["returnRouteSources"],
            serde_json::json!(["10.244.4.55", "fd18:1234::55"])
        );
        let decoded: PerAppRoutingStatus = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded, with_sources);
    }

    #[test]
    fn normalized_deduplicates_sorts_clears_all_and_rejects_invalid_inputs() {
        let allow = PerAppRoutingConfig {
            mode: PerAppRoutingMode::Allow,
            packages: vec![
                "com.example.b".into(),
                "com.example.a".into(),
                "com.example.b".into(),
            ],
            include_root: true,
            all_users: false,
        }
        .normalized()
        .unwrap();
        assert_eq!(allow.packages, vec!["com.example.a", "com.example.b"]);

        let all = PerAppRoutingConfig {
            mode: PerAppRoutingMode::All,
            packages: vec!["com.example.a".into()],
            ..Default::default()
        }
        .normalized()
        .unwrap();
        assert!(all.packages.is_empty());

        for bad in ["", "com.bad name", "com/bad", "a".repeat(256).as_str()] {
            let err = PerAppRoutingConfig {
                mode: PerAppRoutingMode::Exclude,
                packages: vec![bad.into()],
                ..Default::default()
            }
            .normalized()
            .unwrap_err();
            assert!(
                err.contains("invalid package name"),
                "unexpected error: {err}"
            );
        }

        let too_many: Vec<String> = (0..=MAX_PER_APP_PACKAGES)
            .map(|index| format!("com.example.p{index}"))
            .collect();
        let err = PerAppRoutingConfig {
            mode: PerAppRoutingMode::Allow,
            packages: too_many,
            ..Default::default()
        }
        .normalized()
        .unwrap_err();
        assert!(err.contains("at most"));
    }
}
