//! Validate and apply live local configuration updates to the active session.

use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ipnet::IpNet;
use rusttier::{AddressPrefix, BondConfig, NodeHandle, NodeOptions, PhysicalPathConfig};
use serde_json::{Map, Value};
use tokio::sync::{Mutex, oneshot, watch};

use crate::config::LocalConfig;
use crate::credentials::FileVersion;
use crate::management::Access;
use crate::wire::{TransportOptions, TransportStatus, UnderlayPolicy};

pub struct LiveSettings {
    pub underlay: UnderlayPolicy,
    pub options: NodeOptions,
    pub paths: Vec<(AddressPrefix, PhysicalPathConfig)>,
    pub metrics: bool,
    pub transport: TransportOptions,
    pub management_sources: Vec<IpNet>,
    pub bonding: BondConfig,
    #[cfg(feature = "peer-display-names")]
    pub peer_display_names: rusttier::PeerDisplayNameConfig,
    #[cfg(feature = "moon-endpoints")]
    pub moon_endpoints: crate::moon_endpoints::Config,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub per_app_routing: rusttier_management_client::per_app_routing::PerAppRoutingConfig,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub port_forwarding: rusttier_management_client::port_forwarding::PortForwardConfig,
}

impl LiveSettings {
    pub fn parse(config: &LocalConfig, home: &Path, bind: Option<IpAddr>) -> io::Result<Self> {
        crate::vault::validate(config.settings.vault.as_ref())?;
        Ok(Self {
            underlay: config.underlay(bind)?,
            options: config.settings.node(),
            paths: config.physical_paths(home)?,
            metrics: config.settings.enable_metrics,
            transport: config.settings.transport()?,
            management_sources: config.settings.management_sources()?,
            bonding: config.settings.bonding()?,
            #[cfg(feature = "peer-display-names")]
            peer_display_names: config.settings.peer_display_names()?,
            #[cfg(feature = "moon-endpoints")]
            moon_endpoints: crate::moon_endpoints::Config::parse(
                &config.settings.moon_endpoints,
                &config.settings.moon_tcp_listen,
            )?,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            per_app_routing: config.settings.per_app_routing()?,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            port_forwarding: config.settings.port_forwarding()?,
        })
    }
}

pub struct Reload {
    pub home: PathBuf,
    pub bind: Option<IpAddr>,
    pub source: Arc<Mutex<Map<String, Value>>>,
    pub node: NodeHandle,
    pub transport: TransportStatus,
    pub options: NodeOptions,
    pub paths: Vec<(AddressPrefix, PhysicalPathConfig)>,
    pub metrics: watch::Sender<bool>,
    pub bonding: BondConfig,
    pub management: Access,
    #[cfg(feature = "moon-endpoints")]
    pub moon_endpoints: watch::Sender<crate::moon_endpoints::Config>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub policy_rules: Option<crate::per_app::PolicyRuleController>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub per_app_routing: rusttier_management_client::per_app_routing::PerAppRoutingConfig,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub port_forward: Option<crate::port_forward::PortForwardController>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub port_forwarding: rusttier_management_client::port_forwarding::PortForwardConfig,
}

impl Reload {
    pub async fn run(mut self, mut stop: oneshot::Receiver<()>) {
        let mut timer = tokio::time::interval(Duration::from_secs(1));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_error = None;
        let mut observed = None;
        loop {
            tokio::select! {
                _ = &mut stop => return,
                _ = timer.tick() => {}
            }
            let error = self
                .refresh(&mut observed)
                .await
                .err()
                .map(|error| error.to_string());
            if error != last_error {
                if let Some(error) = &error {
                    eprintln!("rusttier-one could not fully apply local.conf: {error}");
                }
                last_error = error;
            }
        }
    }

    async fn refresh(
        &mut self,
        observed: &mut Option<(Option<FileVersion>, Option<FileVersion>)>,
    ) -> io::Result<()> {
        let home = self.home.clone();
        let bind = self.bind;
        let current = self.source.clone().lock_owned().await;
        // On a transient apply failure leave the version unobserved so the
        // next poll retries, including when an earlier setting already took effect.
        let previous = observed.take();
        let (mut current, version, settings) = tokio::task::spawn_blocking(move || {
            let version = (
                FileVersion::read(&home.join("local.conf"))?,
                FileVersion::read(&home.join("trustedpaths"))?,
            );
            let settings = (previous.as_ref() != Some(&version)).then(|| {
                let (config, source) = LocalConfig::load(&home, Some(&current))?;
                Ok::<_, io::Error>((source, LiveSettings::parse(&config, &home, bind)?))
            });
            Ok::<_, io::Error>((current, version, settings))
        })
        .await
        .map_err(io::Error::other)??;
        let Some(settings) = settings else {
            *observed = Some(version);
            #[cfg(any(target_os = "linux", target_os = "android"))]
            if let Some(controller) = &self.policy_rules {
                controller.refresh_if_catalog_changed().await?;
            }
            return Ok(());
        };
        let (source, next) = match settings {
            Ok(parsed) => parsed,
            Err(error) => {
                if error.kind() == io::ErrorKind::InvalidData {
                    *observed = Some(version);
                }
                return Err(error);
            }
        };
        if next.bonding != self.bonding {
            self.node
                .configure_bonding(next.bonding.clone())
                .await
                .map_err(io::Error::other)?;
            self.bonding = next.bonding;
        }
        // The responder switch belongs to the Rust runtime, not native
        // underlay configuration. A responder-only edit must not reset paths.
        #[cfg(feature = "peer-speed-test")]
        let native_options = NodeOptions {
            peer_speed_test_responder: self.options.peer_speed_test_responder,
            ..next.options
        };
        #[cfg(not(feature = "peer-speed-test"))]
        let native_options = next.options;
        if native_options != self.options || next.paths != self.paths {
            self.node
                .configure_local(next.options, next.paths.clone())
                .await
                .map_err(io::Error::other)?;
            self.paths = next.paths;
        }
        #[cfg(feature = "peer-display-names")]
        self.node
            .configure_peer_display_names(next.peer_display_names)
            .await
            .map_err(io::Error::other)?;
        #[cfg(feature = "peer-speed-test")]
        self.node
            .set_peer_speed_test_responder(next.options.peer_speed_test_responder)
            .await
            .map_err(io::Error::other)?;
        self.options = next.options;
        self.transport.set_policy(next.underlay);
        self.transport
            .set_transport(next.transport.with_bonding(self.bonding.is_enabled()));
        self.management.set_sources(next.management_sources);
        #[cfg(feature = "moon-endpoints")]
        self.moon_endpoints.send_if_modified(|active| {
            if *active == next.moon_endpoints {
                return false;
            }
            *active = next.moon_endpoints;
            true
        });
        self.metrics.send_if_modified(|enabled| {
            if *enabled == next.metrics {
                return false;
            }
            *enabled = next.metrics;
            true
        });
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if next.per_app_routing != self.per_app_routing {
            if let Some(controller) = &self.policy_rules {
                controller
                    .apply(next.per_app_routing.clone())
                    .await
                    .map_err(|boxed| boxed.0)?;
            }
            self.per_app_routing = next.per_app_routing;
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some(controller) = &self.policy_rules {
            controller.refresh_if_catalog_changed().await?;
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if next.port_forwarding != self.port_forwarding {
            if let Some(controller) = &self.port_forward {
                controller
                    .apply(next.port_forwarding.clone())
                    .await
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            }
            self.port_forwarding = next.port_forwarding;
        }
        if *current != source {
            *current = source;
        }
        *observed = Some(version);
        Ok(())
    }
}
