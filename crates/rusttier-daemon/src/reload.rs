//! Validate and apply live local configuration updates to the active session.

use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ipnet::IpNet;
use rusttier::{AddressPrefix, BondConfig, NodeHandle, NodeOptions, PhysicalPathConfig};
use serde_json::{Map, Value};
use tokio::sync::{Mutex, OwnedMutexGuard, oneshot, watch};

use crate::config::LocalConfig;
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
}

impl Reload {
    pub async fn run(mut self, mut stop: oneshot::Receiver<()>) {
        let mut timer = tokio::time::interval(Duration::from_secs(1));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_error = None;
        loop {
            tokio::select! {
                _ = &mut stop => return,
                _ = timer.tick() => {}
            }
            let current = self.source.clone().lock_owned().await;
            let error = self
                .refresh(current)
                .await
                .err()
                .map(|error| error.to_string());
            if error != last_error {
                if let Some(error) = &error {
                    eprintln!("rusttier-one kept the active local.conf settings: {error}");
                }
                last_error = error;
            }
        }
    }

    async fn refresh(&mut self, current: OwnedMutexGuard<Map<String, Value>>) -> io::Result<()> {
        let home = self.home.clone();
        let bind = self.bind;
        let (mut current, source, next) = tokio::task::spawn_blocking(move || {
            let (config, source) = LocalConfig::load(&home, Some(&current))?;
            Ok::<_, io::Error>((current, source, LiveSettings::parse(&config, &home, bind)?))
        })
        .await
        .map_err(io::Error::other)??;
        if next.bonding != self.bonding {
            self.node
                .configure_bonding(next.bonding.clone())
                .await
                .map_err(io::Error::other)?;
            self.bonding = next.bonding;
        }
        if next.options != self.options || next.paths != self.paths {
            self.node
                .configure_local(next.options, next.paths.clone())
                .await
                .map_err(io::Error::other)?;
            self.options = next.options;
            self.paths = next.paths;
        }
        self.transport.set_policy(next.underlay);
        self.transport
            .set_transport(next.transport.with_bonding(self.bonding.is_enabled()));
        self.management.set_sources(next.management_sources);
        self.metrics.send_if_modified(|enabled| {
            if *enabled == next.metrics {
                return false;
            }
            *enabled = next.metrics;
            true
        });
        if *current != source {
            *current = source;
        }
        Ok(())
    }
}
