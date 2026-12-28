//! Publish effective transport state for management and forward live settings to the supervisor.

use std::net::SocketAddr;
use std::sync::Arc;

#[cfg(test)]
use std::sync::RwLock;
#[cfg(test)]
use tokio::sync::mpsc;
use tokio::sync::watch;

use crate::metrics::Traffic;
#[cfg(test)]
use crate::tap::TapStates;

use super::nat::Endpoint;
use super::ports::Ports;
#[cfg(test)]
use super::relay;
use super::{RelaySettings, SharedRelay, TransportOptions, Underlay, UnderlayPolicy};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PublishedTransport {
    pub(super) ports: Ports,
    pub(super) relay: RelaySettings,
    pub(super) listening: Vec<SocketAddr>,
    pub(super) mapped: Option<Endpoint>,
}

#[derive(Clone)]
pub struct TransportStatus {
    #[cfg(all(feature = "moon-endpoints", feature = "peer-speed-test"))]
    pub(super) bindings: std::sync::Weak<std::sync::RwLock<super::datagram::SocketTable>>,
    pub(super) relay: SharedRelay,
    pub traffic: Arc<Traffic>,
    pub(super) published: watch::Receiver<PublishedTransport>,
    pub(super) underlay: Underlay,
    pub(super) desired: watch::Sender<TransportOptions>,
}

impl TransportStatus {
    pub fn set_policy(&self, policy: UnderlayPolicy) {
        self.underlay.update(policy);
    }

    pub fn set_transport(&self, options: TransportOptions) {
        self.desired.send_if_modified(|current| {
            if *current == options {
                return false;
            }
            *current = options;
            true
        });
    }

    pub fn relay_active(&self) -> bool {
        self.relay.read().unwrap().active()
    }

    pub fn bonding_enabled(&self) -> bool {
        self.desired.borrow().bonding_enabled
    }

    pub fn config(&self) -> serde_json::Value {
        let published = self.published.borrow();
        let listening: Vec<_> = published
            .listening
            .iter()
            .map(|addr| format!("{}/{}", addr.ip(), addr.port()))
            .collect();
        let mapped = published
            .mapped
            .filter(|endpoint| endpoint.valid())
            .map(|endpoint| format!("{}/{}", endpoint.address.ip(), endpoint.address.port()));
        serde_json::json!({
            "primaryPort": published.ports.primary,
            "secondaryPort": published.ports.secondary.unwrap_or(0),
            "tertiaryPort": published.ports.mapped.unwrap_or(0),
            "portMappingEnabled": published.ports.mapped.is_some(),
            "listeningOn": listening,
            "portMappedAddress": mapped,
            "allowTcpFallbackRelay": published.relay.allowed,
            "forceTcpRelay": published.relay.forced,
            "tcpFallbackRelay": published.relay.option_value()
        })
    }
}

#[cfg(test)]
impl TransportStatus {
    pub fn test_fixture(port: u16) -> Self {
        let underlay = Underlay::new(UnderlayPolicy::default(), TapStates::default());
        let traffic = Arc::default();
        let relay = RelaySettings {
            allowed: false,
            ..RelaySettings::default()
        };
        Self {
            #[cfg(all(feature = "moon-endpoints", feature = "peer-speed-test"))]
            bindings: std::sync::Weak::new(),
            relay: Arc::new(RwLock::new(relay::Relay::start(
                relay,
                mpsc::channel(1).0,
                underlay.clone(),
                Arc::clone(&traffic),
                None,
            ))),
            traffic,
            published: watch::channel(PublishedTransport {
                ports: Ports {
                    primary: port,
                    secondary: None,
                    mapped: None,
                },
                relay,
                listening: Vec::new(),
                mapped: None,
            })
            .1,
            underlay,
            desired: watch::channel(TransportOptions::default()).0,
        }
    }
}
