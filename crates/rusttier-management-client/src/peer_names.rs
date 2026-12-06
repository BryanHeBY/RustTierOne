//! Read and edit public node names and local peer aliases through the daemon.

use std::{collections::BTreeMap, error::Error};

use hyper::{Method, body::Bytes};
use serde::{Deserialize, Serialize};

use crate::ManagementClient;

const PATH: &str = "/config/peer-names";

/// Persistent naming preferences for the local node.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerNameSettings {
    /// Optional name this node reports to authenticated peers.
    pub display_name: Option<String>,
    /// Private aliases indexed by canonical ten-digit node ID.
    pub peer_aliases: BTreeMap<String, String>,
}

/// One name change. A null value clears the name.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum PeerNameEdit {
    /// Publish the local node's name on request.
    DisplayName {
        /// A new name or null to stop publishing a name.
        #[serde(deserialize_with = "Deserialize::deserialize")]
        name: Option<String>,
    },
    /// Set a local label for a single peer.
    PeerAlias {
        /// Ten-digit peer node ID.
        id: String,
        /// A new alias or null to use the peer-reported name.
        #[serde(deserialize_with = "Deserialize::deserialize")]
        name: Option<String>,
    },
}

impl ManagementClient {
    /// Read the configured name and private aliases.
    pub async fn peer_name_settings(&self) -> Result<PeerNameSettings, Box<dyn Error>> {
        let request = self.request(Method::GET, PATH, None)?;
        let body = self.request_success(request).await?;
        Ok(serde_json::from_slice(&body)?)
    }

    /// Persist a single name edit without replacing other local settings.
    pub async fn edit_peer_names(&self, edit: &PeerNameEdit) -> Result<(), Box<dyn Error>> {
        let body = Bytes::from(serde_json::to_vec(edit)?);
        let request = self.request(Method::PATCH, PATH, Some(body))?;
        self.request_success(request).await?;
        Ok(())
    }
}
