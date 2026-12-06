//! Apply the Android app's persisted naming preferences to its node runtime.

use std::{collections::BTreeMap, error::Error};

use rusttier::{NodeHandle, PeerDisplayNameConfig};
use serde::Deserialize;
use tokio::sync::watch;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Settings {
    display_name: Option<String>,
    peer_aliases: BTreeMap<String, String>,
}

fn decode(encoded: &str) -> Result<PeerDisplayNameConfig, Box<dyn Error>> {
    let settings: Settings = serde_json::from_str(encoded)?;
    let aliases = settings
        .peer_aliases
        .into_iter()
        .map(|(id, name)| {
            if id.len() != 10 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err("invalid peer alias node ID".into());
            }
            Ok((u64::from_str_radix(&id, 16)?, name))
        })
        .collect::<Result<_, Box<dyn Error>>>()?;
    Ok(PeerDisplayNameConfig::new(settings.display_name, aliases)?)
}

pub(super) async fn apply_updates(
    node: &NodeHandle,
    mut settings: watch::Receiver<String>,
) -> Result<(), Box<dyn Error>> {
    loop {
        let decoded = decode(&settings.borrow_and_update());
        match decoded {
            Ok(config) => node.configure_peer_display_names(config).await?,
            Err(error) => eprintln!("could not read Android peer name settings: {error}"),
        }
        if settings.changed().await.is_err() {
            return Ok(());
        }
    }
}
