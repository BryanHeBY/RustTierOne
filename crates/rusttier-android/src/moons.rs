//! Apply Android Moon edits on the existing VPN session and report their results.

use std::collections::BTreeMap;
use std::time::Duration;

use rusttier::NodeHandle;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::watch;

use super::bridge::Host;

#[derive(Deserialize)]
struct Edit {
    token: String,
    id: String,
    seed: Option<String>,
    name: Option<String>,
    definition: Option<String>,
    remove: bool,
}

impl Edit {
    async fn apply(self, node: &NodeHandle) -> Result<(), String> {
        let world = hex_id(&self.id, 16)?;
        if self.remove {
            return node.deorbit(world).await.map_err(|error| error.to_string());
        }
        let seed = self
            .seed
            .as_deref()
            .map(|value| hex_id(value, 10))
            .transpose()?;
        let definition = self
            .definition
            .map(hex::decode)
            .transpose()
            .map_err(|error| error.to_string())?;
        node.configure_moon(world, seed, self.name, definition)
            .await
            .map_err(|error| error.to_string())
    }
}

fn hex_id(value: &str, width: usize) -> Result<u64, String> {
    if value.len() == width
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
        && let Ok(id) = u64::from_str_radix(value, 16)
        && id != 0
    {
        return Ok(id);
    }
    Err("invalid Moon or seed ID".to_owned())
}

pub(super) async fn manage(host: &Host, node: &NodeHandle, mut updates: watch::Receiver<String>) {
    let mut results = BTreeMap::new();
    let mut previous = Value::Null;
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        if updates.has_changed().unwrap_or(false) || previous.is_null() {
            let edits = serde_json::from_str::<Vec<Edit>>(&updates.borrow_and_update());
            match edits {
                Ok(edits) => {
                    results.retain(|token, _| edits.iter().any(|edit| &edit.token == token));
                    for edit in edits {
                        let token = edit.token.clone();
                        if let std::collections::btree_map::Entry::Vacant(entry) =
                            results.entry(token)
                        {
                            entry.insert(edit.apply(node).await.err());
                        }
                    }
                }
                Err(error) => eprintln!("could not read Android Moon edits: {error}"),
            }
        }
        if let Ok(moons) = node.managed_moons().await {
            let entries: Vec<_> = moons
                .into_iter()
                .map(|moon| {
                    let roots: Vec<_> = moon
                        .definition
                        .iter()
                        .flat_map(|definition| &definition.roots)
                        .map(|root| {
                            let id = root.public_identity.split(':').next().unwrap_or_default();
                            let endpoints: Vec<_> = root
                                .stable_endpoints
                                .iter()
                                .map(ToString::to_string)
                                .collect();
                            json!({ "id": id, "endpoints": endpoints })
                        })
                        .collect();
                    json!({
                        "id": format!("{:016x}", moon.id),
                        "seed": moon.seed.map(|id| format!("{id:010x}")),
                        "name": moon.name,
                        "waiting": moon.definition.is_none(),
                        "directRootPath": moon.direct_root_path,
                        "roots": roots,
                    })
                })
                .collect();
            let status = json!({ "entries": entries, "results": results });
            if status != previous {
                match host.publish_moons(&status.to_string()) {
                    Ok(()) => previous = status,
                    Err(error) => eprintln!("could not publish Android Moon status: {error}"),
                }
            }
        }
        tokio::select! {
            changed = updates.changed() => {
                if changed.is_err() { return; }
                // changed() marks the value as seen. Force this iteration to
                // reconcile it even when the next borrow reports no change.
                previous = Value::Null;
            },
            _ = tick.tick() => {},
        }
    }
}
