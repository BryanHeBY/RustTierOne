//! Persist local Moon path choices separately from signed orbit definitions.

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rusttier::MoonEndpoint;
use rusttier_management_client::moon_probe::MoonPreference;
use tokio::sync::{Mutex, watch};

const MAX_FILE_BYTES: u64 = 1024 * 1024;
pub(super) type Choices = BTreeMap<u64, (u64, MoonEndpoint)>;

pub(super) struct Preferences {
    path: PathBuf,
    choices: watch::Sender<Choices>,
    writing: Arc<Mutex<()>>,
}

impl Preferences {
    pub(super) fn open(home: &Path) -> Arc<Self> {
        let path = home.join("moon-preferences.json");
        let choices = match load(&path) {
            Ok(choices) => choices,
            Err(error) => {
                eprintln!("rusttier-one could not load Moon endpoint preferences: {error}");
                Choices::new()
            }
        };
        Arc::new(Self {
            path,
            choices: watch::Sender::new(choices),
            writing: Arc::new(Mutex::new(())),
        })
    }

    pub(super) fn subscribe(&self) -> watch::Receiver<Choices> {
        self.choices.subscribe()
    }

    pub(super) fn get(&self, world: u64) -> Option<(u64, MoonEndpoint)> {
        self.choices.borrow().get(&world).cloned()
    }

    pub(super) async fn set(
        self: &Arc<Self>,
        world: u64,
        choice: Option<(u64, MoonEndpoint)>,
    ) -> io::Result<()> {
        let lock = self.writing.clone().lock_owned().await;
        let state = self.clone();
        tokio::task::spawn_blocking(move || {
            // Keep serialized writes ordered even when the management request is cancelled.
            let _lock = lock;
            if state.get(world) == choice {
                return Ok(());
            }
            let mut updated = state.choices.borrow().clone();
            if let Some(choice) = choice {
                updated.insert(world, choice);
            } else {
                updated.remove(&world);
            }
            let stored: BTreeMap<_, _> = updated
                .iter()
                .map(|(world, choice)| (world, to_json(choice)))
                .collect();
            let bytes = serde_json::to_vec_pretty(&stored)?;
            if bytes.len() as u64 > MAX_FILE_BYTES {
                return Err(io::Error::other("too many Moon endpoint preferences"));
            }
            #[cfg(unix)]
            let directory = std::fs::File::open(state.path.parent().unwrap())?;
            crate::credentials::stage_private(&state.path, &bytes)?.persist(&state.path)?;
            state.choices.send_replace(updated);
            #[cfg(unix)]
            directory.sync_all()?;
            Ok(())
        })
        .await?
    }
}

fn load(path: &Path) -> io::Result<Choices> {
    let mut data = Vec::new();
    match std::fs::File::open(path) {
        Ok(file) => file.take(MAX_FILE_BYTES + 1).read_to_end(&mut data)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Choices::new()),
        Err(error) => return Err(error),
    };
    if data.len() as u64 > MAX_FILE_BYTES {
        return Err(io::Error::other("Moon endpoint preferences are too large"));
    }
    let stored = serde_json::from_slice::<BTreeMap<u64, MoonPreference>>(&data)?;
    stored
        .into_iter()
        .map(|(world, choice)| Ok((world, parse(choice)?)))
        .collect()
}

pub(super) fn parse(choice: MoonPreference) -> io::Result<(u64, MoonEndpoint)> {
    let root = u64::from_str_radix(&choice.root, 16).unwrap_or(0);
    if choice.root.len() != 10
        || !choice.root.bytes().all(|byte| byte.is_ascii_hexdigit())
        || root == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Moon root ID",
        ));
    }
    Ok((root, choice.endpoint.parse()?))
}

pub(super) fn to_json((root, endpoint): &(u64, MoonEndpoint)) -> MoonPreference {
    MoonPreference {
        root: format!("{root:010x}"),
        endpoint: endpoint.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn moon_preference_roundtrip_and_reset_survive_restart() {
        let home = tempfile::tempdir().unwrap();
        let preference = Preferences::open(home.path());
        let choice = (0xabcdef0123, "tcp://moon.example:8443".parse().unwrap());
        preference.set(1, Some(choice.clone())).await.unwrap();
        let reopened = Preferences::open(home.path());
        assert_eq!(reopened.get(1), Some(choice));
        reopened.set(1, None).await.unwrap();
        assert_eq!(Preferences::open(home.path()).get(1), None);
    }
}
