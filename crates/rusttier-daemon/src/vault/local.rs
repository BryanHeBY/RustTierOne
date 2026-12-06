//! Validate identity pins and journals, and present the active identity to the node's state store.

use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::sync::Arc;

use reqwest::Url;
use rusttier::{DirectoryStateStore, Identity, StateKey, StateStore};
use serde::Deserialize;
use zeroize::Zeroizing;

use super::Vault;

const IDENTITY_PIN: &str = "identity.vault.public";
pub(super) const IDENTITY_ROTATION: &str = "identity.vault.rotation";
pub(super) const ROTATION_KEY: &str = "identity.vault.rotation.secret";
pub(super) const REGISTRATION: &str = "identity.vault.registration";
const LOCAL_IDENTITY: &str = "identity.local";
pub(super) const INITIAL_IDENTITY: &str = "identity.initializing";
const MAX_METADATA_BYTES: usize = 16 * 1024;
// Node.cpp reads the private identity into a 2048-byte buffer including its terminator.
pub(super) const MAX_LOCAL_IDENTITY_LEN: usize = 2047;

pub struct IdentityData {
    pub(super) secret: Zeroizing<String>,
    pub(super) public: String,
}

impl IdentityData {
    pub(super) fn parse(bytes: &[u8]) -> io::Result<Self> {
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid ZeroTier private identity",
            )
        };
        let identity = std::str::from_utf8(bytes)
            .map_err(|_| invalid())?
            .parse::<Identity>()
            .map_err(|_| invalid())?;
        if !identity.has_private_key() || !identity.validate().map_err(|_| invalid())? {
            return Err(invalid());
        }
        Self::from_identity(identity)
    }

    pub(super) fn from_identity(identity: Identity) -> io::Result<Self> {
        Ok(Self {
            secret: Zeroizing::new(identity.secret_string().map_err(io::Error::other)?),
            public: identity.public_string().map_err(io::Error::other)?,
        })
    }

    pub(super) async fn generate() -> io::Result<Self> {
        tokio::task::spawn_blocking(|| {
            Self::from_identity(Identity::generate(None).map_err(io::Error::other)?)
        })
        .await
        .map_err(io::Error::other)?
    }

    fn bytes(&self, key: StateKey) -> Option<&[u8]> {
        match key {
            StateKey::IdentityPublic => Some(self.public.as_bytes()),
            StateKey::IdentitySecret => Some(self.secret.as_bytes()),
            _ => None,
        }
    }
}

fn read_metadata(path: &Path) -> io::Result<Option<String>> {
    let file = match crate::credentials::open_nofollow(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let mut value = String::new();
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Vault identity metadata",
        ));
    }
    file.take((MAX_METADATA_BYTES + 1) as u64)
        .read_to_string(&mut value)?;
    if value.len() > MAX_METADATA_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Vault identity metadata is too large",
        ));
    }
    Ok(Some(value))
}

pub(super) fn public_identity(public: &str) -> io::Result<String> {
    let identity: Identity = public
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid Vault identity pin"))?;
    if identity.has_private_key() || identity.public_string().map_err(io::Error::other)? != public {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Vault identity pin",
        ));
    }
    Ok(public.to_owned())
}

pub(super) fn pinned_identity(home: &Path) -> io::Result<Option<String>> {
    read_metadata(&home.join(IDENTITY_PIN))?
        .map(|public| public_identity(public.trim()))
        .transpose()
}

pub fn allow_initial_identity(home: &Path) -> io::Result<()> {
    crate::credentials::write_private(&home.join(INITIAL_IDENTITY), b"initialize\n")
}

pub(super) fn may_initialize(home: &Path) -> io::Result<bool> {
    Ok(read_metadata(&home.join(INITIAL_IDENTITY))?.as_deref() == Some("initialize\n"))
}

pub(super) fn legacy_registration(home: &Path) -> io::Result<bool> {
    // Older releases could leave this marker both before a first Vault write
    // and after interruption before writing the local ownership marker.
    Ok(may_initialize(home)? && !home.join(LOCAL_IDENTITY).try_exists()?)
}

pub(super) fn remove_metadata(home: &Path, name: &str) -> io::Result<()> {
    match fs::remove_file(home.join(name)) {
        Ok(()) => rusttier::state_files::sync_directory(home),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

pub(super) fn require_identity_pin() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "state without a saved identity requires its trusted old public identity in identity.vault.public or --initialize-identity for a new node",
    )
}

#[derive(Deserialize, serde::Serialize)]
pub(super) struct Rotation {
    pub(super) previous: String,
    pub(super) next: String,
    pub(super) endpoint: Url,
    pub(super) version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) earlier_candidate: Option<String>,
}

impl Rotation {
    pub(super) fn committed(&self, identity: &IdentityData, version: u64) -> bool {
        (identity.public == self.next || self.earlier_candidate.as_ref() == Some(&identity.public))
            && (self.version == 0 || version > self.version)
    }
}

pub(super) fn pending_rotation(home: &Path) -> io::Result<Option<Rotation>> {
    read_metadata(&home.join(IDENTITY_ROTATION))?
        .map(|json| serde_json::from_str(&json).map_err(io::Error::other))
        .transpose()
}

pub(super) fn pin(home: &Path, public: &str) -> io::Result<()> {
    crate::credentials::write_private(&home.join(IDENTITY_PIN), public.as_bytes())
}

pub(super) fn finish_rotation(home: &Path, public: &str) -> io::Result<()> {
    pin(home, public)?;
    remove_metadata(home, ROTATION_KEY)?;
    remove_metadata(home, IDENTITY_ROTATION)
}

pub(super) fn rotation_key(home: &Path, rotation: &Rotation) -> io::Result<Option<IdentityData>> {
    read_metadata(&home.join(ROTATION_KEY))?
        .map(Zeroizing::new)
        .map(|key| IdentityData::parse(key.as_bytes()))
        .transpose()
        .map(|key| key.filter(|key| key.public == rotation.next))
}

pub fn require_local_identity(home: &Path, disk: &mut DirectoryStateStore) -> io::Result<()> {
    if read_metadata(&home.join(REGISTRATION))?
        .map(Zeroizing::new)
        .is_some()
    {
        return Err(io::Error::other(
            "pending Vault identity registration requires its configured Vault record",
        ));
    }
    if pending_rotation(home)?.is_some() {
        return Err(io::Error::other(
            "pending Vault identity rotation requires its configured Vault record",
        ));
    }
    let local = disk
        .load_prefix(StateKey::IdentitySecret, MAX_LOCAL_IDENTITY_LEN + 1)?
        .map(Zeroizing::new);
    let pinned = pinned_identity(home)?;
    if local.is_some() && pinned.is_none() && legacy_registration(home)? {
        return Err(io::Error::other(
            "identity source is ambiguous after an interrupted first startup with an older release. Restore the configured Vault record for an enrollment, or for a known local node copy its independently verified original public identity to identity.vault.public",
        ));
    }
    if let Some(expected) = pinned
        && !local
            .as_deref()
            .and_then(|secret| IdentityData::parse(secret).ok())
            .is_some_and(|identity| identity.public == expected)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Vault-managed identity requires its configured Vault record or a matching local key",
        ));
    }
    let marker = home.join(LOCAL_IDENTITY);
    if !marker.try_exists()? {
        if local.is_none() && !may_initialize(home)? {
            return Err(require_identity_pin());
        }
        crate::credentials::write_private(&marker, b"local\n")?;
    }
    remove_metadata(home, IDENTITY_PIN)?;
    remove_metadata(home, INITIAL_IDENTITY)
}

impl Vault {
    pub(super) fn stage_registration(
        &self,
        home: &Path,
        identity: &IdentityData,
    ) -> io::Result<()> {
        let pending = Zeroizing::new(
            serde_json::to_vec(&(self.endpoint.as_str(), identity.secret.as_str()))
                .map_err(io::Error::other)?,
        );
        crate::credentials::write_private(&home.join(REGISTRATION), &pending)
    }

    pub(super) fn pending_registration(&self, home: &Path) -> io::Result<Option<IdentityData>> {
        let Some(pending) = read_metadata(&home.join(REGISTRATION))?.map(Zeroizing::new) else {
            return Ok(None);
        };
        let (endpoint, secret): (&str, &str) = serde_json::from_str(&pending).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Vault registration journal",
            )
        })?;
        if endpoint != self.endpoint.as_str() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "pending Vault registration belongs to another record",
            ));
        }
        IdentityData::parse(secret.as_bytes()).map(Some)
    }
}

pub struct SessionStore {
    pub disk: DirectoryStateStore,
    pub identity: Option<Arc<IdentityData>>,
    pub(crate) peer_writes: crate::peer_cache::PeerWrites,
}

impl StateStore for SessionStore {
    fn load(&mut self, key: StateKey) -> io::Result<Option<Vec<u8>>> {
        self.load_prefix(key, usize::MAX)
    }

    fn load_prefix(&mut self, key: StateKey, limit: usize) -> io::Result<Option<Vec<u8>>> {
        if let StateKey::Peer(peer) = key
            && let Some(pending) = self.peer_writes.load(peer, limit)
        {
            return Ok(pending);
        }
        match self
            .identity
            .as_ref()
            .and_then(|identity| identity.bytes(key))
        {
            Some(bytes) => Ok(Some(bytes[..bytes.len().min(limit)].to_vec())),
            None => match self.disk.load_prefix(key, limit) {
                Err(error) if key != StateKey::IdentitySecret => {
                    eprintln!("rusttier-one could not read cached {key:?}: {error}");
                    Ok(None)
                }
                result => result,
            },
        }
    }

    fn save(&mut self, key: StateKey, value: Option<&[u8]>) -> io::Result<()> {
        if let StateKey::Peer(peer) = key {
            self.peer_writes.save(peer, value);
            return Ok(());
        }
        match self
            .identity
            .as_ref()
            .and_then(|identity| identity.bytes(key))
        {
            Some(bytes) if value == Some(bytes) => Ok(()),
            Some(_) => Err(io::Error::other(
                "the active Vault identity cannot be changed by the node",
            )),
            None => match self.disk.save(key, value) {
                Err(error) if matches!(key, StateKey::IdentityPublic | StateKey::Planet) => {
                    eprintln!("rusttier-one could not save cached {key:?}: {error}");
                    Ok(())
                }
                result => result,
            },
        }
    }

    fn remembered_networks(&mut self) -> io::Result<Vec<u64>> {
        self.disk.remembered_networks()
    }

    fn remembered_moons(&mut self) -> io::Result<Vec<u64>> {
        self.disk.remembered_moons()
    }

    fn remembered_moon_orbits(&mut self) -> io::Result<Vec<u64>> {
        self.disk.remembered_moon_orbits()
    }
}
