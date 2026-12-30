//! Reconcile local and remote identity state before a node session starts.

mod http;
mod local;
mod settings;

#[cfg(test)]
mod tests;

use std::io;
use std::path::Path;
use std::sync::Arc;

use reqwest::header::HeaderValue;
use reqwest::{Client, Url};
use rusttier::{DirectoryStateStore, StateKey, StateStore};
use zeroize::Zeroizing;

use http::Record;
use local::{
    IDENTITY_ROTATION, INITIAL_IDENTITY, MAX_LOCAL_IDENTITY_LEN, REGISTRATION, ROTATION_KEY,
    Rotation, finish_rotation, legacy_registration, may_initialize, pending_rotation, pin,
    pinned_identity, public_identity, remove_metadata, require_identity_pin, rotation_key,
};

pub use local::{IdentityData, SessionStore, allow_initial_identity, require_local_identity};
pub use settings::{Settings, merge_token, redact, validate};

/// DU first-node provisioning occurs under the existing DirectoryStateStore
/// lock after consuming the one-time pristine-state permit and creating the
/// durable generation marker. No replacement of any existing identity.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) async fn initialize_du_identity(disk: &mut DirectoryStateStore) -> io::Result<()> {
    for key in [StateKey::IdentitySecret, StateKey::IdentityPublic] {
        if disk.load_prefix(key, 1)?.is_some() {
            return Err(io::Error::other("DU refuses to replace existing identity"));
        }
    }
    let identity = IdentityData::generate().await?;
    // If either durable write fails, dirty generation remains and the next DU
    // startup is refused. Do not silently fill in a partial identity.
    disk.save(StateKey::IdentitySecret, Some(identity.secret.as_bytes()))?;
    disk.save(StateKey::IdentityPublic, Some(identity.public.as_bytes()))?;
    validate_du_identity(disk)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn validate_du_identity(disk: &mut DirectoryStateStore) -> io::Result<()> {
    let secret = Zeroizing::new(
        disk.load_prefix(StateKey::IdentitySecret, MAX_LOCAL_IDENTITY_LEN + 1)?
            .ok_or_else(|| io::Error::other("DU private identity missing"))?,
    );
    let public = disk
        .load_prefix(StateKey::IdentityPublic, MAX_LOCAL_IDENTITY_LEN + 1)?
        .ok_or_else(|| io::Error::other("DU public identity missing"))?;
    if secret.len() > MAX_LOCAL_IDENTITY_LEN || public.len() > MAX_LOCAL_IDENTITY_LEN {
        return Err(io::Error::other("DU identity exceeds limit"));
    }
    let identity = IdentityData::parse(&secret)?;
    if identity.public.as_bytes() != public.as_slice() {
        return Err(io::Error::other("DU saved identities disagree"));
    }
    Ok(())
}

pub struct Vault {
    client: Client,
    endpoint: Url,
    token: HeaderValue,
    versioned: bool,
}

impl Vault {
    pub async fn prepare(
        &self,
        home: &Path,
        disk: &mut DirectoryStateStore,
    ) -> io::Result<Option<Arc<IdentityData>>> {
        let mut pinned = pinned_identity(home)?;
        let mut registration = self.pending_registration(home)?;
        let local = disk
            .load_prefix(StateKey::IdentitySecret, MAX_LOCAL_IDENTITY_LEN + 1)?
            .map(Zeroizing::new)
            .map(|bytes| {
                if bytes.len() > MAX_LOCAL_IDENTITY_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "local private identity is too large",
                    ));
                }
                IdentityData::parse(&bytes)
            })
            .transpose()?;
        let has_local = local.is_some();
        if let Some(candidate) = local.as_ref()
            && pinned.is_none()
            && registration.is_none()
            && legacy_registration(home)?
        {
            self.stage_registration(home, candidate)?;
            registration = self.pending_registration(home)?;
        }
        let offline_local = has_local && registration.is_none();
        if local
            .as_ref()
            .zip(registration.as_ref())
            .is_some_and(|(local, staged)| local.secret != staged.secret)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "local identity differs from the pending Vault registration",
            ));
        }
        if !has_local && pinned.is_none() && registration.is_none() && !may_initialize(home)? {
            return Err(require_identity_pin());
        }
        if local
            .as_ref()
            .zip(pinned.as_ref())
            .is_some_and(|(local, pinned)| &local.public != pinned)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "local identity differs from the Vault identity pin",
            ));
        }
        if offline_local || pinned.is_some() {
            remove_metadata(home, INITIAL_IDENTITY)?;
        }
        let mut record = match self.read().await {
            Ok(record) => record,
            Err(error) if error.kind() != io::ErrorKind::InvalidData && offline_local => {
                eprintln!(
                    "rusttier-one is using its existing local identity after a Vault read failure: {error}"
                );
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        // Resolve unfinished rotation before choosing the identity for this session.
        if let Some(rotation) = pending_rotation(home)? {
            let previous = public_identity(&rotation.previous)?;
            let next = public_identity(&rotation.next)?;
            let matches_pin = pinned.as_deref().is_some_and(|value| {
                value == previous
                    || value == next
                    || rotation.earlier_candidate.as_deref() == Some(value)
            });
            if !matches_pin
                || rotation.endpoint != self.endpoint
                || self.versioned != (rotation.version != 0)
            {
                return Err(io::Error::other(
                    "pending Vault identity rotation does not match the configured record",
                ));
            }
            let remote = record.as_ref().and_then(|record| {
                record
                    .identity
                    .as_ref()
                    .map(|identity| (identity, record.version))
            });
            match remote {
                Some((identity, version)) if rotation.committed(identity, version) => {
                    finish_rotation(home, &identity.public)?;
                    pinned = Some(identity.public.clone());
                }
                Some((identity, version))
                    if identity.public == previous && version == rotation.version =>
                {
                    if let Some(key) = rotation_key(home, &rotation)? {
                        let completed = self.submit_rotation(home, &rotation, &key).await?;
                        pinned = completed
                            .identity
                            .as_ref()
                            .map(|identity| identity.public.clone());
                        record = Some(completed);
                    }
                }
                _ => {
                    return Err(io::Error::other(
                        "Vault record differs from the pending identity rotation",
                    ));
                }
            }
        }
        let (identity, write_version) = match record {
            Some(Record {
                identity: Some(identity),
                public,
                version,
            }) => {
                if !has_local && pinned.is_none() && registration.is_none() {
                    return Err(require_identity_pin());
                }
                if local
                    .as_ref()
                    .or(registration.as_ref())
                    .is_some_and(|local| local.secret != identity.secret)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Vault and local identities differ",
                    ));
                }
                let repair = public.as_deref() != Some(&identity.public);
                (identity, repair.then_some(version))
            }
            Some(Record {
                identity: None,
                public,
                version,
            }) => {
                let identity = local.or(registration).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData,
                    "Vault contains an incomplete identity and the local private key is missing"))?;
                if public.as_deref() != Some(&identity.public) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Vault and local identities differ",
                    ));
                }
                (identity, Some(version))
            }
            None => (
                match local.or(registration) {
                    Some(identity) => identity,
                    None if pinned.is_some() => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Vault identity record is missing for an initialized node",
                        ));
                    }
                    None => {
                        let identity = IdentityData::generate().await?;
                        // This candidate must be confirmed by Vault before it can
                        // become a startup identity, even after a lost response.
                        self.stage_registration(home, &identity)?;
                        identity
                    }
                },
                Some(0),
            ),
        };
        if pinned
            .as_ref()
            .is_some_and(|pinned| pinned != &identity.public)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Vault record differs from the pinned identity",
            ));
        }
        if let Some(version) = write_version
            && let Err(error) = self.write_verified(&identity, version).await
        {
            if error.kind() != io::ErrorKind::InvalidData && offline_local {
                eprintln!(
                    "rusttier-one is using its existing local identity after a Vault write failure: {error}"
                );
                return Ok(None);
            }
            return Err(error);
        }
        if pinned.is_none() {
            pin(home, &identity.public)?;
        }
        remove_metadata(home, REGISTRATION)?;
        remove_metadata(home, INITIAL_IDENTITY)?;
        // Retire the local copies after the remote identity and its local pin are durable.
        disk.save(StateKey::IdentityPublic, None)?;
        disk.save(StateKey::IdentitySecret, None)?;
        Ok(Some(Arc::new(identity)))
    }

    pub async fn replace_colliding_identity(
        &self,
        home: &Path,
        active: &IdentityData,
    ) -> io::Result<()> {
        crate::credentials::write_private(
            &home.join("identity.secret.saved_after_collision"),
            active.secret.as_bytes(),
        )?;
        let remote = self.read().await?;
        let Some(record) = remote.filter(|record| {
            record
                .identity
                .as_ref()
                .is_some_and(|identity| identity.secret == active.secret)
        }) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Vault identity changed during collision recovery",
            ));
        };
        let mut earlier_candidate = None;
        if let Some(pending) = pending_rotation(home)? {
            if pending.previous != active.public
                || pending.endpoint != self.endpoint
                || pending.version != record.version
            {
                return Err(io::Error::other(
                    "the previous Vault rotation does not match the active identity",
                ));
            }
            if let Some(key) = rotation_key(home, &pending)? {
                return self.submit_rotation(home, &pending, &key).await.map(|_| ());
            }
            if !self.versioned || pending.earlier_candidate.is_some() {
                return Err(io::Error::other(
                    "the pending Vault rotation has no replay key; verify its outcome before clearing identity.vault.rotation",
                ));
            }
            // Older journals stored only public keys. Either the earlier write
            // or this replacement can win the same KV v2 CAS, never both.
            earlier_candidate = Some(public_identity(&pending.next)?);
        }
        let next = IdentityData::generate().await?;
        let rotation = Rotation {
            previous: active.public.clone(),
            next: next.public.clone(),
            endpoint: self.endpoint.clone(),
            version: record.version,
            earlier_candidate,
        };
        crate::credentials::write_private(&home.join(ROTATION_KEY), next.secret.as_bytes())?;
        crate::credentials::write_private(
            &home.join(IDENTITY_ROTATION),
            &serde_json::to_vec(&rotation).map_err(io::Error::other)?,
        )?;
        self.submit_rotation(home, &rotation, &next)
            .await
            .map(|_| ())
    }

    async fn submit_rotation(
        &self,
        home: &Path,
        rotation: &Rotation,
        key: &IdentityData,
    ) -> io::Result<Record> {
        let actual = match self.write_verified(key, rotation.version).await {
            Ok(record) => record,
            Err(error) => self
                .read()
                .await?
                .filter(|record| {
                    record.identity.as_ref().is_some_and(|identity| {
                        rotation.committed(identity, record.version)
                            && (identity.public != key.public || identity.secret == key.secret)
                            && record.public.as_ref() == Some(&identity.public)
                    })
                })
                .ok_or(error)?,
        };
        finish_rotation(home, &actual.identity.as_ref().unwrap().public)?;
        Ok(actual)
    }
}
