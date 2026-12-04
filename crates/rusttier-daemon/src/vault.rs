//! Store node identities in Vault and reconcile remote keys with the local state directory.

use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use reqwest::header::HeaderValue;
use reqwest::{Client, Method, StatusCode, Url};
use rusttier::{DirectoryStateStore, Identity, StateKey, StateStore};
use serde::Deserialize;
use serde_json::{Map, Value};
use zeroize::Zeroizing;

const DEFAULT_PATH: &str = "cubbyhole/zerotier";
const IDENTITY_PIN: &str = "identity.vault.public";
const IDENTITY_ROTATION: &str = "identity.vault.rotation";
const ROTATION_KEY: &str = "identity.vault.rotation.secret";
const REGISTRATION: &str = "identity.vault.registration";
const LOCAL_IDENTITY: &str = "identity.local";
const INITIAL_IDENTITY: &str = "identity.initializing";
const MAX_READ: usize = 16 * 1024;
// Node.cpp reads the private identity into a 2048-byte buffer including its terminator.
const MAX_LOCAL_IDENTITY_LEN: usize = 2047;

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Settings {
    #[serde(rename = "vaultURL")]
    address: String,
    #[serde(rename = "vaultToken")]
    token: String,
    #[serde(rename = "vaultPath")]
    path: String,
    #[serde(rename = "vaultKvVersion")]
    version: Option<u8>,
}

pub fn redact(config: &mut Map<String, Value>) {
    if let Some(vault) = config
        .get_mut("settings")
        .and_then(|settings| settings.get_mut("vault"))
        .and_then(Value::as_object_mut)
    {
        vault.remove("vaultToken");
    }
}

pub fn merge_token(previous: Option<&Value>, next: &mut Map<String, Value>) -> io::Result<()> {
    let Some(previous) = previous else {
        return Ok(());
    };
    let origin = |value: Option<&Value>| {
        parse_address(value.and_then(Value::as_str).unwrap_or_default())
            .ok()
            .map(|url| url.origin())
    };
    let previous_origin = origin(previous.get("vaultURL"));
    let next_origin = origin(next.get("vaultURL"));
    let same_origin = previous_origin == next_origin
        && (previous_origin.is_some()
            || (!previous
                .as_object()
                .is_some_and(|vault| vault.contains_key("vaultURL"))
                && !next.contains_key("vaultURL")));
    if !same_origin
        && next
            .get("vaultToken")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "changing the Vault origin requires an explicit token",
        ));
    }
    if same_origin && let Some(token) = previous.get("vaultToken") {
        next.entry("vaultToken").or_insert_with(|| token.clone());
    }
    Ok(())
}

pub struct Vault {
    client: Client,
    endpoint: Url,
    token: HeaderValue,
    versioned: bool,
}

struct Credentials {
    endpoint: Url,
    token: HeaderValue,
    versioned: bool,
}

pub struct IdentityData {
    secret: Zeroizing<String>,
    public: String,
}

impl IdentityData {
    fn parse(bytes: &[u8]) -> io::Result<Self> {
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

    fn from_identity(identity: Identity) -> io::Result<Self> {
        Ok(Self {
            secret: Zeroizing::new(identity.secret_string().map_err(io::Error::other)?),
            public: identity.public_string().map_err(io::Error::other)?,
        })
    }

    async fn generate() -> io::Result<Self> {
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

struct Record {
    identity: Option<IdentityData>,
    public: Option<String>,
    version: u64,
}

impl Credentials {
    fn resolve(settings: Option<&Settings>) -> io::Result<Option<Self>> {
        let explicit = settings.is_some();
        let defaults = Settings::default();
        let settings = settings.unwrap_or(&defaults);
        let environment = |name| std::env::var(name).ok().filter(|value| !value.is_empty());
        let environment_address = environment("VAULT_ADDR");
        let address = environment_address.as_deref().unwrap_or(&settings.address);
        if !explicit && address.is_empty() {
            return Ok(None);
        }
        if address.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Vault address and token are required",
            ));
        }
        let mut endpoint = parse_address(address)?;
        // Pair an environment token with its environment address. A file token
        // is only transferable to an environment override of the same origin.
        let token = Zeroizing::new(if environment_address.is_some() {
            environment("VAULT_TOKEN")
                .or_else(|| {
                    parse_address(&settings.address)
                        .ok()
                        .filter(|url| url.origin() == endpoint.origin())
                        .map(|_| settings.token.clone())
                })
                .unwrap_or_default()
        } else {
            settings.token.clone()
        });
        if token.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Vault address and token are required",
            ));
        }
        let versioned = match settings.version.unwrap_or(1) {
            1 => false,
            2 => true,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Vault KV version must be 1 or 2",
                ));
            }
        };
        let mut path = environment("VAULT_PATH").unwrap_or_else(|| settings.path.clone());
        if versioned && path.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Vault KV v2 requires an explicit data path",
            ));
        }
        if path.is_empty() {
            path = DEFAULT_PATH.into();
        }
        let path = path.trim_matches('/');
        if path.is_empty() || path.split('/').any(|part| matches!(part, "" | "." | "..")) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Vault path",
            ));
        }
        endpoint
            .path_segments_mut()
            .map_err(|_| invalid_address())?
            .pop_if_empty()
            .push("v1")
            .extend(path.split('/'));
        let mut token = HeaderValue::from_str(&token)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid Vault token"))?;
        token.set_sensitive(true);
        Ok(Some(Self {
            endpoint,
            token,
            versioned,
        }))
    }
}

fn invalid_address() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid Vault address")
}

fn parse_address(address: &str) -> io::Result<Url> {
    let url = Url::parse(address).map_err(|_| invalid_address())?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid_address());
    }
    Ok(url)
}

fn read_metadata(path: &Path) -> io::Result<Option<String>> {
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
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
    file.take((MAX_READ + 1) as u64)
        .read_to_string(&mut value)?;
    if value.len() > MAX_READ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Vault identity metadata is too large",
        ));
    }
    Ok(Some(value))
}

fn public_identity(public: &str) -> io::Result<String> {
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

fn pinned_identity(home: &Path) -> io::Result<Option<String>> {
    read_metadata(&home.join(IDENTITY_PIN))?
        .map(|public| public_identity(public.trim()))
        .transpose()
}

pub fn allow_initial_identity(home: &Path) -> io::Result<()> {
    crate::credentials::write_private(&home.join(INITIAL_IDENTITY), b"initialize\n")
}

fn may_initialize(home: &Path) -> io::Result<bool> {
    Ok(read_metadata(&home.join(INITIAL_IDENTITY))?.as_deref() == Some("initialize\n"))
}

fn legacy_registration(home: &Path) -> io::Result<bool> {
    // Older releases could leave this marker both before a first Vault write
    // and after interruption before writing the local ownership marker.
    Ok(may_initialize(home)? && !home.join(LOCAL_IDENTITY).try_exists()?)
}

fn remove_metadata(home: &Path, name: &str) -> io::Result<()> {
    match fs::remove_file(home.join(name)) {
        Ok(()) => fs::File::open(home)?.sync_all(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn require_identity_pin() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "state without a saved identity requires its trusted old public identity in identity.vault.public or --initialize-identity for a new node",
    )
}

#[derive(Deserialize, serde::Serialize)]
struct Rotation {
    previous: String,
    next: String,
    endpoint: Url,
    version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    earlier_candidate: Option<String>,
}

impl Rotation {
    fn committed(&self, identity: &IdentityData, version: u64) -> bool {
        (identity.public == self.next || self.earlier_candidate.as_ref() == Some(&identity.public))
            && (self.version == 0 || version > self.version)
    }
}

fn pending_rotation(home: &Path) -> io::Result<Option<Rotation>> {
    read_metadata(&home.join(IDENTITY_ROTATION))?
        .map(|json| serde_json::from_str(&json).map_err(io::Error::other))
        .transpose()
}

fn pin(home: &Path, public: &str) -> io::Result<()> {
    crate::credentials::write_private(&home.join(IDENTITY_PIN), public.as_bytes())
}

fn finish_rotation(home: &Path, public: &str) -> io::Result<()> {
    pin(home, public)?;
    remove_metadata(home, ROTATION_KEY)?;
    remove_metadata(home, IDENTITY_ROTATION)
}

fn rotation_key(home: &Path, rotation: &Rotation) -> io::Result<Option<IdentityData>> {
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

pub fn validate(settings: Option<&Settings>) -> io::Result<()> {
    Credentials::resolve(settings).map(|_| ())
}

impl Vault {
    pub fn configure(settings: Option<&Settings>) -> io::Result<Option<Self>> {
        let Some(Credentials {
            endpoint,
            token,
            versioned,
        }) = Credentials::resolve(settings)?
        else {
            return Ok(None);
        };
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|_| io::Error::other("could not initialize the Vault HTTP client"))?;
        Ok(Some(Self {
            client,
            endpoint,
            token,
            versioned,
        }))
    }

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

    fn stage_registration(&self, home: &Path, identity: &IdentityData) -> io::Result<()> {
        let pending = Zeroizing::new(
            serde_json::to_vec(&(self.endpoint.as_str(), identity.secret.as_str()))
                .map_err(io::Error::other)?,
        );
        crate::credentials::write_private(&home.join(REGISTRATION), &pending)
    }

    fn pending_registration(&self, home: &Path) -> io::Result<Option<IdentityData>> {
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

    fn request(&self, method: Method) -> reqwest::RequestBuilder {
        self.client
            .request(method, self.endpoint.clone())
            .header("X-Vault-Token", self.token.clone())
    }

    async fn read(&self) -> io::Result<Option<Record>> {
        let mut response = self.request(Method::GET).send().await.map_err(vault_io)?;
        match response.status() {
            StatusCode::NOT_FOUND => return Ok(None),
            StatusCode::OK => {}
            status => {
                return Err(io::Error::other(format!(
                    "Vault identity read returned {status}"
                )));
            }
        }
        let mut bytes = Zeroizing::new(Vec::new());
        while let Some(chunk) = response.chunk().await.map_err(vault_io)? {
            if chunk.len() > MAX_READ - bytes.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Vault identity record is too large",
                ));
            }
            bytes.extend_from_slice(&chunk);
        }
        #[derive(Deserialize)]
        struct Response<T> {
            data: T,
        }
        #[derive(Deserialize)]
        struct Versioned<T> {
            data: T,
            metadata: Version,
        }
        #[derive(Deserialize)]
        struct Version {
            version: u64,
        }
        #[derive(Deserialize)]
        struct Fields<'a> {
            secret: Option<&'a str>,
            public: Option<&'a str>,
        }
        let invalid =
            |_| io::Error::new(io::ErrorKind::InvalidData, "invalid Vault identity record");
        let (fields, version) = if self.versioned {
            let record = serde_json::from_slice::<Response<Versioned<Fields<'_>>>>(&bytes)
                .map_err(invalid)?
                .data;
            if record.metadata.version == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid Vault KV v2 record version",
                ));
            }
            (record.data, record.metadata.version)
        } else {
            (
                serde_json::from_slice::<Response<Fields<'_>>>(&bytes)
                    .map_err(invalid)?
                    .data,
                0,
            )
        };
        let identity = fields
            .secret
            .filter(|secret| !secret.is_empty())
            .map(|secret| IdentityData::parse(secret.as_bytes()))
            .transpose()?;
        Ok(Some(Record {
            identity,
            public: fields.public.map(str::to_owned),
            version,
        }))
    }

    async fn write_verified(&self, identity: &IdentityData, expected: u64) -> io::Result<Record> {
        #[derive(serde::Serialize)]
        struct Fields<'a> {
            secret: &'a str,
            public: &'a str,
        }
        #[derive(serde::Serialize)]
        struct Cas {
            cas: u64,
        }
        #[derive(serde::Serialize)]
        struct Versioned<'a> {
            options: Cas,
            data: Fields<'a>,
        }
        let fields = Fields {
            secret: &identity.secret,
            public: &identity.public,
        };
        let body = if self.versioned {
            serde_json::to_vec(&Versioned {
                options: Cas { cas: expected },
                data: fields,
            })
        } else {
            serde_json::to_vec(&fields)
        }
        .map_err(io::Error::other)?;
        let response = self
            .request(Method::POST)
            .header("Content-Type", "application/json")
            .body(body)
            .send()
            .await
            .map_err(vault_io)?;
        let status = response.status();
        if self.versioned && status == StatusCode::BAD_REQUEST {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Vault rejected the conditional identity write",
            ));
        }
        if !matches!(status, StatusCode::OK | StatusCode::NO_CONTENT) {
            return Err(io::Error::other(format!(
                "Vault identity write returned {status}"
            )));
        }
        if let Some(record) = self.read().await?.filter(|record| {
            record
                .identity
                .as_ref()
                .is_some_and(|remote| remote.secret == identity.secret)
                && record.public.as_deref() == Some(&identity.public)
                && (!self.versioned || record.version > expected)
        }) {
            Ok(record)
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Vault did not retain the complete identity",
            ))
        }
    }
}

fn vault_io(error: reqwest::Error) -> io::Error {
    if error.is_timeout() {
        io::Error::new(io::ErrorKind::TimedOut, "Vault request timed out")
    } else {
        io::Error::other("Vault request failed")
    }
}

pub struct SessionStore {
    pub disk: DirectoryStateStore,
    pub identity: Option<Arc<IdentityData>>,
    pub(super) peer_writes: crate::peer_cache::PeerWrites,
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
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use axum::extract::State;
    use axum::routing::get;
    use axum::{Json, Router};
    use serde_json::json;
    use tokio::net::TcpListener;
    use tokio::sync::Mutex;

    use super::*;

    #[test]
    fn unavailable_public_identity_keeps_the_saved_private_key() {
        let home = tempfile::tempdir().unwrap();
        let mut disk = DirectoryStateStore::open(home.path()).unwrap();
        let identity = IdentityData::from_identity(Identity::generate(None).unwrap()).unwrap();
        disk.save(
            StateKey::IdentitySecret,
            identity.bytes(StateKey::IdentitySecret),
        )
        .unwrap();
        let public = home.path().join("identity.public");
        std::fs::create_dir(&public).unwrap();

        let store = SessionStore {
            peer_writes: crate::peer_cache::PeerWrites::start(disk.try_clone().unwrap()).unwrap(),
            disk,
            identity: None,
        };
        let node = rusttier::Node::new(store, rusttier::NodeOptions::default(), 0).unwrap();
        assert_eq!(node.status().public_identity, identity.public);
        assert!(public.is_dir());
    }

    #[test]
    fn unavailable_planet_cache_uses_the_builtin_world() {
        let home = tempfile::tempdir().unwrap();
        let planet = home.path().join("planet");
        std::fs::create_dir(&planet).unwrap();
        let disk = DirectoryStateStore::open(home.path()).unwrap();
        let store = SessionStore {
            peer_writes: crate::peer_cache::PeerWrites::start(disk.try_clone().unwrap()).unwrap(),
            disk,
            identity: None,
        };
        let node = rusttier::Node::new(store, rusttier::NodeOptions::default(), 0).unwrap();
        assert_ne!(node.topology_status().unwrap().planet_world_id, 0);
        assert!(planet.is_dir());
    }

    #[tokio::test]
    #[ignore = "requires permission to bind a private loopback HTTP socket"]
    async fn backs_up_vault_collision_before_replacing_the_matching_identity() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct Fixture {
            record: Mutex<Value>,
            reject_write: AtomicBool,
            reads: AtomicUsize,
        }
        let identity = IdentityData::generate().await.unwrap();
        let original = json!({ "secret": &*identity.secret, "public": &identity.public });
        let fixture = Arc::new(Fixture {
            record: Mutex::new(original),
            reject_write: AtomicBool::new(false),
            reads: AtomicUsize::new(0),
        });
        let app = Router::new()
            .route(
                "/v1/cubbyhole/zerotier",
                get(|State(fixture): State<Arc<Fixture>>| async move {
                    fixture.reads.fetch_add(1, Ordering::Relaxed);
                    Json(json!({ "data": fixture.record.lock().await.clone() }))
                })
                .post(
                    |State(fixture): State<Arc<Fixture>>, Json(identity): Json<Value>| async move {
                        if fixture.reject_write.swap(false, Ordering::Relaxed) {
                            StatusCode::SERVICE_UNAVAILABLE
                        } else {
                            let mut record = fixture.record.lock().await;
                            if let Some(version) = record["metadata"]["version"].as_u64() {
                                if identity["options"]["cas"].as_u64() != Some(version) {
                                    return StatusCode::BAD_REQUEST;
                                }
                                // An equivalent write advanced KV v2 a second time.
                                *record = json!({ "data": identity["data"], "metadata": { "version": version + 2 } });
                            } else {
                                *record = identity;
                            }
                            StatusCode::NO_CONTENT
                        }
                    },
                ),
            )
            .with_state(fixture.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let vault = Vault {
            client: Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(2))
                .build()
                .unwrap(),
            endpoint: Url::parse(&format!(
                "http://{}/v1/{DEFAULT_PATH}",
                listener.local_addr().unwrap()
            ))
            .unwrap(),
            token: HeaderValue::from_static("local-fixture"),
            versioned: false,
        };
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let home = tempfile::tempdir().unwrap();
        pin(home.path(), &identity.public).unwrap();
        vault
            .replace_colliding_identity(home.path(), &identity)
            .await
            .unwrap();
        let backup = home.path().join("identity.secret.saved_after_collision");
        assert!(std::fs::read_to_string(&backup).unwrap() == *identity.secret);
        assert_eq!(backup.metadata().unwrap().permissions().mode() & 0o077, 0);
        let new = fixture.record.lock().await.clone();
        assert_ne!(new["public"].as_str(), Some(identity.public.as_str()));
        assert!(
            vault
                .replace_colliding_identity(home.path(), &identity)
                .await
                .is_err()
        );
        assert!(*fixture.record.lock().await == new);

        let active = IdentityData::parse(new["secret"].as_str().unwrap().as_bytes()).unwrap();
        fixture.reject_write.store(true, Ordering::Relaxed);
        assert!(
            vault
                .replace_colliding_identity(home.path(), &active)
                .await
                .is_err()
        );
        assert_eq!(
            pinned_identity(home.path()).unwrap().as_deref(),
            Some(active.public.as_str())
        );
        let previous_attempt = pending_rotation(home.path()).unwrap().unwrap();
        assert_ne!(previous_attempt.next, previous_attempt.previous);
        assert!(
            rotation_key(home.path(), &previous_attempt)
                .unwrap()
                .is_some()
        );
        assert!(*fixture.record.lock().await == new);
        let mut disk = DirectoryStateStore::open(home.path()).unwrap();
        let recovered = vault
            .prepare(home.path(), &mut disk)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(recovered.public, previous_attempt.next);
        assert_eq!(
            pinned_identity(home.path()).unwrap().unwrap(),
            recovered.public
        );
        assert!(pending_rotation(home.path()).unwrap().is_none());
        assert!(!home.path().join(ROTATION_KEY).exists());

        // Simulate a commit followed by interruption before updating the pin.
        let next = IdentityData::generate().await.unwrap();
        let rotation = Rotation {
            previous: recovered.public.clone(),
            next: next.public.clone(),
            endpoint: vault.endpoint.clone(),
            version: 0,
            earlier_candidate: None,
        };
        crate::credentials::write_private(
            &home.path().join(IDENTITY_ROTATION),
            &serde_json::to_vec(&rotation).unwrap(),
        )
        .unwrap();
        *fixture.record.lock().await = json!({"public": next.public, "secret": &*next.secret});
        let recovered = vault
            .prepare(home.path(), &mut disk)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(recovered.public, rotation.next);
        assert!(pending_rotation(home.path()).unwrap().is_none());

        let original = json!({"public": recovered.public, "secret": &*recovered.secret});
        *fixture.record.lock().await = json!({ "data": original, "metadata": { "version": 7 } });
        let vault = Vault {
            versioned: true,
            ..vault
        };
        let before = fixture.reads.load(Ordering::Relaxed);
        vault
            .replace_colliding_identity(home.path(), &recovered)
            .await
            .unwrap();
        let actual = fixture.record.lock().await.clone();
        assert_eq!(actual["metadata"]["version"].as_u64(), Some(9));
        assert_eq!(fixture.reads.load(Ordering::Relaxed), before + 2);
        assert_eq!(
            pinned_identity(home.path()).unwrap().as_deref(),
            actual["data"]["public"].as_str()
        );
        assert!(pending_rotation(home.path()).unwrap().is_none());
        server.abort();
    }
}
