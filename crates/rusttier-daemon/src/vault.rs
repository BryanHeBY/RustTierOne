//! Store node identities in Vault and reconcile remote keys with the local state directory.

use std::io;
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
    let address = |url: Option<&Value>| {
        let address = url.and_then(Value::as_str).unwrap_or_default();
        let address = if address.is_empty() {
            std::env::var("VAULT_ADDR").unwrap_or_default()
        } else {
            address.to_owned()
        };
        Url::parse(&address).ok().map(|url| url.origin())
    };
    let previous_origin = address(previous.get("vaultURL"));
    let same_origin = previous_origin.is_some() && previous_origin == address(next.get("vaultURL"));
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
}

struct Credentials {
    endpoint: Url,
    token: HeaderValue,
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
}

impl Credentials {
    fn resolve(settings: Option<&Settings>) -> io::Result<Option<Self>> {
        let explicit = settings.is_some();
        let defaults = Settings::default();
        let settings = settings.unwrap_or(&defaults);
        let select = |name: &str, value: &str| {
            std::env::var(name)
                .ok()
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| value.to_owned())
        };
        let address = select("VAULT_ADDR", &settings.address);
        let token = Zeroizing::new(select("VAULT_TOKEN", &settings.token));
        if !explicit && address.is_empty() {
            return Ok(None);
        }
        if address.is_empty() || token.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Vault address and token are required",
            ));
        }
        let mut path = select("VAULT_PATH", &settings.path);
        if path.is_empty() {
            path = DEFAULT_PATH.into();
        }
        let bad_address = || io::Error::new(io::ErrorKind::InvalidInput, "invalid Vault address");
        let mut endpoint = Url::parse(&address).map_err(|_| bad_address())?;
        if !matches!(endpoint.scheme(), "http" | "https")
            || endpoint.host().is_none()
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
        {
            return Err(bad_address());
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
            .map_err(|_| bad_address())?
            .pop_if_empty()
            .push("v1")
            .extend(path.split('/'));
        let mut token = HeaderValue::from_str(&token)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid Vault token"))?;
        token.set_sensitive(true);
        Ok(Some(Self { endpoint, token }))
    }
}

pub fn validate(settings: Option<&Settings>) -> io::Result<()> {
    Credentials::resolve(settings).map(|_| ())
}

impl Vault {
    pub fn configure(settings: Option<&Settings>) -> io::Result<Option<Self>> {
        let Some(Credentials { endpoint, token }) = Credentials::resolve(settings)? else {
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
        }))
    }

    pub async fn prepare(
        &self,
        disk: &mut DirectoryStateStore,
    ) -> io::Result<Option<Arc<IdentityData>>> {
        let local = disk
            .load_prefix(StateKey::IdentitySecret, MAX_LOCAL_IDENTITY_LEN + 1)?
            .filter(|bytes| !bytes.is_empty())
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
        let record = match self.read().await {
            Ok(record) => record,
            Err(error) if error.kind() != io::ErrorKind::InvalidData && local.is_some() => {
                eprintln!(
                    "rusttier-one is using its existing local identity after a Vault read failure: {error}"
                );
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let (identity, needs_write) = match record {
            Some(Record {
                identity: Some(identity),
                public,
            }) => {
                if local
                    .as_ref()
                    .is_some_and(|local| local.secret != identity.secret)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Vault and local identities differ",
                    ));
                }
                let repair = public.as_deref() != Some(&identity.public);
                (identity, repair)
            }
            Some(Record {
                identity: None,
                public,
            }) => {
                let identity = local.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData,
                    "Vault contains an incomplete identity and the local private key is missing"))?;
                if public.as_deref() != Some(&identity.public) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Vault and local identities differ",
                    ));
                }
                (identity, true)
            }
            None => (
                match local {
                    Some(identity) => identity,
                    None => IdentityData::generate().await?,
                },
                true,
            ),
        };
        if needs_write && let Err(error) = self.write_verified(&identity).await {
            if error.kind() != io::ErrorKind::InvalidData && has_local {
                eprintln!(
                    "rusttier-one is using its existing local identity after a Vault write failure: {error}"
                );
                return Ok(None);
            }
            return Err(error);
        }
        // Retire the local copies after the complete identity is confirmed in Vault.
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
        let remote = self.read().await?.and_then(|record| record.identity);
        if !remote.is_some_and(|identity| identity.secret == active.secret) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Vault identity changed during collision recovery",
            ));
        }
        self.write_verified(&IdentityData::generate().await?).await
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
        struct Response<'a> {
            #[serde(borrow)]
            data: Fields<'a>,
        }
        #[derive(Deserialize)]
        struct Fields<'a> {
            secret: Option<&'a str>,
            public: Option<&'a str>,
        }
        let fields = serde_json::from_slice::<Response<'_>>(&bytes)
            .map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid Vault identity record")
            })?
            .data;
        let identity = fields
            .secret
            .filter(|secret| !secret.is_empty())
            .map(|secret| IdentityData::parse(secret.as_bytes()))
            .transpose()?;
        Ok(Some(Record {
            identity,
            public: fields.public.map(str::to_owned),
        }))
    }

    async fn write_verified(&self, identity: &IdentityData) -> io::Result<()> {
        #[derive(serde::Serialize)]
        struct Fields<'a> {
            secret: &'a str,
            public: &'a str,
        }
        let body = serde_json::to_vec(&Fields {
            secret: &identity.secret,
            public: &identity.public,
        })
        .map_err(io::Error::other)?;
        let response = self
            .request(Method::POST)
            .header("Content-Type", "application/json")
            .body(body)
            .send()
            .await
            .map_err(vault_io)?;
        let status = response.status();
        if !matches!(status, StatusCode::OK | StatusCode::NO_CONTENT) {
            return Err(io::Error::other(format!(
                "Vault identity write returned {status}"
            )));
        }
        if self.read().await?.is_some_and(|record| {
            record
                .identity
                .is_some_and(|remote| remote.secret == identity.secret)
                && record.public.as_deref() == Some(&identity.public)
        }) {
            Ok(())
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
        let identity = IdentityData::generate().await.unwrap();
        let original = json!({ "secret": &*identity.secret, "public": &identity.public });
        let record = Arc::new(Mutex::new(original));
        let app = Router::new().route("/v1/cubbyhole/zerotier", get(|State(record): State<Arc<Mutex<Value>>>| async move {
            Json(json!({ "data": record.lock().await.clone() }))
        }).post(|State(record): State<Arc<Mutex<Value>>>, Json(identity): Json<Value>| async move {
            *record.lock().await = identity;
            StatusCode::NO_CONTENT
        })).with_state(record.clone());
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
        };
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let home = tempfile::tempdir().unwrap();
        vault
            .replace_colliding_identity(home.path(), &identity)
            .await
            .unwrap();
        let backup = home.path().join("identity.secret.saved_after_collision");
        assert!(std::fs::read_to_string(&backup).unwrap() == *identity.secret);
        assert_eq!(backup.metadata().unwrap().permissions().mode() & 0o077, 0);
        let new = record.lock().await.clone();
        assert_ne!(new["public"].as_str(), Some(identity.public.as_str()));
        assert!(
            vault
                .replace_colliding_identity(home.path(), &identity)
                .await
                .is_err()
        );
        assert!(*record.lock().await == new);
        server.abort();
    }
}
