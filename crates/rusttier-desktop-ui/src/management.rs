//! Keep management I/O off the UI thread and publish typed desktop state.

use std::error::Error;
use std::net::Ipv4Addr;
#[cfg(unix)]
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::time::Duration;

use hyper::{Method, body::Bytes};
use rusttier_management_client::ManagementClient;
use rusttier_management_client::probe::{ProbeResult, ProbeTarget};
use rusttier_management_client::service::{self, Operation, Status as ServiceStatus};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use tokio::sync::watch;

#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Status {
    pub address: String,
    pub online: bool,
    #[serde(default)]
    pub tcp_fallback_active: bool,
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Network {
    pub id: String,
    pub name: String,
    pub status: String,
    pub port_device_name: String,
    pub assigned_addresses: Vec<String>,
    #[serde(rename = "authenticationURL")]
    pub login_url: Option<String>,
    pub allow_managed: bool,
    pub allow_global: bool,
    pub allow_default: bool,
    #[serde(rename = "allowDNS")]
    pub allow_dns: bool,
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Peer {
    pub address: String,
    pub display_name: Option<String>,
    pub role: String,
    pub latency: i64,
    pub paths: Vec<PeerPath>,
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PeerPath {
    pub address: String,
    pub active: bool,
    pub expired: bool,
    pub preferred: bool,
    pub last_receive: u64,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Snapshot {
    pub status: Status,
    pub networks: Vec<Network>,
    pub peers: Arc<Vec<Peer>>,
    pub peer_error: Option<String>,
}

impl Snapshot {
    pub fn report(&self) -> String {
        let networks: Vec<_> = self
            .networks
            .iter()
            .map(|network| {
                json!({
                    "id": network.id,
                    "status": network.status,
                    "assignedAddresses": network.assigned_addresses,
                    "portDeviceName": network.port_device_name,
                    "allowManaged": network.allow_managed,
                    "allowGlobal": network.allow_global,
                    "allowDefault": network.allow_default,
                    "allowDNS": network.allow_dns,
                })
            })
            .collect();
        serde_json::to_string_pretty(&json!({
            "address": self.status.address,
            "online": self.status.online,
            "tcpFallbackActive": self.status.tcp_fallback_active,
            "networks": networks,
        }))
        .expect("diagnostic data is serializable")
    }
}

#[derive(Clone, Default, PartialEq)]
pub(crate) struct View {
    pub result: Option<Result<Snapshot, String>>,
    pub notice: Option<String>,
    pub service: Option<ServiceStatus>,
    pub startup: Option<service::StartupPolicy>,
    pub probe: Option<Result<ProbeResult, String>>,
}

#[derive(Clone)]
pub(crate) enum Action {
    Refresh,
    Peers(bool),
    Service(Operation),
    Probe(String, ProbeTarget),
    Join(String),
    Leave(String),
    Set {
        id: String,
        key: &'static str,
        value: bool,
    },
}

#[derive(Default)]
struct PeerCache {
    node: String,
    peers: Arc<Vec<Peer>>,
    error: Option<String>,
}

impl PeerCache {
    fn update(&mut self, node: &str, response: Option<Result<Vec<Peer>, String>>) {
        if self.node != node {
            *self = Self {
                node: node.to_owned(),
                ..Self::default()
            };
        }
        match response {
            Some(Ok(mut peers)) => {
                peers.sort_by(|left, right| {
                    (&left.display_name, &left.address).cmp(&(&right.display_name, &right.address))
                });
                if *self.peers != peers {
                    self.peers = Arc::new(peers);
                }
                self.error = None;
            }
            Some(Err(error)) => self.error = Some(error),
            None => {}
        }
    }
}

pub(crate) type ViewUpdates = watch::Receiver<Arc<View>>;
pub(crate) type Worker = (SyncSender<Action>, ViewUpdates);

pub(crate) fn start(state: PathBuf) -> std::io::Result<Worker> {
    let (send, receive) = mpsc::sync_channel(8);
    let (published, view) = watch::channel(Arc::new(View::default()));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    std::thread::Builder::new()
        .name("rusttier-desktop-management".into())
        .spawn(move || {
            let mut action = Action::Refresh;
            let mut include_peers = false;
            let mut peer_cache = PeerCache::default();
            let mut probe = None;
            loop {
                if let Action::Probe(ref id, target) = action {
                    let result = runtime
                        .block_on(async { connect(&state)?.probe_network(id, target).await })
                        .map_err(|error| error.to_string());
                    probe = Some(result);
                }
                if let Action::Peers(enabled) = action {
                    include_peers = enabled;
                }
                let operation = if let Action::Service(operation) = action {
                    Some(operation)
                } else {
                    None
                };
                let service_error = operation
                    .and_then(|operation| crate::platform::service_action(operation).err())
                    .map(|error| error.to_string());
                let service = service::operate(Operation::Status).ok();
                let startup = service::startup_policy().ok();
                let (result, notice) =
                    runtime.block_on(operate(&state, action, include_peers, &mut peer_cache));
                let next = View {
                    result: Some(result),
                    notice: service_error.or(notice),
                    service,
                    startup,
                    probe: probe.clone(),
                };
                published.send_if_modified(|previous| {
                    if **previous == next {
                        return false;
                    }
                    *previous = Arc::new(next);
                    true
                });
                action = match receive.recv_timeout(Duration::from_secs(4)) {
                    Ok(action) => action,
                    Err(RecvTimeoutError::Timeout) => Action::Refresh,
                    Err(RecvTimeoutError::Disconnected) => return,
                };
            }
        })?;
    Ok((send, view))
}

fn connect(state: &Path) -> Result<ManagementClient, Box<dyn Error>> {
    #[cfg(unix)]
    if state == rusttier_management_client::default_state_dir() {
        #[cfg(target_os = "macos")]
        let socket = "/var/run/rusttier-one/management.sock";
        #[cfg(target_os = "linux")]
        let socket = "/run/rusttier-one/management.sock";
        if Path::new(socket)
            .symlink_metadata()
            .is_ok_and(|file| file.file_type().is_socket())
        {
            return Ok(ManagementClient::from_unix_socket(socket.into(), 0));
        }
    }
    #[cfg(windows)]
    let token = crate::credential::get(state)?;
    #[cfg(windows)]
    let token = token.as_deref().map(String::as_str);
    #[cfg(unix)]
    let token = None;
    ManagementClient::from_credentials(Ipv4Addr::LOCALHOST.into(), state, None, token)
}

async fn operate(
    state: &Path,
    action: Action,
    include_peers: bool,
    peer_cache: &mut PeerCache,
) -> (Result<Snapshot, String>, Option<String>) {
    let client = match connect(state) {
        Ok(client) => client,
        Err(error) => {
            let error = error.to_string();
            let notice = (!matches!(action, Action::Refresh)).then(|| error.clone());
            return (Err(error), notice);
        }
    };
    let notice = change(&client, action)
        .await
        .err()
        .map(|error| error.to_string());
    let snapshot = async {
        let status: Status = request(&client, Method::GET, "/status", None).await?;
        let mut networks: Vec<Network> = request(&client, Method::GET, "/network", None).await?;
        networks.retain(|network| is_network_id(&network.id));
        networks.sort_by(|left, right| (&left.name, &left.id).cmp(&(&right.name, &right.id)));
        let response = if include_peers {
            Some(
                request(&client, Method::GET, "/peer?names=true", None)
                    .await
                    .map_err(|error| error.to_string()),
            )
        } else {
            None
        };
        peer_cache.update(&status.address, response);
        Ok::<_, Box<dyn Error>>(Snapshot {
            status,
            networks,
            peers: peer_cache.peers.clone(),
            peer_error: peer_cache.error.clone(),
        })
    }
    .await
    .map_err(|error| error.to_string());
    (snapshot, notice)
}

async fn change(client: &ManagementClient, action: Action) -> Result<(), Box<dyn Error>> {
    let (method, id, body) = match action {
        Action::Refresh | Action::Peers(_) | Action::Service(_) | Action::Probe(_, _) => {
            return Ok(());
        }
        Action::Join(id) => (Method::POST, id, None),
        Action::Leave(id) => (Method::DELETE, id, None),
        Action::Set { id, key, value } => (Method::POST, id, Some(json!({ (key): value }))),
    };
    if !is_network_id(&id) {
        return Err("Enter a 16-digit hexadecimal network ID.".into());
    }
    request::<Value>(client, method, &format!("/network/{id}"), body).await?;
    Ok(())
}

async fn request<T: DeserializeOwned>(
    client: &ManagementClient,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> Result<T, Box<dyn Error>> {
    let body = body
        .as_ref()
        .map(serde_json::to_vec)
        .transpose()?
        .map(Bytes::from);
    let response = client
        .request_success(client.request(method, path, body)?)
        .await?;
    Ok(serde_json::from_slice(&response)?)
}

pub(crate) fn is_network_id(id: &str) -> bool {
    id.len() == 16 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_request_failure_keeps_last_success_for_the_same_node() {
        let mut cache = PeerCache::default();
        let peer = |address: &str| Peer {
            address: address.into(),
            display_name: None,
            role: "LEAF".into(),
            latency: -1,
            paths: Vec::new(),
        };
        cache.update("node-a", Some(Ok(vec![peer("0123456789")])));
        let first = Arc::clone(&cache.peers);
        cache.update("node-a", Some(Err("timed out".into())));
        assert!(Arc::ptr_eq(&first, &cache.peers));
        assert_eq!(cache.error.as_deref(), Some("timed out"));
        cache.update("node-a", Some(Ok(vec![peer("0123456789")])));
        assert!(Arc::ptr_eq(&first, &cache.peers));
        assert!(cache.error.is_none());
        cache.update("node-a", Some(Ok(vec![])));
        assert!(cache.peers.is_empty());
        cache.update("node-a", Some(Ok(vec![peer("9876543210")])));
        cache.update("node-b", Some(Err("timed out".into())));
        assert!(cache.peers.is_empty());
    }
}
