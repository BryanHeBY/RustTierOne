//! Keep management I/O off the Windows message loop and publish menu data.

use std::error::Error;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hyper::{Method, body::Bytes};
use rusttier_management_client::ManagementClient;
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};

#[derive(Clone, Deserialize)]
pub(crate) struct Status {
    pub address: String,
    pub online: bool,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Network {
    pub id: String,
    pub name: String,
    pub status: String,
    #[serde(rename = "authenticationURL")]
    pub login_url: Option<String>,
    pub allow_managed: bool,
    pub allow_global: bool,
    pub allow_default: bool,
    #[serde(rename = "allowDNS")]
    pub allow_dns: bool,
}

#[derive(Clone)]
pub(crate) struct Snapshot {
    pub status: Status,
    pub networks: Vec<Network>,
}

#[derive(Default)]
pub(crate) struct View {
    pub result: Option<Result<Snapshot, String>>,
    pub notice: Option<String>,
}

#[derive(Clone)]
pub(crate) enum Action {
    Refresh,
    Join(String),
    Leave(String),
    Set {
        id: String,
        key: &'static str,
        value: bool,
    },
}

pub(crate) fn start(state: PathBuf) -> std::io::Result<(SyncSender<Action>, Arc<Mutex<View>>)> {
    let (send, receive) = mpsc::sync_channel(8);
    let view = Arc::new(Mutex::new(View::default()));
    let published = Arc::clone(&view);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    std::thread::Builder::new()
        .name("rusttier-desktop-management".into())
        .spawn(move || {
            let mut action = Action::Refresh;
            loop {
                let (result, notice) = runtime.block_on(operate(&state, action));
                {
                    let mut view = published.lock().unwrap();
                    view.result = Some(result);
                    if notice.is_some() {
                        view.notice = notice;
                    }
                }
                action = match receive.recv_timeout(Duration::from_secs(4)) {
                    Ok(action) => action,
                    Err(RecvTimeoutError::Timeout) => Action::Refresh,
                    Err(RecvTimeoutError::Disconnected) => return,
                };
            }
        })?;
    Ok((send, view))
}

async fn operate(state: &Path, action: Action) -> (Result<Snapshot, String>, Option<String>) {
    let client = (|| {
        let token = crate::credential::get(state)?;
        ManagementClient::from_credentials(
            Ipv4Addr::LOCALHOST.into(),
            state,
            None,
            token.as_ref().map(|token| token.as_str()),
        )
    })();
    let client = match client {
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
        let status = request(&client, Method::GET, "/status", None).await?;
        let mut networks: Vec<Network> = request(&client, Method::GET, "/network", None).await?;
        networks.retain(|network| is_network_id(&network.id));
        networks.sort_by(|left, right| (&left.name, &left.id).cmp(&(&right.name, &right.id)));
        Ok::<_, Box<dyn Error>>(Snapshot { status, networks })
    }
    .await
    .map_err(|error| error.to_string());
    (snapshot, notice)
}

async fn change(client: &ManagementClient, action: Action) -> Result<(), Box<dyn Error>> {
    let (method, id, body) = match action {
        Action::Refresh => return Ok(()),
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
