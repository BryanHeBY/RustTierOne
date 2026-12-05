//! Exercise identity recovery and node state fallback with a local Vault test server.

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use reqwest::StatusCode;
use rusttier::Identity;
use serde_json::{Value, json};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use super::settings::DEFAULT_PATH;
use super::*;

#[test]
fn unavailable_public_identity_keeps_the_saved_private_key() {
    let home = tempfile::tempdir().unwrap();
    let mut disk = DirectoryStateStore::open(home.path()).unwrap();
    let identity = IdentityData::from_identity(Identity::generate(None).unwrap()).unwrap();
    disk.save(StateKey::IdentitySecret, Some(identity.secret.as_bytes()))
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
    #[cfg(unix)]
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
