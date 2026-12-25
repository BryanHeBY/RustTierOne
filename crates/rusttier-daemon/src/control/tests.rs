//! Exercise authenticated management routes against a detached native node.

use std::{fs, future, io};

use axum::body::{Body, to_bytes};
use rusttier::{
    DirectoryStateStore, IncomingPacket, NodeOptions, NodeRuntime, OutgoingPacket, WireTransport,
};
use tower::ServiceExt;

use super::*;

const TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaa";
const NETWORK: &str = "/network/123456789a000001";

struct Detached;

impl WireTransport for Detached {
    async fn receive(&self, _: &mut [u8]) -> io::Result<IncomingPacket> {
        future::pending().await
    }

    async fn send(&self, _: OutgoingPacket) -> io::Result<()> {
        Ok(())
    }
}

async fn call(app: &Router, method: &str, path: &str, body: &str) -> (StatusCode, Option<Value>) {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header("x-zt1-auth", TOKEN)
        .header("content-type", "application/json")
        .body(Body::from(body.to_owned()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 8192).await.unwrap();
    (status, serde_json::from_slice(&body).ok())
}

#[tokio::test]
async fn control_authenticates_and_manages_native_membership() {
    let dir = tempfile::tempdir().unwrap();
    let store = DirectoryStateStore::open(dir.path()).unwrap();
    let runtime = NodeRuntime::start(store, Detached, NodeOptions::default())
        .await
        .unwrap();
    let node = runtime.handle();
    let policies = NetworkPolicies::open(dir.path()).unwrap();
    let app = router(
        node.clone(),
        TOKEN,
        TapStates::default(),
        policies,
        TransportStatus::test_fixture(9993),
        LocalManagement {
            home_dir: dir.path().to_owned(),
            config: Arc::default(),
            bind_override: None,
            sso: None,
            mutations: Default::default(),
            #[cfg(feature = "moon-endpoints")]
            moon_probe: None,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            policy_rules: None,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            port_forward: None,
        },
    );

    for candidate in [None, Some("baaaaaaaaaaaaaaaaaaaaaaa")] {
        let mut request = Request::builder().method("POST").uri(NETWORK);
        if let Some(candidate) = candidate {
            request = request.header("x-zt1-auth", candidate);
        }
        let denied = app
            .clone()
            .oneshot(request.body(Body::from("{}")).unwrap())
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        call(&app, "GET", "/network", "").await,
        (StatusCode::OK, Some(json!([])))
    );
    assert_eq!(
        call(&app, "POST", "/network/+23456789a000001", "{}")
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let (status, body) = call(&app, "GET", "/status", "").await;
    assert_eq!(status, StatusCode::OK);
    let body = body.unwrap();
    assert_eq!(body["address"], node.id().to_string());
    assert_eq!(body["version"], "1.16.2");
    assert_eq!(call(&app, "GET", "/peer", "").await.0, StatusCode::OK);
    assert_eq!(
        call(&app, "GET", "/peer?names=true&ips=true", "").await.0,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &app,
            "GET",
            "/peer?names=true&ips=true&speedTestNetworks=true",
            ""
        )
        .await
        .0,
        StatusCode::OK
    );
    {
        let path = "/peer/123456789a/network-ips";
        if cfg!(feature = "peer-network-ips") {
            let unauthed = Request::builder()
                .method("POST")
                .uri(path)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"networkId":"123456789a000001"}"#))
                .unwrap();
            assert_eq!(
                app.clone().oneshot(unauthed).await.unwrap().status(),
                StatusCode::UNAUTHORIZED
            );
            assert_eq!(
                call(&app, "POST", path, "{").await.0,
                StatusCode::BAD_REQUEST
            );
            assert_eq!(
                call(
                    &app,
                    "POST",
                    path,
                    r#"{"networkId":"123456789a000001","extra":true}"#
                )
                .await
                .0,
                StatusCode::UNPROCESSABLE_ENTITY
            );
            assert_eq!(
                call(&app, "POST", path, r#"{"networkId":"bad"}"#).await.0,
                StatusCode::BAD_REQUEST
            );
            assert_eq!(
                call(&app, "POST", path, r#"{"networkId":"0000000000000000"}"#)
                    .await
                    .0,
                StatusCode::BAD_REQUEST
            );
            assert_eq!(
                call(
                    &app,
                    "POST",
                    "/peer/0000000000/network-ips",
                    r#"{"networkId":"123456789a000001"}"#
                )
                .await
                .0,
                StatusCode::NOT_FOUND
            );
            assert_eq!(
                call(
                    &app,
                    "POST",
                    "/peer/bad/network-ips",
                    r#"{"networkId":"123456789a000001"}"#
                )
                .await
                .0,
                StatusCode::NOT_FOUND
            );
            assert_eq!(
                call(&app, "POST", path, r#"{"networkId":"123456789a000001"}"#).await,
                (StatusCode::OK, Some(json!({"requested": false})))
            );
        } else {
            assert_eq!(
                call(&app, "POST", path, r#"{"networkId":"123456789a000001"}"#)
                    .await
                    .0,
                StatusCode::NOT_FOUND
            );
        }
    }
    assert_eq!(call(&app, "GET", "/moon", "").await.0, StatusCode::OK);
    let unauthed = Request::builder()
        .uri("/capabilities")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(unauthed).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&app, "GET", "/capabilities", "").await,
        (
            StatusCode::OK,
            Some(json!({
                "moonEndpoints": cfg!(feature = "moon-endpoints"),
                "peerDisplayNames": cfg!(feature = "peer-display-names"),
                "peerNetworkIps": cfg!(feature = "peer-network-ips"),
                "networkProbe": cfg!(feature = "network-probe"),
                "peerSpeedTest": cfg!(feature = "peer-speed-test"),
                "linuxSplitDns": cfg!(all(target_os = "linux", feature = "linux-split-dns")),
                "perAppRouting": false,
                "portForwarding": false
            }))
        )
    );
    for (path, enabled) in [
        (
            "/moon/000000123456789a/probe",
            cfg!(feature = "moon-endpoints"),
        ),
        (
            "/network/123456789a000001/probe",
            cfg!(feature = "network-probe"),
        ),
        (
            "/peer/123456789a/speed-test",
            cfg!(feature = "peer-speed-test"),
        ),
        (
            "/peer/123456789a/speed-test/support",
            cfg!(feature = "peer-speed-test"),
        ),
        (
            "/moon/000000123456789a/speed-test",
            cfg!(all(feature = "moon-endpoints", feature = "peer-speed-test")),
        ),
        (
            "/peer/123456789a/measurement",
            cfg!(feature = "peer-speed-test"),
        ),
        (
            "/moon/000000123456789a/measurement",
            cfg!(all(feature = "moon-endpoints", feature = "peer-speed-test")),
        ),
    ] {
        assert_eq!(
            call(&app, "POST", path, "{").await.0,
            if enabled {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::NOT_FOUND
            }
        );
    }
    #[cfg(feature = "peer-speed-test")]
    assert_eq!(
        call(&app, "POST", "/peer/123456789a/speed-test", "{}").await,
        (
            StatusCode::OK,
            Some(json!({"outcome": "shared-network-required"}))
        )
    );
    #[cfg(feature = "peer-speed-test")]
    {
        use rusttier_management_client::peer_speed_test::{
            PeerMeasurementEvent, PeerMeasurementReply, PeerSpeedTestEvent, PeerSpeedTestReply,
            SPEED_TEST_STREAM_CONTENT_TYPE,
        };
        for path in [
            "/peer/123456789a/speed-test",
            "/peer/123456789a/measurement",
        ] {
            for token in [None, Some(TOKEN)] {
                let mut request = Request::builder()
                    .method("POST")
                    .uri(path)
                    .header("content-type", "application/json")
                    .header("accept", SPEED_TEST_STREAM_CONTENT_TYPE);
                if let Some(token) = token {
                    request = request.header("x-zt1-auth", token);
                }
                let response = app
                    .clone()
                    .oneshot(
                        request
                            .body(Body::from(if path.ends_with("/measurement") {
                                r#"{"mode":"ping","request":{}}"#
                            } else {
                                "{}"
                            }))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                if token.is_none() {
                    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
                } else {
                    assert_eq!(response.status(), StatusCode::OK);
                    assert_eq!(
                        response.headers()["content-type"],
                        SPEED_TEST_STREAM_CONTENT_TYPE
                    );
                    let bytes = to_bytes(response.into_body(), 8192).await.unwrap();
                    if path.ends_with("/measurement") {
                        assert_eq!(
                            serde_json::from_slice::<PeerMeasurementEvent>(&bytes).unwrap(),
                            PeerMeasurementEvent::Result {
                                reply: PeerMeasurementReply::SharedNetworkRequired
                            }
                        );
                    } else {
                        assert_eq!(
                            serde_json::from_slice::<PeerSpeedTestEvent>(&bytes).unwrap(),
                            PeerSpeedTestEvent::Result {
                                reply: PeerSpeedTestReply::SharedNetworkRequired
                            }
                        );
                    }
                }
            }
        }
    }
    #[cfg(feature = "peer-speed-test")]
    {
        let path = "/peer/123456789a/speed-test/support";
        assert_eq!(
            call(&app, "POST", path, "{}").await,
            (
                StatusCode::OK,
                Some(json!({"status": "shared-network-required"}))
            )
        );
        assert_eq!(
            call(&app, "POST", path, r#"{"networkId":"123456789a000001"}"#).await,
            (StatusCode::OK, Some(json!({"status": "unauthorized"})))
        );
    }
    assert_eq!(
        call(&app, "GET", "/config/peer-names", "").await.0,
        if cfg!(feature = "peer-display-names") {
            StatusCode::OK
        } else {
            StatusCode::NOT_FOUND
        }
    );

    for body in ["{", "[]", r#"{"allowDefault":"true"}"#] {
        let (status, response) = call(&app, "POST", NETWORK, body).await;
        assert_eq!(status, StatusCode::OK);
        let response = response.unwrap();
        assert_eq!(response["nwid"], "123456789a000001");
        assert_eq!(response["allowDefault"], false);
    }
    assert_eq!(call(&app, "GET", NETWORK, "").await.0, StatusCode::OK);
    #[cfg(feature = "network-probe")]
    {
        let (status, probe) = call(
            &app,
            "POST",
            &format!("{NETWORK}/probe"),
            r#"{"address":"192.0.2.4","port":443}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(probe.unwrap()["outcome"], "unavailable");
    }
    let (status, paused) = call(
        &app,
        "PUT",
        &format!("{NETWORK}/enabled"),
        r#"{"enabled":false}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let paused = paused.unwrap();
    assert_eq!(paused["status"], "PAUSED");
    assert_eq!(paused["enabled"], false);
    assert!(node.memberships().borrow().is_empty());
    let (_, policy) = call(&app, "POST", NETWORK, r#"{"allowDefault":true}"#).await;
    let policy = policy.unwrap();
    assert_eq!(policy["enabled"], false);
    assert_eq!(policy["allowDefault"], true);
    let (status, resumed) = call(&app, "PUT", "/network/enabled", r#"{"enabled":true}"#).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(resumed.unwrap()[0]["enabled"], true);
    let (status, paused) = call(&app, "PUT", "/network/enabled", r#"{"enabled":false}"#).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(paused.unwrap()[0]["status"], "PAUSED");
    assert_eq!(
        call(&app, "DELETE", NETWORK, "").await,
        (StatusCode::OK, Some(json!({"result": true})))
    );
    assert_eq!(
        call(&app, "GET", NETWORK, "").await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(&app, "DELETE", NETWORK, "").await,
        (StatusCode::OK, Some(json!({})))
    );

    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn control_serializes_settings_updates_and_reports_write_errors() {
    let dir = tempfile::tempdir().unwrap();
    let store = DirectoryStateStore::open(dir.path()).unwrap();
    let runtime = NodeRuntime::start(store, Detached, NodeOptions::default())
        .await
        .unwrap();
    let node = runtime.handle();
    let app = router(
        node.clone(),
        TOKEN,
        TapStates::default(),
        NetworkPolicies::open(dir.path()).unwrap(),
        TransportStatus::test_fixture(9993),
        LocalManagement {
            home_dir: dir.path().to_owned(),
            config: Arc::default(),
            bind_override: None,
            sso: None,
            mutations: Default::default(),
            #[cfg(feature = "moon-endpoints")]
            moon_probe: None,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            policy_rules: None,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            port_forward: None,
        },
    );
    let path = "/config/settings";
    let file = dir.path().join("local.conf");
    for body in [
        "[",
        "[]",
        r#"{"allowSecondaryPort":[]}"#,
        r#"{"secondaryPort":"65536"}"#,
        r#"{"tcpFallbackRelay":"invalid"}"#,
    ] {
        assert_eq!(
            call(&app, "POST", path, body).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    assert!(!file.exists());

    fs::create_dir(&file).unwrap();
    let secondary = r#"{"allowSecondaryPort":"off"}"#;
    assert_eq!(
        call(&app, "POST", path, secondary).await.0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(call(&app, "GET", "/config", "").await.1, Some(json!({})));
    fs::remove_dir(&file).unwrap();

    let (first, second) = tokio::join!(
        call(&app, "POST", path, secondary),
        call(&app, "PUT", path, r#"{"extension":{"value":1}}"#),
    );
    assert_eq!(first, (StatusCode::OK, Some(json!({}))));
    assert_eq!(second, first);
    let expected = json!({"settings": {"allowSecondaryPort": "off", "extension": {"value": 1}}});
    assert_eq!(
        call(&app, "GET", "/config", "").await.1,
        Some(expected.clone())
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(&file).unwrap()).unwrap(),
        expected
    );
    #[cfg(feature = "peer-display-names")]
    {
        let names = "/config/peer-names";
        let (published, alias_one, alias_two) = tokio::join!(
            call(
                &app,
                "PATCH",
                names,
                r#"{"kind":"displayName","name":"Desk"}"#
            ),
            call(
                &app,
                "PATCH",
                names,
                r#"{"kind":"peerAlias","id":"ABCDEF1234","name":"Desk"}"#
            ),
            call(
                &app,
                "PATCH",
                names,
                r#"{"kind":"peerAlias","id":"abcdef1235","name":"Desk"}"#
            ),
        );
        assert_eq!([published.0, alias_one.0, alias_two.0], [StatusCode::OK; 3]);
        assert_eq!(
            call(&app, "GET", names, "").await.1,
            Some(json!({
                "displayName": "Desk", "peerAliases": {"abcdef1234": "Desk", "abcdef1235": "Desk"}
            }))
        );
        let live_names = node.peer_name_settings().await.unwrap();
        assert_eq!(live_names.display_name(), Some("Desk"));
        assert_eq!(
            live_names.aliases().get(&0xabcdef1234).map(String::as_str),
            Some("Desk")
        );
        assert_eq!(
            live_names.aliases().get(&0xabcdef1235).map(String::as_str),
            Some("Desk")
        );
        assert_eq!(
            call(&app, "PATCH", names, r#"{"kind":"displayName"}"#)
                .await
                .0,
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            call(
                &app,
                "PATCH",
                names,
                r#"{"kind":"displayName","name":"bad\nname"}"#
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            call(
                &app,
                "PATCH",
                names,
                r#"{"kind":"peerAlias","id":"ABCDEF1234","name":null}"#
            )
            .await
            .0,
            StatusCode::OK
        );
        let disk = serde_json::from_slice::<Value>(&fs::read(&file).unwrap()).unwrap();
        assert_eq!(
            disk["settings"]["extension"],
            expected["settings"]["extension"]
        );
        assert_eq!(disk["settings"]["displayName"], "Desk");
        assert_eq!(
            disk["settings"]["peerAliases"],
            json!({"abcdef1235": "Desk"})
        );
        let live_names = node.peer_name_settings().await.unwrap();
        assert_eq!(live_names.display_name(), Some("Desk"));
        assert!(!live_names.aliases().contains_key(&0xabcdef1234));
        assert_eq!(
            live_names.aliases().get(&0xabcdef1235).map(String::as_str),
            Some("Desk")
        );
    }
    #[cfg(feature = "peer-speed-test")]
    {
        let path = "/config/peer-speed-test-responder";
        for method in ["GET", "PATCH"] {
            let request = Request::builder()
                .method(method)
                .uri(path)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"enabled":false}"#))
                .unwrap();
            assert_eq!(
                app.clone().oneshot(request).await.unwrap().status(),
                StatusCode::UNAUTHORIZED
            );
        }
        assert_eq!(
            call(&app, "GET", path, "").await,
            (StatusCode::OK, Some(json!({"enabled": true})))
        );
        for invalid in [
            r#"{}"#,
            r#"{"enabled": "false"}"#,
            r#"{"enabled": null}"#,
            r#"{"enabled": true, "other": 0}"#,
        ] {
            assert_eq!(
                call(&app, "PATCH", path, invalid).await.0,
                StatusCode::UNPROCESSABLE_ENTITY
            );
        }
        assert_eq!(
            call(&app, "PATCH", path, r#"{"enabled":false}"#).await,
            (StatusCode::OK, Some(json!({"enabled": false})))
        );
        assert_eq!(
            call(&app, "GET", path, "").await,
            (StatusCode::OK, Some(json!({"enabled": false})))
        );
        let (reopened, disk) = crate::config::LocalConfig::load(dir.path(), None).unwrap();
        assert_eq!(
            disk["settings"]["extension"],
            expected["settings"]["extension"]
        );
        assert_eq!(disk["settings"]["peerSpeedTestResponder"], false);
        assert!(!reopened.settings.peer_speed_test_responder());
        let startup = crate::reload::LiveSettings::parse(&reopened, dir.path(), None).unwrap();
        assert!(!startup.options.peer_speed_test_responder);
        assert_eq!(
            call(
                &app,
                "POST",
                "/config/settings",
                r#"{"peerSpeedTestResponder":null}"#
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
    }
    let limit = crate::config::LocalConfig::MAX_FILE_BYTES as usize;
    let near_limit = format!("{{\"extension\":\"{}\"}}", "a".repeat(limit - 128));
    fs::write(&file, near_limit).unwrap();
    assert_eq!(call(&app, "POST", path, secondary).await.0, StatusCode::OK);
    crate::config::LocalConfig::load(dir.path(), None).unwrap();
    let saved = fs::read(&file).unwrap();
    let oversize = json!({"padding": "a".repeat(128)}).to_string();
    assert_eq!(
        call(&app, "POST", path, &oversize).await.0,
        StatusCode::PAYLOAD_TOO_LARGE,
    );
    assert_eq!(fs::read(&file).unwrap(), saved);
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn moon_operations_report_pending_seed_requests() {
    let dir = tempfile::tempdir().unwrap();
    let policies = NetworkPolicies::open(dir.path()).unwrap();
    let store = DirectoryStateStore::open(dir.path()).unwrap();
    let runtime = NodeRuntime::start(store, Detached, NodeOptions::default())
        .await
        .unwrap();
    let app = router(
        runtime.handle(),
        TOKEN,
        TapStates::default(),
        policies,
        TransportStatus::test_fixture(9993),
        LocalManagement {
            home_dir: dir.path().to_owned(),
            config: Arc::default(),
            bind_override: None,
            sso: None,
            mutations: Default::default(),
            #[cfg(feature = "moon-endpoints")]
            moon_probe: None,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            policy_rules: None,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            port_forward: None,
        },
    );
    let path = "/moon/0123456789";

    assert_eq!(
        call(&app, "GET", "/moon", "").await,
        (StatusCode::OK, Some(json!([])))
    );
    assert_eq!(
        call(&app, "POST", path, "{\"seed\":7}").await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(&app, "POST", path, "{}").await,
        (StatusCode::OK, Some(json!({})))
    );
    let (status, value) = call(&app, "POST", path, "{\"seed\":\"123456789a\"}").await;
    assert_eq!(status, StatusCode::OK);
    let value = value.unwrap();
    assert_eq!(value["waiting"], true);
    assert_eq!(value["id"], "0000000123456789");
    let managed = "/moon/managed";
    let (status, derived) = call(
        &app,
        "POST",
        managed,
        r#"{"seed":"A2B3C4D5E6","name":"Office"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let derived = derived.unwrap();
    assert_eq!(derived["id"], "000000a2b3c4d5e6");
    assert_eq!(derived["seed"], "a2b3c4d5e6");
    assert_eq!(derived["name"], "Office");
    assert_eq!(derived["waiting"], true);
    let (status, overridden) = call(
        &app,
        "POST",
        managed,
        r#"{"id":"aB223344556677Cd","seed":"A2b3C4d5E6"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let overridden = overridden.unwrap();
    assert_eq!(overridden["id"], "ab223344556677cd");
    assert_eq!(overridden["seed"], "a2b3c4d5e6");
    assert_eq!(
        call(&app, "POST", managed, r#"{"seed":"0000000000"}"#)
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(&app, "POST", managed, r#"{"definition":"aabb"}"#)
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(&app, "GET", managed, "")
            .await
            .1
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert_eq!(call(&app, "GET", "/moon", "").await.1, Some(json!([])));
    let root = rusttier::Identity::generate(None).unwrap();
    let world = root.address().as_u64();
    let key = rusttier::WorldSigningKey::generate().unwrap();
    let definition = rusttier::sign_world(
        rusttier::WorldType::Moon,
        world,
        1,
        &key,
        key.public_key(),
        &[rusttier::MoonRoot {
            public_identity: root.public_string().unwrap(),
            stable_endpoints: vec!["192.0.2.9:9993".parse().unwrap()],
        }],
    )
    .unwrap();
    let request = json!({"definition": hex::encode(definition), "name": "Testing Moon"});
    let (status, imported) = call(&app, "POST", managed, &request.to_string()).await;
    assert_eq!(status, StatusCode::OK);
    let imported = imported.unwrap();
    assert_eq!(imported["id"], format!("{world:016x}"));
    assert_eq!(imported["name"], "Testing Moon");
    assert_eq!(imported["waiting"], false);
    assert_eq!(imported["directRootPath"], false);
    assert_eq!(
        imported["roots"][0]["stableEndpoints"],
        json!(["192.0.2.9/9993"])
    );
    let (_, definitions) = call(&app, "GET", "/moon", "").await;
    assert_eq!(definitions.unwrap()[0]["id"], imported["id"]);
    assert_eq!(
        call(&app, "DELETE", "/moon/0000000123456789", "").await,
        (StatusCode::OK, Some(json!({"result": true})))
    );
    assert_eq!(
        call(&app, "GET", path, "").await,
        (StatusCode::OK, Some(json!({})))
    );
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn per_app_routing_endpoint_validates_inputs_and_requires_policy_rules() {
    let dir = tempfile::tempdir().unwrap();
    let store = DirectoryStateStore::open(dir.path()).unwrap();
    let runtime = NodeRuntime::start(store, Detached, NodeOptions::default())
        .await
        .unwrap();
    let app = router(
        runtime.handle(),
        TOKEN,
        TapStates::default(),
        NetworkPolicies::open(dir.path()).unwrap(),
        TransportStatus::test_fixture(9993),
        LocalManagement {
            home_dir: dir.path().to_owned(),
            config: Arc::default(),
            bind_override: None,
            sso: None,
            mutations: Default::default(),
            #[cfg(feature = "moon-endpoints")]
            moon_probe: None,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            policy_rules: None,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            port_forward: None,
        },
    );
    let path = "/config/per-app-routing";
    for method in ["GET", "PUT"] {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json")
            .body(Body::from(r#"{"mode":"all","packages":[]}"#))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(request).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        call(&app, "GET", path, "").await.0,
        StatusCode::NOT_IMPLEMENTED
    );
    assert_eq!(
        call(
            &app,
            "PUT",
            path,
            r#"{"mode":"allow","packages":["bad package name"]}"#
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(
            &app,
            "PUT",
            path,
            r#"{"mode":"allow","packages":["com.example.app"]}"#
        )
        .await
        .0,
        StatusCode::NOT_IMPLEMENTED
    );
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn port_forwarding_endpoint_persists_validates_and_reports_status() {
    let dir = tempfile::tempdir().unwrap();
    let store = DirectoryStateStore::open(dir.path()).unwrap();
    let runtime = NodeRuntime::start(store, Detached, NodeOptions::default())
        .await
        .unwrap();
    let taps = TapStates::default();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let controller = crate::port_forward::PortForwardController::new(taps.clone());
    let app = router(
        runtime.handle(),
        TOKEN,
        taps,
        NetworkPolicies::open(dir.path()).unwrap(),
        TransportStatus::test_fixture(9993),
        LocalManagement {
            home_dir: dir.path().to_owned(),
            config: Arc::default(),
            bind_override: None,
            sso: None,
            mutations: Default::default(),
            #[cfg(feature = "moon-endpoints")]
            moon_probe: None,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            policy_rules: None,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            port_forward: Some(controller.clone()),
        },
    );
    let path = "/config/port-forwarding";
    for method in ["GET", "PUT"] {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json")
            .body(Body::from(r#"{"enabled":false,"rules":[]}"#))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(request).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let (status, bad_body) = call(
            &app,
            "PUT",
            path,
            r#"{"enabled":true,"rules":[{"protocol":"tcp","listenPort":31022,"targetAddress":"0.0.0.0","targetPort":22}]}"#,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(bad_body.unwrap().get("error").is_some());

        let (status, saved) = call(
            &app,
            "PUT",
            path,
            r#"{"enabled":true,"allowedSources":["10.244.4.9/24"],"rules":[{"protocol":"both","listenPort":31022,"targetAddress":"127.0.0.1","targetPort":30022,"label":"ssh"}]}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let saved = saved.unwrap();
        assert_eq!(saved["enabled"], true);
        assert_eq!(saved["allowedSources"], json!(["10.244.4.0/24"]));
        assert_eq!(saved["active"]["active"], true);
        assert_eq!(saved["active"]["activeListeners"], 0);

        let (status, readback) = call(&app, "GET", path, "").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(readback.unwrap(), saved);
        let (cap_status, caps) = call(&app, "GET", "/capabilities", "").await;
        assert_eq!(cap_status, StatusCode::OK);
        assert_eq!(caps.unwrap()["portForwarding"], true);
        controller.remove().await;
    }
    runtime.shutdown().await.unwrap();
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn port_forwarding_patch_and_etag_prevent_lost_updates() {
    let dir = tempfile::tempdir().unwrap();
    let store = DirectoryStateStore::open(dir.path()).unwrap();
    let runtime = NodeRuntime::start(store, Detached, NodeOptions::default())
        .await
        .unwrap();
    let taps = TapStates::default();
    let controller = crate::port_forward::PortForwardController::new(taps.clone());
    let app = router(
        runtime.handle(),
        TOKEN,
        taps,
        NetworkPolicies::open(dir.path()).unwrap(),
        TransportStatus::test_fixture(9993),
        LocalManagement {
            home_dir: dir.path().to_owned(),
            config: Arc::default(),
            bind_override: None,
            sso: None,
            mutations: Default::default(),
            #[cfg(feature = "moon-endpoints")]
            moon_probe: None,
            policy_rules: None,
            port_forward: Some(controller.clone()),
        },
    );
    let path = "/config/port-forwarding";
    let call_with_headers = |method: &'static str, body: &'static str, if_match: Option<String>| {
        let app = app.clone();
        async move {
            let mut builder = Request::builder()
                .method(method)
                .uri(path)
                .header("x-zt1-auth", TOKEN)
                .header("content-type", "application/json");
            if let Some(etag) = if_match {
                builder = builder.header("if-match", etag);
            }
            let response = app
                .oneshot(builder.body(Body::from(body)).unwrap())
                .await
                .unwrap();
            let status = response.status();
            let etag = response
                .headers()
                .get("etag")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            let bytes = to_bytes(response.into_body(), 8192).await.unwrap();
            let json: Option<Value> = serde_json::from_slice(&bytes).ok();
            (status, etag, json)
        }
    };

    let (status, etag0, _) = call_with_headers("GET", "", None).await;
    assert_eq!(status, StatusCode::OK);
    let etag0 = etag0.expect("GET returns ETag");

    // UI adds rule A with matching If-Match.
    let (status, etag1, saved_a) = call_with_headers(
        "PUT",
        r#"{"enabled":true,"rules":[{"protocol":"tcp","listenPort":31022,"targetAddress":"127.0.0.1","targetPort":30022,"label":"a"}]}"#,
        Some(etag0.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let etag1 = etag1.expect("PUT returns updated ETag");
    assert_ne!(etag1, etag0);
    assert_eq!(saved_a.unwrap()["rules"].as_array().unwrap().len(), 1);

    // CLI adds rule B via PATCH without overwriting rule A.
    let (status, etag2, saved_ab) = call_with_headers(
        "PATCH",
        r#"{"op":"upsertRule","rule":{"protocol":"udp","listenPort":31222,"targetAddress":"127.0.0.1","targetPort":30222,"label":"b"}}"#,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let etag2 = etag2.expect("PATCH returns updated ETag");
    assert_ne!(etag2, etag1);
    let saved_ab = saved_ab.unwrap();
    assert_eq!(saved_ab["rules"].as_array().unwrap().len(), 2);

    // Stale UI PUT with etag1 fails with 409 Conflict without dropping rule B.
    let (status, _, conflict) = call_with_headers(
        "PUT",
        r#"{"enabled":true,"rules":[{"protocol":"tcp","listenPort":31022,"targetAddress":"127.0.0.1","targetPort":30022,"label":"stale"}]}"#,
        Some(etag1),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(conflict.unwrap().get("error").is_some());

    // Missing RemoveRule returns 404; overlapping UpsertRule returns 400; neither mutates state.
    let (status, _, _) = call_with_headers(
        "PATCH",
        r#"{"op":"removeRule","protocol":"tcp","listenPort":39999}"#,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = call_with_headers(
        "PATCH",
        r#"{"op":"upsertRule","rule":{"protocol":"both","listenPort":31022,"targetAddress":"127.0.0.1","targetPort":30023}}"#,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Confirm both rules remain intact and ETag is unchanged.
    let (status, etag_check, current) = call_with_headers("GET", "", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(etag_check.as_deref(), Some(etag2.as_str()));
    assert_eq!(current.unwrap()["rules"].as_array().unwrap().len(), 2);

    // Backward-compatible PUT without If-Match still succeeds.
    let (status, _, replaced) =
        call_with_headers("PUT", r#"{"enabled":false,"rules":[]}"#, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replaced.unwrap()["rules"].as_array().unwrap().len(), 0);

    controller.remove().await;
    runtime.shutdown().await.unwrap();
}
