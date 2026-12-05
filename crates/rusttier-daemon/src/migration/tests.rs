//! Verify offline import, backup ownership, source validation, and recovery.

use std::fs;

use rusttier::Identity;
use tempfile::tempdir;

use super::{input, run, transaction};
use rusttier_cli::migration::ImportOptions;

fn saved_identity(directory: &std::path::Path) -> Identity {
    fs::create_dir_all(directory).unwrap();
    let identity = Identity::generate(None).unwrap();
    fs::write(
        directory.join("identity.secret"),
        identity.secret_string().unwrap(),
    )
    .unwrap();
    fs::write(
        directory.join("identity.public"),
        identity.public_string().unwrap(),
    )
    .unwrap();
    identity
}

#[test]
fn stages_network_memberships_and_preserves_destination_credentials() {
    let root = tempdir().unwrap();
    let source = root.path().join("ZeroTier state");
    let dest = root.path().join("RustTier state");
    let source_identity = saved_identity(&source);
    let old_identity = saved_identity(&dest);
    fs::create_dir(source.join("networks.d")).unwrap();
    let network = "123456789a000001";
    fs::write(
        source.join(format!("networks.d/{network}.conf")),
        b"cached authorization",
    )
    .unwrap();
    fs::write(
        source.join(format!("networks.d/{network}.local.conf")),
        b"allowDNS=1\n",
    )
    .unwrap();
    fs::write(source.join("authtoken.secret"), b"source-credential").unwrap();
    fs::write(dest.join("authtoken.secret"), b"destination-credential").unwrap();
    fs::write(
        source.join("local.conf"),
        br#"{"settings":{"allowTcpFallbackRelay":false,"primaryPort":7777}}"#,
    )
    .unwrap();
    fs::write(
        dest.join("local.conf"),
        br#"{"settings":{"primaryPort":8899}}"#,
    )
    .unwrap();

    let options = |dry_run, replace_identity| ImportOptions {
        from: Some(source.clone()),
        dry_run,
        replace_identity,
        activate: false,
        expected_address: None,
    };
    let preview = run(options(true, false), &dest).unwrap();
    assert!(!preview.applied);
    assert_eq!(preview.address, source_identity.address().to_string());
    assert_eq!(
        preview.previous_address.as_deref(),
        Some(old_identity.address().to_string().as_str())
    );
    assert_eq!(preview.networks, [network]);
    assert_eq!(preview.settings, ["allowTcpFallbackRelay"]);
    assert!(run(options(false, false), &dest).is_err());

    let result = run(options(false, true), &dest).unwrap();
    assert!(result.applied);
    assert_eq!(
        fs::read(dest.join(format!("networks.d/{network}.conf"))).unwrap(),
        b""
    );
    assert_eq!(
        fs::read(dest.join(format!("networks.d/{network}.local.conf"))).unwrap(),
        b"allowDNS=1\n"
    );
    assert_eq!(
        fs::read(dest.join("authtoken.secret")).unwrap(),
        b"destination-credential"
    );
    assert_eq!(
        fs::read(source.join("authtoken.secret")).unwrap(),
        b"source-credential"
    );
    assert_eq!(
        fs::read_to_string(dest.join("identity.public")).unwrap(),
        source_identity.public_string().unwrap()
    );
    let backup = result.backup.unwrap();
    assert_eq!(
        fs::read_to_string(backup.join("identity.public")).unwrap(),
        old_identity.public_string().unwrap()
    );

    transaction::rollback(&dest, backup.parent().unwrap()).unwrap();
    assert_eq!(
        fs::read_to_string(dest.join("identity.public")).unwrap(),
        old_identity.public_string().unwrap()
    );
    assert!(!dest.join("networks.d").exists());
    let recovered = input::Import::read(&source, &dest).unwrap();
    assert_eq!(
        recovered.previous_address,
        Some(old_identity.address().to_string())
    );
}

#[test]
fn rejects_a_source_inside_the_target_before_writing() {
    let root = tempdir().unwrap();
    let source = root.path().join("source");
    saved_identity(&source);
    let error = run(
        ImportOptions {
            from: Some(source.clone()),
            dry_run: true,
            replace_identity: false,
            activate: false,
            expected_address: None,
        },
        root.path(),
    )
    .unwrap_err();
    assert!(error.to_string().contains("non-overlapping"));
}
