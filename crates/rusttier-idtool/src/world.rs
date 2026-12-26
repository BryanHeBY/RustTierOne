//! Reads Moon and Planet signing templates and writes the resulting world definitions.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rusttier::{
    Identity, MoonEndpoint, MoonRoot, MoonTransport, WORLD_KEY_SIZE, WorldSigningKey, WorldType,
    sign_world_with_endpoints,
};
use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct WorldFile {
    #[serde(default)]
    objtype: String,
    world_type: FileWorldType,
    id: String,
    signing_key: String,
    #[serde(rename = "signingKey_SECRET")]
    signing_key_secret: String,
    updates_must_be_signed_by: String,
    roots: Vec<RootFile>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum FileWorldType {
    Moon,
    Planet,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct RootFile {
    identity: String,
    #[serde(default)]
    stable_endpoints: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rusttier_endpoints: Option<Vec<String>>,
}

pub(super) fn init_moon(seed: &Identity, out: &mut impl Write) -> Result<(), Box<dyn Error>> {
    let keys = WorldSigningKey::generate()?;
    let public_key = hex::encode(keys.public_key());
    let file = WorldFile {
        objtype: "world".into(),
        world_type: FileWorldType::Moon,
        id: seed.address().to_string(),
        signing_key: public_key.clone(),
        signing_key_secret: hex::encode(keys.private_key()),
        updates_must_be_signed_by: public_key,
        roots: vec![RootFile {
            identity: seed.public_string()?,
            stable_endpoints: Vec::new(),
            rusttier_endpoints: None,
        }],
    };
    serde_json::to_writer_pretty(&mut *out, &file)?;
    writeln!(out)?;
    Ok(())
}

pub(super) fn generate(template: &Path, out: &mut impl Write) -> Result<(), Box<dyn Error>> {
    let file: WorldFile = serde_json::from_reader(fs::File::open(template)?)?;
    let kind = match file.world_type {
        FileWorldType::Moon => WorldType::Moon,
        FileWorldType::Planet => WorldType::Planet,
    };
    let id = u64::from_str_radix(&file.id, 16)
        .ok()
        .filter(|id| *id != 0)
        .ok_or("world ID must be nonzero hexadecimal")?;
    let signing_key = WorldSigningKey::from_bytes(
        decode_key(&file.signing_key, "signingKey")?,
        decode_key(&file.signing_key_secret, "signingKey_SECRET")?,
    );
    let next_key = decode_key(&file.updates_must_be_signed_by, "updatesMustBeSignedBy")?;
    let mut extended = BTreeMap::new();
    let roots = file
        .roots
        .into_iter()
        .map(|root| {
            let (stable_endpoints, extra) = root.endpoints()?;
            let declares_endpoints = root.rusttier_endpoints.is_some() || !extra.is_empty();
            let root = MoonRoot {
                public_identity: root.identity,
                stable_endpoints,
            };
            if declares_endpoints {
                if kind == WorldType::Planet {
                    return Err("RustTier endpoints require a Moon template".into());
                }
                let id = root.node_address().ok_or("invalid Moon root identity")?;
                if extended.insert(id, extra).is_some() {
                    return Err("duplicate Moon root identity".into());
                }
            }
            Ok(root)
        })
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    let timestamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
    let timestamp = u64::try_from(timestamp)?;
    let world = sign_world_with_endpoints(
        kind,
        id,
        timestamp,
        &signing_key,
        &next_key,
        &roots,
        &extended,
    )?;
    let filename = format!("{id:016x}.moon");
    let path = Path::new(&filename);
    publish_from_template(template, path, &world)?;
    writeln!(
        out,
        "wrote {filename} (signed world with timestamp {timestamp})"
    )?;
    Ok(())
}

pub(super) fn export_zerotier(
    template: &Path,
    output: Option<&Path>,
    out: &mut impl Write,
) -> Result<(), Box<dyn Error>> {
    let file = serde_json::from_reader(fs::File::open(template)?)?;
    let projected = project_zerotier(file)?;
    let mut encoded = serde_json::to_vec_pretty(&projected)?;
    encoded.push(b'\n');
    if let Some(output) = output {
        publish_from_template(template, output, &encoded)?;
    } else {
        out.write_all(&encoded)?;
    }
    Ok(())
}

// A projection drops RustTier-only endpoints. Never publish either kind of
// generated file over its source, even through a filesystem alias.
fn publish_from_template(
    template: &Path,
    output: &Path,
    data: &[u8],
) -> Result<(), Box<dyn Error>> {
    if output.try_exists()? && same_file::is_same_file(template, output)? {
        return Err("output would overwrite the input world template".into());
    }
    super::files::replace(output, data)
}

fn project_zerotier(mut file: WorldFile) -> Result<WorldFile, Box<dyn Error>> {
    if !matches!(file.world_type, FileWorldType::Moon) {
        return Err("expected a Moon signing template".into());
    }
    file.objtype = "world".into();
    for root in &mut file.roots {
        let (stable, _) = root.endpoints()?;
        root.stable_endpoints = stable
            .iter()
            .map(|address| format!("{}/{}", address.ip(), address.port()))
            .collect();
        root.rusttier_endpoints = None;
    }
    if file
        .roots
        .iter()
        .all(|root| root.stable_endpoints.is_empty())
    {
        return Err("ZeroTier requires at least one numeric UDP Moon endpoint".into());
    }
    Ok(file)
}

impl RootFile {
    fn endpoints(&self) -> Result<(Vec<SocketAddr>, Vec<MoonEndpoint>), Box<dyn Error>> {
        let mut stable = BTreeSet::new();
        let mut extra = BTreeSet::new();
        for endpoint in self
            .stable_endpoints
            .iter()
            .chain(self.rusttier_endpoints.iter().flatten())
        {
            if endpoint.contains("://") {
                let endpoint: MoonEndpoint = endpoint.parse()?;
                if endpoint.transport() == MoonTransport::Udp
                    && let Some(address) = endpoint.numeric_address()
                {
                    stable.insert(address);
                } else {
                    extra.insert(endpoint);
                }
            } else {
                stable.insert(parse_endpoint(endpoint)?);
            }
        }
        if stable.len() > 32 {
            return Err("a Moon root has more than 32 numeric UDP endpoints".into());
        }
        Ok((stable.into_iter().collect(), extra.into_iter().collect()))
    }
}

fn decode_key(input: &str, name: &str) -> Result<[u8; WORLD_KEY_SIZE], Box<dyn Error>> {
    let mut key = [0; WORLD_KEY_SIZE];
    hex::decode_to_slice(input, &mut key).map_err(|_| {
        format!(
            "{name} must contain {} hexadecimal digits",
            WORLD_KEY_SIZE * 2
        )
    })?;
    Ok(key)
}

fn parse_endpoint(input: &str) -> Result<SocketAddr, Box<dyn Error>> {
    let endpoint = match input.split_once('/') {
        Some((ip, port)) => SocketAddr::new(ip.parse::<IpAddr>()?, port.parse()?),
        None => input.parse()?,
    };
    if endpoint.port() == 0 {
        return Err("stable endpoint port must be nonzero".into());
    }
    Ok(endpoint)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_preserves_signing_fields_and_keeps_numeric_udp_endpoints() {
        let input = serde_json::json!({
            "objtype": "world",
            "worldType": "moon",
            "id": "1234567890",
            "signingKey": "public signer",
            "signingKey_SECRET": "secret signer",
            "updatesMustBeSignedBy": "update signer",
            "moonEndpoints": { "1234567890": ["tcp://moon.example:443"] },
            "roots": [{
                "identity": "root identity",
                "stableEndpoints": [
                    "udp://moon.example:9993", "tcp://192.0.2.1:443",
                    "udp://192.0.2.1:19993", "192.0.2.1/19993", "udp://[2001:db8::1]:9993"
                ],
                "rusttierEndpoints": [
                    "udp://192.0.2.1:19993", "udp://192.0.2.2:29993", "tcp://moon.example:8443"
                ],
            }]
        });
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("moon.json");
        let target = temp.path().join("zerotier.json");
        fs::write(&source, serde_json::to_vec(&input).unwrap()).unwrap();
        let mut stdout = Vec::new();
        let original = fs::read(&source).unwrap();
        let alias = temp.path().join("alias.json");
        fs::hard_link(&source, &alias).unwrap();
        for destination in [&source, &source.with_file_name("./moon.json"), &alias] {
            let err = export_zerotier(&source, Some(destination), &mut stdout).unwrap_err();
            assert!(err.to_string().contains("overwrite"));
            assert_eq!(fs::read(destination).unwrap(), original);
        }
        #[cfg(unix)]
        {
            let symlink = temp.path().join("linked.json");
            std::os::unix::fs::symlink(&source, &symlink).unwrap();
            assert!(export_zerotier(&symlink, Some(&source), &mut stdout).is_err());
            assert_eq!(fs::read(&source).unwrap(), original);
        }
        export_zerotier(&source, Some(&target), &mut stdout).unwrap();
        assert!(stdout.is_empty());
        let exported: serde_json::Value =
            serde_json::from_slice(&fs::read(&target).unwrap()).unwrap();
        assert_eq!(exported["id"], input["id"]);
        assert_eq!(exported["signingKey_SECRET"], input["signingKey_SECRET"]);
        assert_eq!(
            exported["updatesMustBeSignedBy"],
            input["updatesMustBeSignedBy"]
        );
        assert!(exported.get("moonEndpoints").is_none());
        assert!(exported["roots"][0].get("rusttierEndpoints").is_none());
        assert_eq!(
            exported["roots"][0]["stableEndpoints"],
            serde_json::json!(["192.0.2.1/19993", "192.0.2.2/29993", "2001:db8::1/9993"])
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&target).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        let mut invalid = input;
        invalid["roots"][0]["stableEndpoints"] = serde_json::json!(["udp://moon.example:9993"]);
        invalid["roots"][0]["rusttierEndpoints"] = serde_json::json!(["tcp://moon.example:8443"]);
        fs::write(&source, serde_json::to_vec(&invalid).unwrap()).unwrap();
        assert!(export_zerotier(&source, Some(&target), &mut stdout).is_err());
        let unchanged: serde_json::Value =
            serde_json::from_slice(&fs::read(&target).unwrap()).unwrap();
        assert_eq!(unchanged, exported);
    }
}
