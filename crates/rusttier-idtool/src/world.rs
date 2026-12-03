//! Reads Moon and Planet signing templates and writes the resulting world definitions.

use std::error::Error;
use std::fs;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rusttier::{Identity, MoonRoot, WORLD_KEY_SIZE, WorldSigningKey, WorldType, sign_world};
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
    #[serde(default)]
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
    let roots = file
        .roots
        .into_iter()
        .map(|root| {
            Ok(MoonRoot {
                public_identity: root.identity,
                stable_endpoints: root
                    .stable_endpoints
                    .iter()
                    .map(|endpoint| parse_endpoint(endpoint))
                    .collect::<Result<_, _>>()?,
            })
        })
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    let timestamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
    let timestamp = u64::try_from(timestamp)?;
    let world = sign_world(kind, id, timestamp, &signing_key, &next_key, &roots)?;
    let filename = format!("{id:016x}.moon");
    let path = Path::new(&filename);
    super::files::replace(path, &world)?;
    writeln!(
        out,
        "wrote {filename} (signed world with timestamp {timestamp})"
    )?;
    Ok(())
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
