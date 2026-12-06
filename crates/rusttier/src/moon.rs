//! Read and sign native Moon and Planet definitions and copy Moon snapshots.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CStr, CString, c_int, c_void};
use std::fmt::Write;
use std::net::SocketAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::slice;

use rusttier_sys as ffi;
use zeroize::Zeroize;

use crate::{Error, MoonEndpoint, identity::collect_output, net};

/// Byte length of a native world public or private key.
pub const WORLD_KEY_SIZE: usize = ffi::ZT_RUSTTIER_WORLD_KEY_SIZE as usize;
/// Maximum size of a serialized Moon or Planet definition in bytes.
pub const WORLD_MAX_SIZE: usize = ffi::ZT_RUSTTIER_WORLD_MAX_SIZE as usize;

/// Local orbit metadata and the signed definition, when it is loaded.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagedMoon {
    /// The 64-bit Moon world ID.
    pub id: u64,
    /// Seed address supplied when requesting the definition.
    pub seed: Option<u64>,
    /// Optional local display name, independent of the signed definition.
    pub name: String,
    /// The verified or explicitly installed signed definition.
    pub definition: Option<Moon>,
    /// At least one root has a non-expired direct path with received traffic.
    pub direct_root_path: bool,
}

/// Derive the default Moon ID from a nonzero 40-bit seed node address.
pub fn default_moon_id(seed: u64) -> Option<u64> {
    (1..=0xff_ffff_ffff).contains(&seed).then_some(seed)
}

/// Read the ID of a binary `.moon` file after checking its format and public root identities.
/// The caller establishes trust in an initial definition before installing it.
pub fn moon_id(encoded: &[u8]) -> Result<u64, Error> {
    let mut id = 0;
    // SAFETY: The encoded slice stays live and `id` points to writable storage.
    let result =
        unsafe { ffi::ZT_RustTier_moonId(encoded.as_ptr().cast(), encoded.len(), &mut id) };
    if result == ffi::ZT_RESULT_OK {
        Ok(id)
    } else {
        Err(Error::Core(result))
    }
}

/// The kind of topology definition to serialize and sign.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorldType {
    /// The node's base root world.
    Planet,
    /// An additional root world.
    Moon,
}

/// The key pair that signs a world definition. It is separate from the node identity.
pub struct WorldSigningKey(ffi::ZT_RustTier_WorldKeyPair);

impl WorldSigningKey {
    /// Generate a new signing key pair through the native core.
    pub fn generate() -> Result<Self, Error> {
        let mut key = Self::from_bytes([0; WORLD_KEY_SIZE], [0; WORLD_KEY_SIZE]);
        // SAFETY: The output points to a writable key pair.
        let result = unsafe { ffi::ZT_RustTier_generateWorldKeyPair(&mut key.0) };
        if result != ffi::ZT_RESULT_OK {
            return Err(Error::Core(result));
        }
        Ok(key)
    }

    /// Load an existing native signing key pair from its raw bytes.
    pub fn from_bytes(public: [u8; WORLD_KEY_SIZE], private: [u8; WORLD_KEY_SIZE]) -> Self {
        Self(ffi::ZT_RustTier_WorldKeyPair {
            publicKey: public,
            privateKey: private,
        })
    }

    /// Borrow the public key that can authorize future signed definitions.
    pub fn public_key(&self) -> &[u8; WORLD_KEY_SIZE] {
        &self.0.publicKey
    }

    /// Borrow the secret signing key. Keep these bytes confidential.
    pub fn private_key(&self) -> &[u8; WORLD_KEY_SIZE] {
        &self.0.privateKey
    }
}

impl Drop for WorldSigningKey {
    fn drop(&mut self) {
        self.0.privateKey.zeroize();
    }
}

/// Serialize and sign a Moon or Planet definition using the linked protocol core.
/// `timestamp` is milliseconds since the Unix epoch. `next_signing_key` authorizes future updates.
/// A Moon requires at least one root with a valid public identity.
pub fn sign_world(
    kind: WorldType,
    id: u64,
    timestamp: u64,
    signing_key: &WorldSigningKey,
    next_signing_key: &[u8; WORLD_KEY_SIZE],
    roots: &[MoonRoot],
) -> Result<Vec<u8>, Error> {
    sign_world_with_endpoints(
        kind,
        id,
        timestamp,
        signing_key,
        next_signing_key,
        roots,
        &BTreeMap::new(),
    )
}

/// Sign a World plus the optional RustTier endpoint list associated with its roots.
/// The native signer authenticates the attachment separately from the standard World.
pub fn sign_world_with_endpoints(
    kind: WorldType,
    id: u64,
    timestamp: u64,
    signing_key: &WorldSigningKey,
    next_signing_key: &[u8; WORLD_KEY_SIZE],
    roots: &[MoonRoot],
    extra: &BTreeMap<u64, Vec<MoonEndpoint>>,
) -> Result<Vec<u8>, Error> {
    let mut attachment = String::new();
    if !extra.is_empty() {
        attachment.push_str("endpoints\n");
    }
    for (&root, endpoints) in extra {
        if !roots
            .iter()
            .any(|candidate| root_address(&candidate.public_identity) == Some(root))
        {
            return Err(Error::Core(ffi::ZT_RESULT_ERROR_BAD_PARAMETER));
        }
        for endpoint in endpoints {
            writeln!(attachment, "{root:010x} {endpoint}").expect("writing to a String succeeds");
        }
    }
    let identities = roots
        .iter()
        .map(|root| CString::new(root.public_identity.as_str()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| Error::Core(ffi::ZT_RESULT_ERROR_BAD_PARAMETER))?;
    let endpoints: Vec<Vec<_>> = roots
        .iter()
        .map(|root| {
            root.stable_endpoints
                .iter()
                .copied()
                .map(net::to_native)
                .collect()
        })
        .collect();
    let native_roots: Vec<_> = identities
        .iter()
        .zip(&endpoints)
        .map(|(identity, endpoints)| ffi::ZT_RustTier_WorldRoot {
            identity: identity.as_ptr(),
            endpoints: endpoints.as_ptr(),
            endpointCount: endpoints.len(),
        })
        .collect();
    let definition = ffi::ZT_RustTier_WorldDefinition {
        type_: match kind {
            WorldType::Planet => ffi::ZT_RUSTTIER_WORLD_PLANET as u8,
            WorldType::Moon => ffi::ZT_RUSTTIER_WORLD_MOON as u8,
        },
        id,
        timestamp,
        nextSigningKey: *next_signing_key,
        roots: native_roots.as_ptr(),
        rootCount: native_roots.len(),
    };
    collect_output(|user, visitor| {
        // SAFETY: The definition, arrays, and attachment outlive the synchronous call.
        unsafe {
            ffi::ZT_RustTier_signWorldWithEndpoints(
                &definition,
                &signing_key.0,
                attachment.as_ptr().cast(),
                attachment.len(),
                user,
                visitor,
            )
        }
    })
}

/// An owned snapshot of a signed Moon definition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Moon {
    /// The world identifier.
    pub id: u64,
    /// The signed definition's timestamp in Unix milliseconds.
    pub timestamp: u64,
    /// The signature bytes supplied by the native engine.
    pub signature: Vec<u8>,
    /// The public key authorized to sign the next definition.
    pub updates_must_be_signed_by: Vec<u8>,
    /// The root identities supplied by the definition.
    pub roots: Vec<MoonRoot>,
    /// Additional authenticated RustTier endpoints, grouped by root node ID.
    pub extended_endpoints: BTreeMap<u64, Vec<MoonEndpoint>>,
    /// Whether the signature includes a RustTier endpoint declaration.
    pub has_endpoint_attachment: bool,
}

impl Moon {
    /// Return the deduplicated numeric UDP and extended endpoints of each signed root.
    pub fn endpoint_candidates(&self) -> BTreeSet<(u64, MoonEndpoint)> {
        self.roots
            .iter()
            .filter_map(|root| root.node_address().map(|id| (id, root)))
            .flat_map(|(id, root)| {
                root.stable_endpoints
                    .iter()
                    .copied()
                    .map(MoonEndpoint::udp)
                    .chain(
                        self.extended_endpoints
                            .get(&id)
                            .into_iter()
                            .flatten()
                            .cloned(),
                    )
                    .map(move |endpoint| (id, endpoint))
            })
            .collect()
    }
}

/// A public root identity and its configured underlay endpoints.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MoonRoot {
    /// The root's serialized public identity.
    pub public_identity: String,
    /// Underlay endpoints where the root can be contacted.
    pub stable_endpoints: Vec<SocketAddr>,
}

impl MoonRoot {
    /// Return the node ID carried by the validated public identity.
    pub fn node_address(&self) -> Option<u64> {
        root_address(&self.public_identity)
    }
}

fn root_address(identity: &str) -> Option<u64> {
    let (address, _) = identity.split_once(':')?;
    u64::from_str_radix(address, 16).ok().filter(|&id| id != 0)
}

fn parse_attachment(bytes: &[u8], roots: &[MoonRoot]) -> BTreeMap<u64, Vec<MoonEndpoint>> {
    let mut endpoints = BTreeMap::<_, Vec<_>>::new();
    let Some(lines) = std::str::from_utf8(bytes)
        .ok()
        .and_then(|text| text.strip_prefix("endpoints\n"))
    else {
        return endpoints;
    };
    for line in lines.lines() {
        let Some((root, endpoint)) = line.split_once(' ') else {
            return BTreeMap::new();
        };
        let (Ok(root), Ok(endpoint)) = (u64::from_str_radix(root, 16), endpoint.parse()) else {
            return BTreeMap::new();
        };
        if !roots.iter().any(|entry| entry.node_address() == Some(root)) {
            return BTreeMap::new();
        }
        let entries = endpoints.entry(root).or_default();
        if !entries.contains(&endpoint) {
            entries.push(endpoint);
        }
    }
    endpoints
}

pub(crate) unsafe extern "C" fn collect_moon(
    user: *mut c_void,
    snapshot: *const ffi::ZT_MoonSnapshot,
) -> c_int {
    let result = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: The native visitor exposes initialized arrays and NUL-terminated
        // public identities for this callback. The node supplies the exclusive Vec.
        unsafe {
            let moons = &mut *user.cast::<Vec<Moon>>();
            let snapshot = &*snapshot;
            let roots: Vec<_> = slice::from_raw_parts(snapshot.roots, snapshot.rootCount as usize)
                .iter()
                .map(|root| MoonRoot {
                    public_identity: CStr::from_ptr(root.publicIdentity)
                        .to_string_lossy()
                        .into_owned(),
                    stable_endpoints: slice::from_raw_parts(
                        root.stableEndpoints,
                        root.stableEndpointCount as usize,
                    )
                    .iter()
                    .filter_map(net::from_native)
                    .collect(),
                })
                .collect();
            let extended_endpoints = if snapshot.endpointAttachmentLength == 0 {
                BTreeMap::new()
            } else {
                parse_attachment(
                    slice::from_raw_parts(
                        snapshot.endpointAttachment,
                        snapshot.endpointAttachmentLength,
                    ),
                    &roots,
                )
            };
            moons.push(Moon {
                id: snapshot.id,
                timestamp: snapshot.timestamp,
                signature: slice::from_raw_parts(
                    snapshot.signature,
                    snapshot.signatureLength as usize,
                )
                .to_vec(),
                updates_must_be_signed_by: slice::from_raw_parts(
                    snapshot.updatesMustBeSignedBy,
                    snapshot.updatesMustBeSignedByLength as usize,
                )
                .to_vec(),
                roots,
                extended_endpoints,
                has_endpoint_attachment: snapshot.endpointAttachmentLength != 0,
            });
        }
    }));
    c_int::from(result.is_ok())
}
