use std::ffi::{CStr, c_int, c_void};
use std::net::SocketAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::slice;

use rusttier_sys as ffi;

use crate::net;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Moon {
    pub id: u64,
    pub timestamp: u64,
    pub signature: Vec<u8>,
    pub updates_must_be_signed_by: Vec<u8>,
    pub roots: Vec<MoonRoot>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MoonRoot {
    pub public_identity: String,
    pub stable_endpoints: Vec<SocketAddr>,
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
            let roots = slice::from_raw_parts(snapshot.roots, snapshot.rootCount as usize)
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
            });
        }
    }));
    c_int::from(result.is_ok())
}
