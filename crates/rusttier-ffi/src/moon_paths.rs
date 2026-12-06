//! Decode Moon path candidates shared by the synchronous and runtime C ABIs.

use rusttier::{MoonEndpoint, ResolvedMoonEndpoint};

use crate::{
    read_array,
    types::{INVALID_ARGUMENT, RtEndpoint, RtResult},
};

#[repr(C)]
pub struct RtMoonEndpointCandidate {
    world: u64,
    root: u64,
    socket: i64,
    remote: RtEndpoint,
    preferred: u8,
}

pub(crate) fn validate_ids(world: u64, root: u64) -> Result<(), RtResult> {
    if world == 0 || root == 0 || root >> 40 != 0 {
        return Err(INVALID_ARGUMENT);
    }
    Ok(())
}

impl RtMoonEndpointCandidate {
    pub(crate) fn path(&self) -> Result<ResolvedMoonEndpoint, RtResult> {
        validate_ids(self.world, self.root)?;
        let address = self.remote.socket()?;
        if self.preferred > 1 || !MoonEndpoint::accepts_address(address) {
            return Err(INVALID_ARGUMENT);
        }
        let path = if self.socket == -1 {
            ResolvedMoonEndpoint::udp(self.world, self.root, address)
        } else {
            ResolvedMoonEndpoint::stream(self.world, self.root, address, self.socket)
                .ok_or(INVALID_ARGUMENT)?
        };
        Ok(path.with_preference(self.preferred == 1))
    }
}

/// The caller supplies a readable array for the duration of the call.
pub(crate) unsafe fn read(
    paths: *const RtMoonEndpointCandidate,
    count: usize,
) -> Result<Vec<ResolvedMoonEndpoint>, RtResult> {
    if count > 256 {
        return Err(INVALID_ARGUMENT);
    }
    // SAFETY: The caller supplies the input span.
    unsafe { read_array(paths, count)? }
        .iter()
        .map(RtMoonEndpointCandidate::path)
        .collect()
}
