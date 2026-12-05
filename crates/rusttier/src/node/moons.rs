//! Install signed Moon definitions and manage their native roots and endpoint candidates.

use std::ptr;

use rusttier_sys as ffi;

use crate::moon::{WORLD_MAX_SIZE, collect_moon, moon_id};
use crate::{Moon, StateKey, StateStore};

use super::{Error, Node};

impl<S: StateStore> Node<S> {
    /// Save an approved `.moon` trust anchor for a subsequent call to [`Self::orbit`].
    /// Keep an existing definition for the ID, including authenticated updates.
    /// To replace the trust anchor explicitly, call [`Self::deorbit`] first.
    pub fn install_moon(&mut self, world: u64, encoded: &[u8]) -> Result<(), Error> {
        if self.callbacks.halted {
            return Err(Error::Halted);
        }
        if moon_id(encoded)? != world {
            return Err(Error::Core(ffi::ZT_RESULT_ERROR_BAD_PARAMETER));
        }
        let key = StateKey::Moon(world);
        let cached = self
            .callbacks
            .store
            .load_prefix(key, WORLD_MAX_SIZE + 1)
            .map_err(Error::State)?;
        if let Some(cached) = cached {
            match moon_id(&cached) {
                Ok(id) if id == world => return Ok(()),
                Ok(_) | Err(Error::Core(ffi::ZT_RESULT_ERROR_BAD_PARAMETER)) => {}
                Err(error) => return Err(error),
            }
        }
        if self.moons()?.iter().any(|moon| moon.id == world) {
            return Ok(());
        }
        self.callbacks
            .store
            .save(key, Some(encoded))
            .map_err(Error::State)
    }

    /// Load a remembered Moon or request its definition through the supplied seed node.
    pub fn orbit(&mut self, world: u64, seed: Option<u64>) -> Result<(), Error> {
        self.call(|node| {
            // SAFETY: The node is exclusively owned for this call.
            unsafe { ffi::ZT_Node_orbit(node, ptr::null_mut(), world, seed.unwrap_or(0)) }
        })
    }

    /// Replace the resolved endpoint candidates for locally installed Moons.
    #[cfg(feature = "moon-endpoints")]
    pub fn replace_moon_endpoints(
        &mut self,
        endpoints: &[crate::ResolvedMoonEndpoint],
    ) -> Result<(), Error> {
        let endpoints: Vec<_> = endpoints.iter().map(|endpoint| endpoint.native()).collect();
        self.call(|node| {
            // SAFETY: The native node and borrowed endpoints remain alive for the call.
            unsafe {
                ffi::ZT_RustTier_replaceMoonEndpoints(node, endpoints.as_ptr(), endpoints.len())
            }
        })
    }

    /// Probe a candidate on its configured transport using the existing Moon identity.
    #[cfg(feature = "moon-endpoints")]
    pub fn probe_moon_endpoint(
        &mut self,
        endpoint: crate::ResolvedMoonEndpoint,
    ) -> Result<(), Error> {
        self.call(|node| {
            // SAFETY: Both the node and the C representation are live on this thread.
            unsafe { ffi::ZT_RustTier_probeMoonEndpoint(node, &endpoint.native()) }
        })
    }

    /// Remove a Moon and its persisted definition.
    pub fn deorbit(&mut self, world: u64) -> Result<(), Error> {
        self.call(|node| {
            // SAFETY: The node is exclusively owned for this call.
            unsafe { ffi::ZT_Node_deorbit(node, ptr::null_mut(), world) }
        })
    }

    /// Copy the signed Moon definitions currently loaded by this node.
    pub fn moons(&self) -> Result<Vec<Moon>, Error> {
        let mut moons = Vec::new();
        // SAFETY: This node is live, and the native query invokes the visitor
        // synchronously while the output vector is exclusively borrowed.
        let result = unsafe {
            ffi::ZT_RustTier_queryMoons(
                self.raw.as_ptr(),
                ptr::from_mut(&mut moons).cast(),
                Some(collect_moon),
            )
        };
        if result != ffi::ZT_RESULT_OK {
            return Err(Error::QueryFailed);
        }
        Ok(moons)
    }

    #[cfg(feature = "moon-endpoints")]
    pub(crate) fn moon_roots(&self, revision: u64) -> (u64, Vec<(u64, u64)>) {
        unsafe extern "C" fn collect(user: *mut std::ffi::c_void, world: u64, root: u64) {
            // SAFETY: The query borrows this vector exclusively until all callbacks return.
            unsafe { &mut *user.cast::<Vec<(u64, u64)>>() }.push((world, root));
        }

        let mut roots = Vec::new();
        // SAFETY: The live node calls the visitor synchronously with the supplied vector.
        let revision = unsafe {
            ffi::ZT_RustTier_queryMoonRoots(
                self.raw.as_ptr(),
                revision,
                ptr::from_mut(&mut roots).cast(),
                Some(collect),
            )
        };
        (revision, roots)
    }
}
