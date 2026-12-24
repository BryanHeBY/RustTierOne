//! Install signed Moon definitions and manage their native roots and endpoint candidates.

use std::collections::BTreeMap;
use std::{io, ptr};

use rusttier_sys as ffi;

use crate::moon::{WORLD_MAX_SIZE, collect_moon, moon_id};
use crate::{ManagedMoon, Moon, StateKey, StateStore, default_moon_id};

use super::{Error, Node};

const MAX_NAME_BYTES: usize = 256;
const ORBIT_MAX_BYTES: usize = 11 + MAX_NAME_BYTES;

#[derive(Clone, Default, PartialEq, Eq)]
pub(super) struct Orbit {
    seed: Option<u64>,
    name: String,
}

impl Orbit {
    fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > ORBIT_MAX_BYTES {
            return None;
        }
        let (seed, name) = std::str::from_utf8(bytes).ok()?.split_once('\n')?;
        let seed = if seed.is_empty() {
            None
        } else {
            Some(default_moon_id(u64::from_str_radix(seed, 16).ok()?)?)
        };
        valid_name(name).then(|| Self {
            seed,
            name: name.to_owned(),
        })
    }

    fn encode(&self) -> String {
        let seed = self
            .seed
            .map_or_else(String::new, |seed| format!("{seed:010x}"));
        format!("{seed}\n{}", self.name)
    }
}

fn valid_name(name: &str) -> bool {
    name.len() <= MAX_NAME_BYTES && !name.chars().any(char::is_control)
}

impl<S: StateStore> Node<S> {
    pub(crate) fn restore_moon_orbits(&mut self) -> Result<(), Error> {
        let store = &mut self.callbacks.store;
        for id in store.remembered_moon_orbits().map_err(Error::State)? {
            let Some(bytes) = store
                .load_prefix(StateKey::MoonOrbit(id), ORBIT_MAX_BYTES + 1)
                .map_err(Error::State)?
            else {
                continue;
            };
            let orbit = Orbit::decode(&bytes).ok_or_else(|| {
                Error::State(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid Moon orbit record {id:016x}"),
                ))
            })?;
            self.moon_orbits.insert(id, orbit);
        }
        let seeds: Vec<_> = self
            .moon_orbits
            .iter()
            .filter_map(|(&world, orbit)| orbit.seed.map(|seed| (world, seed)))
            .collect();
        for (world, seed) in seeds {
            self.orbit(world, Some(seed))?;
        }
        Ok(())
    }

    pub(crate) fn configure_moon(
        &mut self,
        world: u64,
        seed: Option<u64>,
        name: Option<String>,
        encoded: Option<&[u8]>,
    ) -> Result<(), Error> {
        if world == 0
            || seed.is_some_and(|address| default_moon_id(address).is_none())
            || name.as_deref().is_some_and(|name| !valid_name(name.trim()))
        {
            return Err(Error::Core(ffi::ZT_RESULT_ERROR_BAD_PARAMETER));
        }
        if self.callbacks.halted {
            return Err(Error::Halted);
        }
        // The native core owns the signed world and can install a newer
        // authenticated revision at any time. Never undo it to roll back the
        // separate, local seed/name file. Report which step needs a retry.
        if let Some(encoded) = encoded {
            self.apply_moon(world, encoded)?;
        }
        if seed.is_none() && name.is_none() {
            return self.orbit(world, None);
        }
        let previous = self.moon_orbits.get(&world).cloned();
        let mut orbit = previous.clone().unwrap_or_default();
        if let Some(seed) = seed {
            orbit.seed = Some(seed);
        }
        if let Some(name) = name {
            orbit.name = name.trim().to_owned();
        }
        let changed = previous.as_ref() != Some(&orbit);
        if changed {
            self.persist_moon_orbit(world, Some(&orbit)).map_err(|error| {
                if let (Some(_), Error::State(source)) = (encoded, &error) {
                    let kind = source.kind();
                    return Error::State(io::Error::new(
                        kind,
                        format!(
                            "signed Moon {world:016x} is installed. Orbit metadata durability could not be confirmed: {source}"
                        ),
                    ));
                }
                error
            })?;
        }
        if let Err(error) = self.orbit(world, orbit.seed) {
            if changed {
                self.persist_moon_orbit(world, previous.as_ref())?;
            }
            return Err(error);
        }
        self.moon_orbits.insert(world, orbit);
        Ok(())
    }

    fn persist_moon_orbit(&mut self, world: u64, orbit: Option<&Orbit>) -> Result<(), Error> {
        let encoded = orbit.map(Orbit::encode);
        self.callbacks
            .store
            .save(
                StateKey::MoonOrbit(world),
                encoded.as_deref().map(str::as_bytes),
            )
            .map_err(Error::State)
    }

    pub(crate) fn reload_moon(&mut self, world: u64) -> Result<(), Error> {
        let encoded = self
            .callbacks
            .store
            .load_prefix(StateKey::Moon(world), WORLD_MAX_SIZE + 1)
            .map_err(Error::State)?
            .ok_or_else(|| {
                Error::State(io::Error::new(
                    io::ErrorKind::NotFound,
                    "no saved Moon definition",
                ))
            })?;
        self.apply_moon(world, &encoded)
    }

    fn apply_moon(&mut self, world: u64, encoded: &[u8]) -> Result<(), Error> {
        self.call(|node| {
            // SAFETY: The file bytes are borrowed for this synchronous call.
            unsafe {
                ffi::ZT_RustTier_applyMoon(node, world, encoded.as_ptr().cast(), encoded.len())
            }
        })
    }

    pub(crate) fn refresh_moons(&mut self) -> Result<(), Error> {
        self.call(|node| {
            // SAFETY: The worker owns the node for this synchronous operation.
            unsafe { ffi::ZT_RustTier_refreshMoons(node) };
            ffi::ZT_RESULT_OK
        })
    }

    pub(crate) fn managed_moons(&self) -> Result<Vec<ManagedMoon>, Error> {
        let mut definitions: BTreeMap<_, _> = self
            .moons()?
            .into_iter()
            .map(|moon| (moon.id, Some(moon)))
            .collect();
        for &id in self.moon_orbits.keys() {
            definitions.entry(id).or_default();
        }
        definitions
            .into_iter()
            .map(|(id, definition)| {
                let orbit = self.moon_orbits.get(&id);
                let mut direct_root_path = false;
                for root in definition.iter().flat_map(|moon| &moon.roots) {
                    let Some(address) = root
                        .public_identity
                        .split(':')
                        .next()
                        .and_then(|id| u64::from_str_radix(id, 16).ok())
                    else {
                        continue;
                    };
                    if self.peer(address)?.is_some_and(|peer| {
                        peer.paths
                            .iter()
                            .any(|path| path.last_receive != 0 && !path.expired)
                    }) {
                        direct_root_path = true;
                        break;
                    }
                }
                Ok(ManagedMoon {
                    id,
                    seed: orbit.and_then(|orbit| orbit.seed),
                    name: orbit.map_or_else(String::new, |orbit| orbit.name.clone()),
                    definition,
                    direct_root_path,
                })
            })
            .collect()
    }

    pub(crate) fn remove_managed_moon(&mut self, world: u64) -> Result<(), Error> {
        if self.callbacks.halted {
            return Err(Error::Halted);
        }
        let previous = self.moon_orbits.get(&world).cloned();
        if previous.is_some() {
            self.persist_moon_orbit(world, None)?;
        }
        if let Err(error) = self.deorbit(world) {
            if let Some(previous) = previous.as_ref() {
                self.persist_moon_orbit(world, Some(previous))?;
            }
            return Err(error);
        }
        self.moon_orbits.remove(&world);
        Ok(())
    }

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

    #[cfg(all(feature = "moon-endpoints", feature = "peer-speed-test"))]
    pub(crate) fn send_moon_speed_message(
        &mut self,
        endpoint: crate::ResolvedMoonEndpoint,
        local_socket: Option<i64>,
        payload: &[u8],
    ) -> Result<bool, crate::RuntimeError> {
        let socket = match (endpoint.local_socket(), local_socket) {
            (Some(expected), None) => expected,
            (Some(expected), Some(socket)) if expected == socket => socket,
            (None, None) => -1,
            (None, Some(socket)) if (0..crate::moon_tcp::FIRST_STREAM_SOCKET).contains(&socket) => {
                socket
            }
            _ => return Ok(false),
        };
        if endpoint.world == 0 {
            return Ok(false);
        }
        self.send_direct_message(
            endpoint.world,
            endpoint.root,
            socket,
            endpoint.address,
            payload,
        )
    }

    #[cfg(all(feature = "moon-endpoints", feature = "peer-speed-test"))]
    pub(crate) fn reply_moon_speed_message(
        &mut self,
        path: crate::DirectUserMessagePath,
        payload: &[u8],
    ) -> Result<bool, crate::RuntimeError> {
        self.send_direct_message(0, path.origin.as_u64(), path.socket, path.remote, payload)
    }

    #[cfg(all(feature = "moon-endpoints", feature = "peer-speed-test"))]
    fn send_direct_message(
        &mut self,
        world: u64,
        peer: u64,
        socket: i64,
        remote: std::net::SocketAddr,
        payload: &[u8],
    ) -> Result<bool, crate::RuntimeError> {
        let address = crate::net::to_native(remote);
        let length = payload
            .len()
            .try_into()
            .map_err(|_| Error::PacketTooLarge)?;
        let mut status = 0;
        self.call(|node| {
            // SAFETY: Native copies the datagram through the callback before returning.
            status = unsafe {
                ffi::ZT_RustTier_sendMoonSpeedMessageStatus(
                    node,
                    world,
                    peer,
                    socket,
                    &address,
                    payload.as_ptr().cast(),
                    length,
                )
            };
            ffi::ZT_RESULT_OK
        })?;
        // The authenticated envelope is already sized here. Retrying exactly
        // the same payload as if an output slot were full cannot make it fit.
        if status == -1 {
            return Err(
                io::Error::new(io::ErrorKind::InvalidData, super::MoonPathMtuExceeded).into(),
            );
        }
        if status == -2 {
            return Err(io::Error::from(io::ErrorKind::NotConnected).into());
        }
        Ok(status == 1)
    }

    /// Start a one-shot diagnostic on a concrete path to a trusted Moon root.
    #[cfg(feature = "moon-endpoints")]
    pub fn start_moon_diagnostic(
        &mut self,
        endpoint: crate::ResolvedMoonEndpoint,
    ) -> Result<Option<u64>, Error> {
        let mut id = 0;
        self.call(|node| {
            // SAFETY: The endpoint is borrowed for this synchronous call.
            id = unsafe { ffi::ZT_RustTier_startMoonProbe(node, &endpoint.native()) };
            ffi::ZT_RESULT_OK
        })?;
        Ok((id != 0).then_some(id))
    }

    /// Consume a matching reply and return its round-trip time in milliseconds.
    #[cfg(feature = "moon-endpoints")]
    pub fn moon_diagnostic_latency(&self, id: u64) -> Option<u64> {
        // SAFETY: The node is live and this query only consumes a matching result.
        u64::try_from(unsafe { ffi::ZT_RustTier_moonProbeLatency(self.raw.as_ptr(), id) }).ok()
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
