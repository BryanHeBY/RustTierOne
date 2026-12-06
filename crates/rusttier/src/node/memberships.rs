//! Persist local pauses separately from the native network configuration.

use std::collections::{BTreeMap, btree_map::Entry};
use std::io;

use crate::{StateKey, StateStore};

use super::{Error, Node};

const MAX_PAUSED_STATE: usize = 1024 * 1024;

/// A saved local network membership, including memberships that are paused.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkMembership {
    /// Network ID used by the controller.
    pub id: u64,
    /// Whether the node participates in the network.
    pub enabled: bool,
    /// Last known controller name, when available.
    pub name: String,
}

impl<S: StateStore> Node<S> {
    pub(super) fn is_paused(&self, id: u64) -> bool {
        self.paused_networks
            .as_ref()
            .is_some_and(|paused| paused.contains_key(&id))
    }

    pub(crate) fn load_paused_networks(&mut self) -> Result<(), Error> {
        if self.paused_networks.is_some() {
            return Ok(());
        }
        let bytes = self
            .callbacks
            .store
            .load_prefix(StateKey::PausedNetworks, MAX_PAUSED_STATE + 1)
            .map_err(Error::State)?
            .unwrap_or_default();
        let invalid = || {
            Error::State(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid paused networks record",
            ))
        };
        if bytes.len() > MAX_PAUSED_STATE {
            return Err(invalid());
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| invalid())?;
        let mut paused = BTreeMap::new();
        for line in text.lines() {
            let (id, name) = line.split_once('\t').ok_or_else(invalid)?;
            let id = u64::from_str_radix(id, 16).map_err(|_| invalid())?;
            if id == 0 || paused.insert(id, name.to_owned()).is_some() {
                return Err(invalid());
            }
        }
        self.paused_networks = Some(paused);
        Ok(())
    }

    pub(crate) fn restore_network(&mut self, id: u64) -> Result<bool, Error> {
        if self.is_paused(id) {
            // A crash may leave the old native cache after the pause was saved.
            self.discard_network_cache(id)?;
            Ok(false)
        } else {
            self.join_native(id)?;
            Ok(true)
        }
    }

    pub(super) fn discard_network_cache(&mut self, id: u64) -> Result<(), Error> {
        self.callbacks
            .store
            .save(StateKey::Network(id), None)
            .map_err(Error::State)
    }

    pub(super) fn save_paused_networks(
        &mut self,
        paused: BTreeMap<u64, String>,
    ) -> Result<(), Error> {
        let data: String = paused
            .iter()
            .map(|(id, name)| format!("{id:016x}\t{name}\n"))
            .collect();
        if data.len() > MAX_PAUSED_STATE {
            return Err(Error::State(io::Error::new(
                io::ErrorKind::InvalidData,
                "paused networks record is too large",
            )));
        }
        self.callbacks
            .store
            .save(
                StateKey::PausedNetworks,
                (!data.is_empty()).then_some(data.as_bytes()),
            )
            .map_err(Error::State)?;
        self.paused_networks = Some(paused);
        Ok(())
    }

    /// List active and paused local memberships.
    pub fn network_memberships(&mut self) -> Result<Vec<NetworkMembership>, Error> {
        self.load_paused_networks()?;
        let mut memberships: Vec<_> = self
            .networks()?
            .into_iter()
            .filter(|network| !self.is_paused(network.id))
            .map(|network| NetworkMembership {
                id: network.id,
                enabled: true,
                name: network.name,
            })
            .collect();
        memberships.extend(self.paused_networks.iter().flatten().map(|(&id, name)| {
            NetworkMembership {
                id,
                enabled: false,
                name: name.clone(),
            }
        }));
        memberships.sort_unstable_by_key(|network| network.id);
        Ok(memberships)
    }

    /// Return the local enable state, or None for an unknown network.
    pub fn network_enabled(&mut self, id: u64) -> Result<Option<bool>, Error> {
        self.load_paused_networks()?;
        Ok(if self.is_paused(id) {
            Some(false)
        } else {
            self.network(id).map(|_| true)
        })
    }

    /// Pause an existing membership or request it again. The synchronous host
    /// receives the same port lifecycle callbacks as for leave and join.
    pub fn set_network_enabled(&mut self, id: u64, enabled: bool) -> Result<(), Error> {
        self.load_paused_networks()?;
        let previous = self.paused_networks.clone().unwrap_or_default();
        let mut paused = previous.clone();
        if enabled {
            if paused.remove(&id).is_some() {
                self.discard_network_cache(id)?;
                self.join_native(id)?;
                if let Err(error) = self.save_paused_networks(paused) {
                    self.leave_native(id)?;
                    return Err(error);
                }
            } else if self.network(id).is_none() {
                return Err(Error::Core(rusttier_sys::ZT_RESULT_ERROR_BAD_PARAMETER));
            }
        } else if let Entry::Vacant(entry) = paused.entry(id) {
            let network = self
                .network(id)
                .ok_or(Error::Core(rusttier_sys::ZT_RESULT_ERROR_BAD_PARAMETER))?;
            entry.insert(network.name.replace(['\n', '\r'], " "));
            self.save_paused_networks(paused)?;
            if let Err(error) = self.leave_native(id) {
                self.save_paused_networks(previous)?;
                return Err(error);
            }
        }
        Ok(())
    }
}
