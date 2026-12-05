//! Share native multicast subscriptions between applications and their frame ports.

use std::collections::{BTreeSet, HashMap};

use crate::{Error, Node, StateStore};

type MulticastGroup = ([u8; 6], u32);

#[derive(Default)]
struct MulticastOwners {
    application: BTreeSet<MulticastGroup>,
    port: BTreeSet<MulticastGroup>,
}

impl MulticastOwners {
    fn owned_mut(&mut self, port_scoped: bool) -> &mut BTreeSet<MulticastGroup> {
        if port_scoped {
            &mut self.port
        } else {
            &mut self.application
        }
    }

    fn is_empty(&self) -> bool {
        self.application.is_empty() && self.port.is_empty()
    }
}

#[derive(Default)]
pub(super) struct MulticastSubscriptions {
    by_network: HashMap<u64, MulticastOwners>,
}

impl MulticastSubscriptions {
    pub(super) fn update(
        &mut self,
        node: &mut Node<impl StateStore>,
        network: u64,
        port_scoped: bool,
        group @ (mac, adi): MulticastGroup,
        subscribe: bool,
    ) -> Result<(), Error> {
        // The core tracks a single subscription. The other owner can keep it
        // active while this operation updates application or frame-port state.
        let group_is_shared = self
            .by_network
            .get_mut(&network)
            .is_some_and(|groups| groups.owned_mut(!port_scoped).contains(&group));
        if !group_is_shared {
            if subscribe {
                node.subscribe_multicast(network, mac, adi)?;
            } else {
                node.unsubscribe_multicast(network, mac, adi)?;
            }
        }
        if subscribe {
            self.by_network
                .entry(network)
                .or_default()
                .owned_mut(port_scoped)
                .insert(group);
        } else if let Some(groups) = self.by_network.get_mut(&network) {
            groups.owned_mut(port_scoped).remove(&group);
            if groups.is_empty() {
                self.forget_network(network);
            }
        }
        Ok(())
    }

    pub(super) fn forget_network(&mut self, network: u64) {
        self.by_network.remove(&network);
    }

    pub(super) fn release_ports(
        &mut self,
        node: &mut Node<impl StateStore>,
        closed_networks: impl IntoIterator<Item = u64>,
    ) -> Result<(), Error> {
        for network in closed_networks {
            if let Some(groups) = self.by_network.get_mut(&network) {
                for &(mac, adi) in groups.port.difference(&groups.application) {
                    node.unsubscribe_multicast(network, mac, adi)?;
                }
                groups.port.clear();
                if groups.is_empty() {
                    self.forget_network(network);
                }
            }
        }
        Ok(())
    }
}
