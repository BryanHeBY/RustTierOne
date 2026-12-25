//! Detect interface and address changes when no native event source is used.

use std::collections::BTreeSet;
use std::io;
use std::net::IpAddr;
use std::time::Duration;

use getifaddrs::InterfaceFlags;
use tokio::time::{Interval, MissedTickBehavior, interval};

use super::Binding;

type AddressRecord = (u32, IpAddr, String);

pub(super) struct Monitor {
    active: BTreeSet<AddressRecord>,
    poll: Interval,
}

#[derive(Default)]
pub(super) struct Changes(BTreeSet<AddressRecord>);

impl Changes {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn invalidates(&self, binding: &Binding) -> bool {
        self.0.iter().any(|(index, address, name)| {
            *index == binding.index && *address == binding.address && *name == binding.name
        })
    }
}

impl Monitor {
    pub fn new() -> io::Result<Self> {
        let mut poll = interval(Duration::from_secs(1));
        poll.set_missed_tick_behavior(MissedTickBehavior::Skip);
        Ok(Self {
            active: snapshot()?,
            poll,
        })
    }

    pub async fn changed(&mut self) -> io::Result<Changes> {
        loop {
            self.poll.tick().await;
            // Leave the periodic transport refresh alive if enumeration fails temporarily.
            let Ok(current) = snapshot() else { continue };
            if current != self.active {
                let retired = self.active.difference(&current).cloned().collect();
                self.active = current;
                return Ok(Changes(retired));
            }
        }
    }
}

fn snapshot() -> io::Result<BTreeSet<AddressRecord>> {
    Ok(getifaddrs::getifaddrs()?
        .filter(|interface| {
            interface
                .flags
                .contains(InterfaceFlags::UP | InterfaceFlags::RUNNING)
        })
        .filter_map(|interface| {
            #[cfg(windows)]
            let name = if interface.description.is_empty() {
                interface.name
            } else {
                interface.description
            };
            #[cfg(target_os = "macos")]
            let name = interface.name;
            let index = interface
                .index
                .or_else(|| getifaddrs::if_nametoindex(&name).ok())?;
            Some((index, interface.address.ip_addr()?, name))
        })
        .collect())
}
