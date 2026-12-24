//! Own a TAP's Linux link state, managed addresses and routes, and multicast group discovery.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use rusttier::NetworkConfig;
use rusttier_linux::{IpNet, ManagedAddresses};
use tun_rs::AsyncDevice;

#[cfg(all(target_os = "linux", feature = "linux-split-dns"))]
use crate::dns::LinkDns;
use crate::policy::NetworkPolicy;
use crate::routes::{ManagedRoutes, RoutePlan, RouteWorker};

use super::{MulticastGroup, TapStates, device};

#[cfg(test)]
mod tests;

struct TapInterface {
    index: u32,
    states: TapStates,
}

impl Drop for TapInterface {
    fn drop(&mut self) {
        self.states.interfaces.write().unwrap().remove(&self.index);
        self.states.invalidate_address_snapshot();
        self.states.publish_source_addresses();
        self.states.remove_local_gateway_routes(self.index);
    }
}

const MAX_CONSECUTIVE_MAC_DRIFT: u8 = 5;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MacSync {
    Unchanged,
    Restored,
    DriftPersisted,
}

fn reconcile_mac_with(
    expected_mac: [u8; 6],
    mut read_mac: impl FnMut() -> io::Result<[u8; 6]>,
    mut write_mac: impl FnMut([u8; 6]) -> io::Result<()>,
    mut set_enabled: impl FnMut(bool) -> io::Result<()>,
) -> io::Result<MacSync> {
    if read_mac()? == expected_mac {
        return Ok(MacSync::Unchanged);
    }
    match write_mac(expected_mac) {
        Ok(()) => {}
        Err(error) if error.raw_os_error() == Some(libc::EBUSY) => {
            set_enabled(false)?;
            let set_result = write_mac(expected_mac);
            let up_result = set_enabled(true);
            set_result?;
            up_result?;
        }
        Err(error) => return Err(error),
    }
    if read_mac()? == expected_mac {
        Ok(MacSync::Restored)
    } else {
        Ok(MacSync::DriftPersisted)
    }
}

fn track_mac_drift(streak: &mut u8, outcome: MacSync) -> io::Result<bool> {
    match outcome {
        MacSync::Unchanged => {
            *streak = 0;
            Ok(false)
        }
        MacSync::Restored => {
            *streak = 0;
            Ok(true)
        }
        MacSync::DriftPersisted => {
            *streak = streak.saturating_add(1);
            if *streak >= MAX_CONSECUTIVE_MAC_DRIFT {
                Err(io::Error::other(
                    "TAP MAC did not match after repeated reconciliation",
                ))
            } else {
                Ok(false)
            }
        }
    }
}

pub(super) struct Tap {
    #[cfg(all(target_os = "linux", feature = "linux-split-dns"))]
    pub(super) dns: LinkDns,
    pub(super) device: Arc<AsyncDevice>,
    pub(super) name: String,
    expected_mac: [u8; 6],
    mac_drift_streak: u8,
    pub(super) mtu: u16,
    addresses: ManagedAddresses,
    routes: Option<ManagedRoutes>,
    interface: TapInterface,
}

impl Tap {
    pub(super) async fn open(
        config: &NetworkConfig,
        states: &TapStates,
        multi_queue: bool,
    ) -> io::Result<Self> {
        let mtu = validate_mtu(config.mtu)?;
        let legacy = if let Some(path) = states.devicemap.clone() {
            let network = config.id;
            tokio::task::spawn_blocking(move || {
                device::legacy_name(&path, network).unwrap_or_else(|error| {
                    eprintln!("rusttier-one could not read {}: {error}", path.display());
                    None
                })
            })
            .await
            .map_err(io::Error::other)?
        } else {
            None
        };
        let (name, device) = device::create(config.id, legacy.as_deref(), multi_queue)?;
        rusttier_linux::link::set_mtu(&name, mtu)?;
        rusttier_linux::link::set_mac_address(&name, config.mac)?;
        rusttier_linux::link::set_enabled(&name, true)?;
        let index = rusttier_linux::link::if_index(&name)?;
        // Preserve secondary addresses during a primary address change. Containers
        // may mount this read-only, so reconciliation also handles a kernel cascade.
        let _ = fs::write(
            format!("/proc/sys/net/ipv4/conf/{name}/promote_secondaries"),
            "1\n",
        );
        // Relax strict reverse-path filtering on the TAP so policy-routed return
        // packets are not dropped by the kernel. Best-effort for read-only /proc.
        let rp_filter_path = format!("/proc/sys/net/ipv4/conf/{name}/rp_filter");
        if let Ok(current) = fs::read_to_string(&rp_filter_path)
            && current.trim() == "1"
        {
            let _ = fs::write(&rp_filter_path, "2\n");
        }
        let routes =
            ManagedRoutes::new(index, states.route_protocol, states.route_snapshots.clone());
        states
            .interfaces
            .write()
            .unwrap()
            .insert(index, (name.clone(), Vec::new()));
        states.invalidate_address_snapshot();
        Ok(Self {
            device: Arc::new(device),
            name,
            expected_mac: config.mac,
            mac_drift_streak: 0,
            mtu,
            addresses: ManagedAddresses::default(),
            routes: Some(routes),
            #[cfg(all(target_os = "linux", feature = "linux-split-dns"))]
            dns: LinkDns::start(index, config.id),
            interface: TapInterface {
                index,
                states: states.clone(),
            },
        })
    }

    pub(super) async fn apply(
        &mut self,
        config: &NetworkConfig,
        policy: &NetworkPolicy,
    ) -> io::Result<()> {
        let mtu = validate_mtu(config.mtu)?;
        if mtu != self.mtu {
            rusttier_linux::link::set_mtu(&self.name, mtu)?;
            self.mtu = mtu;
        }
        self.sync_mac(config.mac)?;
        self.expected_mac = config.mac;
        self.addresses.set_desired(
            config
                .assigned_addresses
                .iter()
                .filter_map(|prefix| IpNet::new(prefix.address, prefix.prefix_len).ok())
                .filter(|&net| net.prefix_len() != 0 && policy.allows(net))
                .collect(),
        );
        let actual = self
            .interface
            .states
            .observed_addresses_async(self.interface.index, &self.name)
            .await?;
        self.reconcile_observed(actual).await?;
        Ok(())
    }

    fn finish_mac_sync(&mut self, outcome: MacSync) -> io::Result<bool> {
        let restored = track_mac_drift(&mut self.mac_drift_streak, outcome)?;
        if outcome == MacSync::DriftPersisted {
            eprintln!(
                "rusttier-one TAP {} MAC drifted during reconciliation; retrying",
                self.name
            );
        }
        if restored {
            self.interface.states.invalidate_address_snapshot();
            self.interface.states.route_snapshots.invalidate();
        }
        Ok(restored)
    }

    fn sync_mac(&mut self, expected_mac: [u8; 6]) -> io::Result<bool> {
        // The controller's MAC identifies this node on the virtual network.
        // Linux link managers can rewrite the host TAP after it was opened.
        // Read the kernel value, not the last configuration received.
        let outcome = reconcile_mac_with(
            expected_mac,
            || rusttier_linux::link::mac_address(&self.name),
            |mac| rusttier_linux::link::set_mac_address(&self.name, mac),
            |up| rusttier_linux::link::set_enabled(&self.name, up),
        )?;
        self.finish_mac_sync(outcome)
    }

    pub(super) async fn reconcile_link(&mut self) -> io::Result<bool> {
        let name = self.name.clone();
        let expected_mac = self.expected_mac;
        let outcome = tokio::task::spawn_blocking(move || {
            reconcile_mac_with(
                expected_mac,
                || rusttier_linux::link::mac_address(&name),
                |mac| rusttier_linux::link::set_mac_address(&name, mac),
                |up| rusttier_linux::link::set_enabled(&name, up),
            )
        })
        .await
        .map_err(io::Error::other)??;
        let mac_restored = self.finish_mac_sync(outcome)?;
        if mac_restored {
            eprintln!("rusttier-one restored the managed MAC for {}", self.name);
        }
        let actual = self
            .interface
            .states
            .observed_addresses_async(self.interface.index, &self.name)
            .await?;
        let addresses_changed = self.reconcile_observed(actual).await?;
        Ok(mac_restored || addresses_changed)
    }

    async fn reconcile_observed(&mut self, actual: Vec<IpNet>) -> io::Result<bool> {
        let changed = self
            .addresses
            .reconcile_observed(self.interface.index, &self.name, actual, |error| {
                eprintln!("rusttier-one addresses for {}: {error}", self.name);
            })
            .await?;
        if changed {
            self.interface.states.invalidate_address_snapshot();
            self.interface.states.route_snapshots.invalidate();
            self.interface.states.interfaces.write().unwrap().insert(
                self.interface.index,
                (self.name.clone(), self.addresses.actual().to_vec()),
            );
            self.interface.states.publish_source_addresses();
        }
        Ok(changed)
    }

    pub(super) fn route_worker(&mut self) -> RouteWorker {
        RouteWorker::start(self.routes.take().unwrap())
    }

    #[cfg(test)]
    pub(super) async fn apply_routes(
        &mut self,
        config: &NetworkConfig,
        policy: &NetworkPolicy,
        online: bool,
    ) {
        let plan = self.route_plan(config, policy, online);
        self.routes.as_mut().unwrap().apply(&plan).await;
    }

    pub(super) fn route_plan(
        &self,
        config: &NetworkConfig,
        policy: &NetworkPolicy,
        online: bool,
    ) -> RoutePlan {
        let addresses = self
            .addresses
            .actual()
            .iter()
            .map(|net| net.addr())
            .collect::<Vec<_>>();
        let connected = self
            .addresses
            .actual()
            .iter()
            .filter(|net| self.addresses.desired().contains(net))
            .copied()
            .collect();
        let local_subnets =
            crate::routes::local_gateway_subnets(config, policy, &connected, &addresses);
        self.interface.states.set_local_gateway_routes(
            self.interface.index,
            self.name.clone(),
            local_subnets,
        );
        RoutePlan::new(
            config,
            policy,
            &connected,
            &addresses,
            self.interface.index,
            online,
            self.interface.states.route_table,
        )
    }

    pub(super) async fn groups_async(&self) -> BTreeSet<MulticastGroup> {
        let mut groups: BTreeSet<_> = self
            .addresses
            .actual()
            .iter()
            .map(|net| resolution_group(net.addr()))
            .collect();
        let name = self.name.clone();
        if let Ok(Ok(extra)) = tokio::task::spawn_blocking(move || {
            fs::read_to_string("/proc/net/dev_mcast")
                .map(|entries| device_groups(&entries, &name).collect::<Vec<_>>())
        })
        .await
        {
            groups.extend(extra);
        }
        groups
    }
}

fn validate_mtu(mtu: u32) -> io::Result<u16> {
    if !(1280..=10_000).contains(&mtu) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid ZeroTier MTU",
        ));
    }
    Ok(mtu as u16)
}

// For IPv4 the address is the ADI of the Ethernet broadcast group. IPv6
// neighbor discovery instead joins the solicited-node multicast MAC.
fn resolution_group(address: IpAddr) -> MulticastGroup {
    match address {
        IpAddr::V4(ip) => ([0xff; 6], u32::from(ip)),
        IpAddr::V6(ip) => {
            let octets = ip.octets();
            ([0x33, 0x33, 0xff, octets[13], octets[14], octets[15]], 0)
        }
    }
}

fn device_groups(entries: &str, name: &str) -> impl Iterator<Item = MulticastGroup> {
    entries.lines().filter_map(move |line| {
        let mut fields = line.split_whitespace();
        if fields.nth(1)? != name {
            return None;
        }
        let mac = fields.nth(2)?;
        if mac.len() != 12 || !mac.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        let raw = u64::from_str_radix(mac, 16).ok()?.to_be_bytes();
        Some((raw[2..].try_into().unwrap(), 0))
    })
}
