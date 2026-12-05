//! Forward Ethernet frames and register multicast subscriptions on TAP-Windows6.

use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr;
use std::time::Duration;

use rusttier::{
    FramePort, ManagedIpPlan, ManagedIpSchedule, MulticastSubscription, NetworkStatus, OwnedFrame,
    RuntimeError,
};
use tokio::sync::watch;
use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetMulticastIpAddressTable, MIB_MULTICASTIPADDRESS_ROW,
    MIB_MULTICASTIPADDRESS_TABLE,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC};

use crate::device::{Adapter, read_packet};
use crate::{InterfaceState, PublishedInterface, TunPolicy};

/// Forward raw Ethernet frames with a signed TAP-Windows6 driver installed.
/// Closing the configuration or policy retires the adapter and its host routes.
pub async fn serve_ethernet_tap(
    mut port: FramePort,
    mut policy: watch::Receiver<TunPolicy>,
    status: watch::Sender<Option<InterfaceState>>,
) -> io::Result<()> {
    let status = PublishedInterface(status);
    let mut config = port.configuration();
    let sender = port.sender();
    let mut active = None::<(Adapter, [u8; 6])>;
    let mut schedule = ManagedIpSchedule::default();
    let mut subscriptions = BTreeSet::new();
    let mut multicast_poll = tokio::time::interval(Duration::from_secs(5));
    multicast_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut write = Vec::with_capacity(65_536);
    loop {
        let configuration = config.borrow_and_update().clone();
        let Some(configuration) = configuration else {
            return Ok(());
        };
        let settings = policy.borrow_and_update().clone();
        if policy.has_changed().is_err() {
            return Ok(());
        }
        if configuration.status != NetworkStatus::Ok {
            drop(active.take());
            status.update(None);
            update_subscriptions(&port, &mut subscriptions, BTreeSet::new()).await?;
            schedule.should_apply(&None);
            let changed = tokio::select! {
                result = config.changed() => result,
                result = policy.changed() => result,
            };
            if changed.is_err() {
                return Ok(());
            }
            continue;
        }
        let mtu = u16::try_from(configuration.mtu).map_err(io::Error::other)?;
        if active
            .as_ref()
            .is_none_or(|(_, mac)| *mac != configuration.mac)
        {
            drop(active.take());
            status.update(None);
            let mac = configuration.mac;
            let adapter = tokio::task::spawn_blocking(move || Adapter::open_ethernet(mac, mtu))
                .await
                .map_err(io::Error::other)?;
            // Opening TAP can wait for the driver. Recheck the watch revisions before exposing it.
            match (config.has_changed(), policy.has_changed()) {
                (Err(_), _) | (_, Err(_)) => return Ok(()),
                (Ok(true), _) | (_, Ok(true)) => continue,
                (Ok(false), Ok(false)) => {}
            }
            let adapter = adapter?;
            status.update(Some(adapter.state()));
            active = Some((adapter, configuration.mac));
            schedule.retry_now();
        }
        let (adapter, _) = active.as_mut().unwrap();
        let plan = settings
            .plan(&configuration)
            .unwrap_or_else(|| ManagedIpPlan {
                mtu,
                addresses: Vec::new(),
                routes: Vec::new(),
            });
        if schedule.should_apply(&Some(plan.clone())) {
            schedule.finish(adapter.apply(&plan));
            status.update(Some(adapter.state()));
            sync_groups(&port, adapter, &mut subscriptions).await?;
        }
        let changed = async {
            tokio::select! {
                result = config.changed() => result,
                result = policy.changed() => result,
            }
        };
        let read = read_packet(&adapter.device, vec![0; 65_536]);
        tokio::pin!(changed, read);
        loop {
            tokio::select! {
                result = &mut changed => {
                    if result.is_err() { return Ok(()) }
                    break;
                }
                () = schedule.due() => break,
                _ = multicast_poll.tick() => sync_groups(&port, adapter, &mut subscriptions).await?,
                received = &mut read => {
                    let (buffer, count) = received?;
                    if count <= usize::from(adapter.applied.mtu) + OwnedFrame::ETHERNET_HEADER_LEN
                        && let Some(frame) = OwnedFrame::from_ethernet_bytes(&buffer[..count]) {
                        match sender.send(frame).await {
                            Ok(()) => {},
                            Err(RuntimeError::Io(error)) if error.kind() == io::ErrorKind::PermissionDenied => {},
                            Err(error) => return Err(io::Error::other(error)),
                        }
                    }
                    read.set(read_packet(&adapter.device, buffer));
                }
                received = port.receive_guarded() => {
                    let Some(packet) = received else { return Ok(()) };
                    let frame = packet.frame();
                    write.clear();
                    write.extend_from_slice(&frame.ethernet_header());
                    write.extend_from_slice(&frame.payload);
                    if packet.is_authorized() {
                        adapter.write_packet(&write)?;
                    }
                }
            }
        }
    }
}

type Group = ([u8; 6], u32);

async fn sync_groups(
    port: &FramePort,
    adapter: &Adapter,
    current: &mut BTreeSet<Group>,
) -> io::Result<()> {
    let Ok(groups) = groups(adapter) else {
        return Ok(());
    };
    update_subscriptions(port, current, groups).await
}

async fn update_subscriptions(
    port: &FramePort,
    current: &mut BTreeSet<Group>,
    wanted: BTreeSet<Group>,
) -> io::Result<()> {
    for &(mac, adi) in current.difference(&wanted) {
        port.multicast(mac, adi, false)
            .await
            .map_err(io::Error::other)?;
    }
    for &(mac, adi) in wanted.difference(current) {
        port.multicast(mac, adi, true)
            .await
            .map_err(io::Error::other)?;
    }
    *current = wanted;
    Ok(())
}

fn groups(adapter: &Adapter) -> io::Result<BTreeSet<Group>> {
    let mut wanted: BTreeSet<_> = adapter
        .device
        .addresses()?
        .into_iter()
        .map(|address| {
            let group = MulticastSubscription::address_resolution(address);
            (group.mac, group.adi)
        })
        .collect();
    let mut table: *mut MIB_MULTICASTIPADDRESS_TABLE = ptr::null_mut();
    // SAFETY: The call fills the output slot with a table owned by IP Helper until freed.
    let result = unsafe { GetMulticastIpAddressTable(AF_UNSPEC, &mut table) };
    if result == ERROR_NOT_FOUND {
        return Ok(wanted);
    }
    if result != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    if table.is_null() {
        return Ok(wanted);
    }
    // SAFETY: After success the flexible array contains NumEntries initialized rows.
    let rows = unsafe {
        std::slice::from_raw_parts(
            (&raw const (*table).Table).cast::<MIB_MULTICASTIPADDRESS_ROW>(),
            (*table).NumEntries as usize,
        )
    };
    for row in rows
        .iter()
        .filter(|row| row.InterfaceIndex == adapter.index())
    {
        // SAFETY: The family tag indicates which member of the union IP Helper initialized.
        let address = unsafe {
            match row.Address.si_family {
                AF_INET => IpAddr::V4(Ipv4Addr::from(
                    row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
                )),
                AF_INET6 => IpAddr::V6(Ipv6Addr::from(row.Address.Ipv6.sin6_addr.u.Byte)),
                _ => continue,
            }
        };
        if let Some(group) = MulticastSubscription::ip_multicast(address) {
            wanted.insert((group.mac, group.adi));
        }
    }
    // SAFETY: The table came from IP Helper and has no remaining borrowers.
    unsafe { FreeMibTable(table.cast()) };
    Ok(wanted)
}
