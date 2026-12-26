//! Shared lifecycle state, route acknowledgment gates, and session handle methods.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::ThreadId;

use rusttier::{IpSender, NodeHandle, OwnedIpInbox, ReceivedIpPacket};
use serde_json::json;
use tokio::sync::{mpsc, watch};

use super::management::{ActiveManagementRequest, ManagementCommand};
use super::moon_diagnostics::QualificationGrant;
use super::route_plan::{
    HostedRoutePlan, NetworkPolicy, SelectionRequest, is_supported_private_prefix, packet_endpoints,
};
use super::{MAX_JSON_BYTES, MAX_MANAGEMENT_REQUESTS};
use crate::hosted_bridge::HostedHost;
use crate::moons::hex_id;

/// JNI callers only accept positive tokens. Zero preserves the original,
/// unspecified failure and negative values never own a callback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i64)]
pub(crate) enum ManagementRefusal {
    Unconfirmed = 0,
    Busy = -1,
    Revoked = -2,
    Rejected = -3,
}

#[derive(Clone)]
pub(crate) struct HostedOwnedIpGate(Arc<RwLock<bool>>);

impl HostedOwnedIpGate {
    pub(super) fn new() -> Self {
        Self(Arc::new(RwLock::new(true)))
    }

    pub(super) fn retire(&self) {
        if let Ok(mut active) = self.0.write() {
            *active = false;
        }
    }

    pub(super) fn is_active(&self) -> bool {
        self.0.read().is_ok_and(|active| *active)
    }

    pub(crate) fn with_current<T>(&self, action: impl FnOnce() -> T) -> Option<T> {
        let active = self.0.read().ok()?;
        (*active).then(action)
    }
}

pub(super) struct ActiveProposal {
    pub(super) route_handle: i64,
    pub(super) selection: i64,
    pub(super) physical_network: i64,
    pub(super) plan: HostedRoutePlan,
    pub(super) acknowledged: bool,
    pub(super) transport_local: Option<Ipv4Addr>,
    pub(super) gate: HostedOwnedIpGate,
}

impl ActiveProposal {
    pub(super) fn retire(&mut self) {
        self.acknowledged = false;
        self.transport_local = None;
        self.gate.retire();
    }
}

pub(super) struct SharedState {
    pub(super) stopped: bool,
    pub(super) worker_thread: Option<ThreadId>,
    pub(super) inbox: Option<Arc<OwnedIpInbox>>,
    pub(super) node: Option<NodeHandle>,
    pub(super) senders: BTreeMap<u64, IpSender>,
    pub(super) active: Option<ActiveProposal>,
    pub(super) selection_id: i64,
    pub(super) management_epoch: i64,
    pub(super) active_requests: BTreeMap<i64, ActiveManagementRequest>,
    pub(super) qualifications: BTreeMap<i64, QualificationGrant>,
    pub(super) rx_queue: VecDeque<(u64, ReceivedIpPacket)>,
}

impl Default for SharedState {
    fn default() -> Self {
        Self {
            stopped: false,
            worker_thread: None,
            inbox: None,
            node: None,
            senders: BTreeMap::new(),
            active: None,
            selection_id: 1,
            management_epoch: 1,
            active_requests: BTreeMap::new(),
            qualifications: BTreeMap::new(),
            rx_queue: VecDeque::new(),
        }
    }
}

impl SharedState {
    fn admit_request(
        &mut self,
        tx: &mpsc::Sender<ManagementCommand>,
        epoch: i64,
        token: i64,
        request: serde_json::Value,
    ) -> Result<i64, ManagementRefusal> {
        if self.stopped || self.management_epoch != epoch {
            return Err(ManagementRefusal::Revoked);
        }
        if token <= 0 {
            return Err(ManagementRefusal::Unconfirmed);
        }
        // Reserve before registration. A rejected submission cannot produce
        // a phantom callback when this epoch retires.
        let slot = tx.try_reserve().map_err(|err| match err {
            mpsc::error::TrySendError::Full(_) => ManagementRefusal::Busy,
            mpsc::error::TrySendError::Closed(_) => ManagementRefusal::Revoked,
        })?;
        if self.active_requests.len() >= MAX_MANAGEMENT_REQUESTS {
            return Err(ManagementRefusal::Busy);
        }
        let (cancel_tx, cancel_rx) = watch::channel(false);
        self.active_requests.insert(
            token,
            ActiveManagementRequest {
                epoch,
                cancel: cancel_tx,
            },
        );
        slot.send(ManagementCommand {
            epoch,
            token,
            request,
            cancel: cancel_rx,
        });
        Ok(token)
    }

    fn invalidate_packets(&mut self) {
        // A packet may still be waiting in the frame or IP channel when
        // ack_watch wakes a reader with the replacement installation's gate.
        for sender in self.senders.values() {
            sender.invalidate_queued_packets();
        }
        self.rx_queue.clear();
    }

    pub(super) fn retire_active(&mut self) -> Option<Arc<OwnedIpInbox>> {
        if let Some(mut old) = self.active.take() {
            old.retire();
        }
        self.invalidate_packets();
        let inbox = self.inbox.clone();
        if let Some(ref inbox) = inbox {
            inbox.advance();
        }
        inbox
    }

    /// Retirement and completion race for the same entry. Only the winner
    /// owns a terminal receipt. Never publish callbacks while holding state.
    pub(super) fn finish_request(&mut self, epoch: i64, token: i64) -> Option<bool> {
        if self.stopped
            || self.management_epoch != epoch
            || self.active_requests.get(&token)?.epoch != epoch
        {
            return None;
        }
        let entry = self.active_requests.remove(&token)?;
        let cancelled = *entry.cancel.borrow();
        if cancelled {
            self.qualifications.remove(&token);
        }
        Some(cancelled)
    }

    pub(super) fn bump_management_epoch(&mut self) -> Vec<(i64, i64)> {
        let retired: Vec<(i64, i64)> = std::mem::take(&mut self.active_requests)
            .into_iter()
            .map(|(token, entry)| {
                let _ = entry.cancel.send(true);
                (token, entry.epoch)
            })
            .collect();
        self.qualifications.clear();
        if !self.stopped {
            self.management_epoch = self.management_epoch.saturating_add(1).max(1);
        } else {
            self.management_epoch = 0;
        }
        retired
    }

    pub(super) fn install_proposal(
        &mut self,
        next_route: &AtomicI64,
        selection: i64,
        plan: Option<HostedRoutePlan>,
        physical_network: i64,
    ) -> bool {
        if self.stopped || self.selection_id != selection {
            return false;
        }
        let same = match (&self.active, &plan) {
            (Some(current), Some(next)) => {
                current.selection == selection
                    && current.physical_network == physical_network
                    && current.plan == *next
            }
            (None, None) => true,
            _ => false,
        };
        if same {
            return false;
        }
        self.retire_active();
        if let Some(plan) = plan {
            let route_handle = next_route.fetch_add(1, Ordering::Relaxed);
            self.active = Some(ActiveProposal {
                route_handle,
                selection,
                physical_network,
                plan,
                acknowledged: false,
                transport_local: None,
                gate: HostedOwnedIpGate::new(),
            });
        }
        true
    }

    pub(super) fn acknowledge(
        &mut self,
        route: i64,
        selection: i64,
        physical: i64,
        verdict: i32,
    ) -> (bool, Option<Arc<OwnedIpInbox>>) {
        if self.stopped {
            return (false, None);
        }
        let Some(active) = self.active.as_mut() else {
            return (false, None);
        };
        if active.route_handle != route
            || active.selection != selection
            || active.physical_network != physical
        {
            return (false, None);
        }
        if verdict == 1 {
            // Re-mint a fresh gate after an earlier failure retired the old one,
            // while keeping any pre-existing clones permanently revoked.
            if !active.acknowledged || !active.gate.is_active() {
                active.gate.retire();
                active.gate = HostedOwnedIpGate::new();
                active.acknowledged = true;
                // Exclude packets admitted while no host was installed.
                self.invalidate_packets();
            }
            (true, None)
        } else {
            active.retire();
            self.invalidate_packets();
            (false, self.inbox.clone())
        }
    }

    pub(super) fn acknowledge_transport(
        &mut self,
        route: i64,
        selection: i64,
        physical: i64,
        local: Ipv4Addr,
    ) -> bool {
        if self.stopped || !is_supported_private_prefix(IpAddr::V4(local), 32) {
            return false;
        }
        let Some(active) = self.active.as_mut() else {
            return false;
        };
        if active.route_handle != route
            || active.selection != selection
            || active.physical_network != physical
            || !active.acknowledged
            || !active.gate.is_active()
        {
            return false;
        }
        if active
            .transport_local
            .replace(local)
            .is_some_and(|old| old != local)
        {
            // Route and selection can stay unchanged across a host TUN rebind.
            // Revoke every writer that captured the old address before publishing the new one.
            active.gate.retire();
            active.gate = HostedOwnedIpGate::new();
            self.invalidate_packets();
            if let Some(inbox) = &self.inbox {
                inbox.advance();
            }
        }
        true
    }

    pub(super) fn owned_ip_gate(
        &self,
        route: i64,
        network: u64,
        entrance: Ipv4Addr,
        local: Option<Ipv4Addr>,
    ) -> Option<HostedOwnedIpGate> {
        if self.stopped {
            return None;
        }
        let active = self.active.as_ref()?;
        if active.route_handle != route
            || !active.acknowledged
            || !active.gate.is_active()
            || active.transport_local.is_none()
            || (local.is_some() && active.transport_local != local)
        {
            return None;
        }
        let info = active.plan.networks.get(&network)?;
        if !info.signed.assigned_ipv4.contains(&entrance) {
            return None;
        }
        Some(active.gate.clone())
    }
}

pub(crate) struct HostedSessionHandle {
    pub(super) host: Arc<HostedHost>,
    pub(super) responder: bool,
    pub(super) next_route: AtomicI64,
    pub(super) next_token: AtomicI64,
    pub(super) started: AtomicBool,
    pub(super) stopped: AtomicBool,
    pub(super) active_watch: watch::Sender<bool>,
    pub(super) refresh_watch: watch::Sender<()>,
    pub(super) ack_watch: watch::Sender<u64>,
    pub(super) profiles_watch: watch::Sender<(i64, BTreeMap<u64, NetworkPolicy>)>,
    pub(super) mgmt_tx: Mutex<Option<mpsc::Sender<ManagementCommand>>>,
    pub(super) state: Mutex<SharedState>,
}

impl HostedSessionHandle {
    pub(crate) fn new(host: Arc<HostedHost>, responder: bool) -> Self {
        let (active_watch, _) = watch::channel(true);
        let (refresh_watch, _) = watch::channel(());
        let (ack_watch, _) = watch::channel(0u64);
        let (profiles_watch, _) = watch::channel((1, BTreeMap::new()));
        Self {
            host,
            responder,
            next_route: AtomicI64::new(1),
            next_token: AtomicI64::new(1),
            started: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            active_watch,
            refresh_watch,
            ack_watch,
            profiles_watch,
            mgmt_tx: Mutex::new(None),
            state: Mutex::new(SharedState::default()),
        }
    }

    pub(crate) fn try_begin_run(&self) -> bool {
        !self.stopped.load(Ordering::Acquire)
            && self
                .started
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
    }

    pub(super) fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    #[cfg(feature = "hosted-service-ports")]
    pub(crate) fn owned_ip_inbox(&self) -> Option<Arc<OwnedIpInbox>> {
        self.state.lock().ok()?.inbox.clone()
    }

    #[cfg(feature = "hosted-service-ports")]
    pub(crate) fn node_handle_external(&self) -> Option<NodeHandle> {
        let state = self.state.lock().ok()?;
        if state.worker_thread == Some(std::thread::current().id()) {
            return None;
        }
        state.node.clone()
    }

    pub(crate) fn owned_ip_gate(
        &self,
        route: i64,
        network: u64,
        entrance: Ipv4Addr,
        local: Option<Ipv4Addr>,
    ) -> Option<HostedOwnedIpGate> {
        let state = self.state.lock().ok()?;
        state.owned_ip_gate(route, network, entrance, local)
    }

    pub(super) fn publish_retired(&self, retired: Vec<(i64, i64)>) {
        for (token, epoch) in retired {
            let encoded = json!({
                "token": token.to_string(),
                "epoch": epoch.to_string(),
                "state": "retired",
            })
            .to_string();
            let _ = self.host.publish_management(&encoded);
        }
    }

    pub(crate) fn replace_profiles(&self, encoded: &str) -> Option<String> {
        if self.stopped.load(Ordering::Acquire) || encoded.len() > MAX_JSON_BYTES {
            return None;
        }
        let parsed: SelectionRequest = serde_json::from_str(encoded).ok()?;
        let mut unsupported = Vec::new();
        let mut desired = BTreeMap::new();
        for profile in parsed.profiles {
            let id = hex_id(&profile.id, 16).ok()?;
            let policy = NetworkPolicy::from_flags(profile.flags);
            if policy.global || policy.default_route || policy.dns {
                unsupported.push(json!({
                    "network": format!("{id:016x}"),
                    "global": policy.global,
                    "defaultRoute": policy.default_route,
                    "dns": policy.dns,
                }));
            }
            desired.insert(
                id,
                NetworkPolicy {
                    managed: policy.managed,
                    global: false,
                    default_route: false,
                    dns: false,
                },
            );
        }
        let retired = {
            let mut state = self.state.lock().ok()?;
            if state.stopped {
                return None;
            }
            state.selection_id = parsed
                .generation
                .max(state.selection_id.saturating_add(1))
                .max(1);
            state.retire_active();
            let retired = state.bump_management_epoch();
            // Publish the selection snapshot while holding `state` so concurrent
            // replace_profiles calls cannot reorder watch updates against selection_id.
            self.profiles_watch
                .send_replace((state.selection_id, desired));
            retired
        };
        self.publish_retired(retired);
        self.ack_watch.send_modify(|n| *n = n.wrapping_add(1));
        let _ = self.host.hosted_changed();
        Some(json!({ "unsupported": unsupported }).to_string())
    }

    pub(crate) fn route_proposal(&self) -> Option<String> {
        let state = self.state.lock().ok()?;
        if state.stopped {
            return None;
        }
        let active = state.active.as_ref()?;
        Some(active.plan.encode_json(
            active.route_handle,
            active.selection,
            active.physical_network,
        ))
    }

    pub(crate) fn management_epoch(&self) -> i64 {
        self.state
            .lock()
            .ok()
            .filter(|state| !state.stopped)
            .map_or(0, |state| state.management_epoch)
    }

    pub(crate) fn request_management(
        &self,
        epoch: i64,
        encoded: String,
    ) -> Result<i64, ManagementRefusal> {
        if epoch <= 0 || self.stopped.load(Ordering::Acquire) {
            return Err(ManagementRefusal::Revoked);
        }
        if encoded.len() > MAX_JSON_BYTES {
            return Err(ManagementRefusal::Rejected);
        }
        let request = serde_json::from_str(&encoded).map_err(|_| ManagementRefusal::Rejected)?;
        let tx = self
            .mgmt_tx
            .lock()
            .map_err(|_| ManagementRefusal::Unconfirmed)?
            .clone()
            .ok_or(ManagementRefusal::Revoked)?;
        let token = self.next_token.fetch_add(1, Ordering::Relaxed);
        self.state
            .lock()
            .map_err(|_| ManagementRefusal::Unconfirmed)?
            .admit_request(&tx, epoch, token, request)
    }

    pub(crate) fn cancel_management(&self, epoch: i64, token: i64) -> bool {
        let Ok(state) = self.state.lock() else {
            return false;
        };
        if state.stopped || state.management_epoch != epoch {
            return false;
        }
        state
            .active_requests
            .get(&token)
            .is_some_and(|entry| entry.epoch == epoch && !entry.cancel.send_replace(true))
    }

    pub(crate) fn acknowledge(
        &self,
        route: i64,
        selection: i64,
        physical: i64,
        verdict: i32,
    ) -> bool {
        let (accepted, inbox_to_advance) = {
            let Ok(mut state) = self.state.lock() else {
                return false;
            };
            state.acknowledge(route, selection, physical, verdict)
        };
        if let Some(inbox) = inbox_to_advance {
            inbox.advance();
        }
        self.ack_watch.send_modify(|n| *n = n.wrapping_add(1));
        accepted
    }

    pub(crate) fn acknowledge_transport(
        &self,
        route: i64,
        selection: i64,
        physical: i64,
        local: Ipv4Addr,
    ) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        let accepted = state.acknowledge_transport(route, selection, physical, local);
        drop(state);
        if accepted {
            self.ack_watch.send_modify(|n| *n = n.wrapping_add(1));
        }
        accepted
    }

    pub(crate) fn private_peer_credential(
        &self,
        route: i64,
        network: u64,
        member: u64,
    ) -> Option<String> {
        let (node, selection, physical, revision) = {
            let state = self.state.lock().ok()?;
            if state.stopped || state.worker_thread == Some(std::thread::current().id()) {
                return None;
            }
            let active = state.active.as_ref()?;
            if active.route_handle != route || !active.acknowledged {
                return None;
            }
            let info = active.plan.networks.get(&network)?;
            (
                state.node.clone()?,
                active.selection,
                active.physical_network,
                info.signed.revision,
            )
        };
        let ipv4 = node.hosted_peer_ipv4(member, network, revision)?;
        Some(
            json!({
                "generation": route,
                "selection": selection,
                "physicalNetwork": physical,
                "network": format!("{network:016x}"),
                "member": format!("{member:010x}"),
                "ipv4": ipv4.to_string(),
            })
            .to_string(),
        )
    }

    pub(crate) fn submit(&self, route: i64, packet: Vec<u8>) -> i32 {
        let (sender, gateway, gate) = {
            let Ok(state) = self.state.lock() else {
                return -1;
            };
            if state.stopped {
                return -1;
            }
            let Some(active) = state.active.as_ref() else {
                return -1;
            };
            if active.route_handle != route || !active.acknowledged {
                return -1;
            }
            if packet.len() > usize::from(active.plan.mtu) {
                return -2;
            }
            let Some((id, gateway)) = active.plan.route(&packet) else {
                return -2;
            };
            let Some(sender) = state.senders.get(&id).cloned() else {
                return -1;
            };
            (sender, gateway, active.gate.clone())
        };
        match gate.with_current(|| sender.enqueue(packet, gateway)) {
            Some(Ok(())) => 1,
            Some(Err(error)) if error.kind() == io::ErrorKind::WouldBlock => 0,
            _ => -1,
        }
    }

    pub(crate) fn write_next(&self, route: i64) -> i32 {
        let (packet, gate) = loop {
            let Ok(mut state) = self.state.lock() else {
                return -1;
            };
            let state = &mut *state;
            if state.stopped {
                return -1;
            }
            let Some(active) = state.active.as_ref() else {
                return -1;
            };
            if active.route_handle != route || !active.acknowledged {
                return -1;
            }
            let Some((id, candidate)) = state.rx_queue.pop_front() else {
                return 0;
            };
            if candidate.is_deliverable()
                && packet_endpoints(candidate.packet())
                    .is_some_and(|(_, dst)| active.plan.accepts_local_address(id, dst))
            {
                break (candidate, active.gate.clone());
            }
        };
        // No session mutex across JNI. The nonblocking final-write callback
        // cannot reenter RustTier, and retirement waits for this guard.
        gate.with_current(|| {
            if !packet.is_deliverable() {
                return -2;
            }
            let expected = packet.packet().len();
            match self.host.write_hosted_packet(packet.packet()) {
                Ok(written) if written as usize == expected => written,
                _ => -2,
            }
        })
        .unwrap_or(-1)
    }

    pub(crate) fn refresh(&self) -> bool {
        if self.stopped.load(Ordering::Acquire) {
            return false;
        }
        let retired = {
            let Ok(mut state) = self.state.lock() else {
                return false;
            };
            if state.stopped {
                return false;
            }
            state.retire_active();
            state.bump_management_epoch()
        };
        self.publish_retired(retired);
        self.ack_watch.send_modify(|n| *n = n.wrapping_add(1));
        self.refresh_watch.send_replace(());
        let _ = self.host.hosted_changed();
        true
    }

    pub(crate) fn revoke(&self, route: i64) -> bool {
        let retired = {
            let Ok(mut state) = self.state.lock() else {
                return false;
            };
            let matches = state
                .active
                .as_ref()
                .is_some_and(|active| active.route_handle == route);
            if !matches {
                return false;
            }
            state.retire_active();
            state.bump_management_epoch()
        };
        self.publish_retired(retired);
        self.ack_watch.send_modify(|n| *n = n.wrapping_add(1));
        let _ = self.host.hosted_changed();
        true
    }

    pub(crate) fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        self.active_watch.send_replace(false);
        self.mark_stopped();
    }

    pub(crate) fn mark_stopped(&self) {
        self.stopped.store(true, Ordering::Release);
        if let Ok(mut tx) = self.mgmt_tx.lock() {
            tx.take();
        }
        let retired = {
            let Ok(mut state) = self.state.lock() else {
                return;
            };
            state.stopped = true;
            state.retire_active();
            state.senders.clear();
            state.node = None;
            state.bump_management_epoch()
        };
        self.publish_retired(retired);
    }

    pub(super) fn install_proposal(
        &self,
        selection: i64,
        plan: Option<HostedRoutePlan>,
        physical_network: i64,
    ) {
        let changed = {
            let Ok(mut state) = self.state.lock() else {
                return;
            };
            state.install_proposal(&self.next_route, selection, plan, physical_network)
        };
        if changed {
            self.ack_watch.send_modify(|n| *n = n.wrapping_add(1));
            let _ = self.host.hosted_changed();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    use crate::hosted_session::route_plan::{HostedNetworkPlan, HostedSignedNetworkInfo, Prefix};

    fn sample_plan(network: u64, ip: Ipv4Addr) -> HostedRoutePlan {
        HostedRoutePlan {
            mtu: 1280,
            networks: BTreeMap::from([(
                network,
                HostedNetworkPlan {
                    addresses: vec![(IpAddr::V4(ip), 24)],
                    routes: vec![(Prefix::new(IpAddr::V4(ip), 24).unwrap(), None)],
                    signed: HostedSignedNetworkInfo {
                        network,
                        revision: 1,
                        assigned: vec![format!("{ip}/24")],
                        assigned_ipv4: BTreeSet::from([ip]),
                        managed: Vec::new(),
                    },
                },
            )]),
        }
    }

    #[test]
    fn route_install_failure_and_retry_mints_fresh_owned_ip_gate() {
        let next_route = AtomicI64::new(1);
        let mut state = SharedState::default();
        let ip: Ipv4Addr = "10.244.4.1".parse().unwrap();
        let plan = sample_plan(0x1111_2222_3333_4444, ip);

        assert!(state.install_proposal(&next_route, 1, Some(plan.clone()), 1));
        let route = state.active.as_ref().unwrap().route_handle;
        let old_gate = state.active.as_ref().unwrap().gate.clone();
        assert!(old_gate.is_active());

        // Initial installation fails (verdict = 3): gate is retired permanently.
        let (accepted, _) = state.acknowledge(route, 1, 1, 3);
        assert!(!accepted);
        assert!(!old_gate.is_active());
        assert!(
            state
                .owned_ip_gate(route, 0x1111_2222_3333_4444, ip, Some(ip))
                .is_none()
        );

        // Re-evaluating the same plan does not recreate the proposal.
        assert!(!state.install_proposal(&next_route, 1, Some(plan), 1));

        // Same-config retry succeeds and mints a brand-new active gate.
        let (accepted, _) = state.acknowledge(route, 1, 1, 1);
        assert!(accepted);
        assert!(state.acknowledge_transport(route, 1, 1, ip));
        let new_gate = state
            .owned_ip_gate(route, 0x1111_2222_3333_4444, ip, Some(ip))
            .expect("retry must restore owned_ip_gate");
        assert!(new_gate.is_active());
        assert!(!old_gate.is_active());

        // Duplicate idempotent ACK must not retire the live gate.
        let (accepted, _) = state.acknowledge(route, 1, 1, 1);
        assert!(accepted);
        assert!(new_gate.is_active());
    }

    #[test]
    fn management_refusals_never_register_a_callback_or_return_a_token() {
        use ManagementRefusal::{Busy, Rejected, Revoked, Unconfirmed};
        assert_eq!(
            [Busy, Revoked, Rejected, Unconfirmed].map(|r| r as i64),
            [-1, -2, -3, 0]
        );
        let mut state = SharedState::default();
        let (tx, mut rx) = mpsc::channel(1);
        let read = json!({"kind":"moons"});
        assert_eq!(state.admit_request(&tx, 1, 1, read.clone()), Ok(1));
        assert_eq!(state.admit_request(&tx, 1, 2, read.clone()), Err(Busy));
        assert_eq!(state.admit_request(&tx, 2, 3, read.clone()), Err(Revoked));
        assert_eq!(rx.try_recv().unwrap().token, 1);
        assert!(rx.try_recv().is_err());
        for token in 2..=MAX_MANAGEMENT_REQUESTS as i64 {
            assert_eq!(state.admit_request(&tx, 1, token, read.clone()), Ok(token));
            assert_eq!(rx.try_recv().unwrap().token, token);
        }
        // The queue drained, but the outstanding-work limit still applies.
        let next = MAX_MANAGEMENT_REQUESTS as i64 + 1;
        assert_eq!(state.admit_request(&tx, 1, next, read.clone()), Err(Busy));
        assert_eq!(state.finish_request(1, next), None);
        assert_eq!(state.finish_request(1, 1), Some(false));
        assert_eq!(state.admit_request(&tx, 1, next, read.clone()), Ok(next));
        drop(rx);
        assert_eq!(state.admit_request(&tx, 1, next + 1, read), Err(Revoked));
        assert_eq!(state.bump_management_epoch().len(), MAX_MANAGEMENT_REQUESTS);
    }

    #[test]
    fn cancellation_retirement_and_completion_have_one_terminal_owner() {
        let mut state = SharedState::default();
        let request = || ActiveManagementRequest {
            epoch: 1,
            cancel: watch::channel(false).0,
        };
        for token in 1..=3 {
            state.active_requests.insert(token, request());
        }
        assert_eq!(state.finish_request(2, 1), None);
        assert_eq!(state.finish_request(1, 1), Some(false));
        assert_eq!(state.finish_request(1, 1), None);
        state.active_requests[&2].cancel.send_replace(true);
        assert_eq!(state.finish_request(1, 2), Some(true));
        assert_eq!(state.bump_management_epoch(), vec![(3, 1)]);
        assert_eq!(state.finish_request(1, 3), None);
        assert_eq!(state.finish_request(2, 3), None);
    }

    #[test]
    fn transport_change_invalidates_queued_and_borrowed_writes() {
        let mut state = SharedState::default();
        let ip = Ipv4Addr::new(10, 2, 0, 1);
        let local = Ipv4Addr::new(10, 3, 0, 1);
        let replacement = Ipv4Addr::new(10, 3, 0, 2);
        state.inbox = Some(Arc::new(OwnedIpInbox::default()));
        assert!(state.install_proposal(&AtomicI64::new(1), 1, Some(sample_plan(3, ip)), 1));
        assert!(state.acknowledge(1, 1, 1, 1).0);
        assert!(state.acknowledge_transport(1, 1, 1, local));
        let gate = state.owned_ip_gate(1, 3, ip, Some(local)).unwrap();
        let epoch = state.inbox.as_ref().unwrap().epoch();
        assert!(state.acknowledge_transport(1, 1, 1, local));
        assert!(gate.is_active());
        assert!(state.acknowledge_transport(1, 1, 1, replacement));
        assert_ne!(state.inbox.as_ref().unwrap().epoch(), epoch);
        assert_eq!(gate.with_current(|| 1), None);
        assert!(state.owned_ip_gate(1, 3, ip, Some(local)).is_none());
        let next = state.owned_ip_gate(1, 3, ip, Some(replacement)).unwrap();
        assert_eq!(next.with_current(|| 1), Some(1));
        state.retire_active();
        assert_eq!(next.with_current(|| 1), None);
    }

    #[test]
    fn stale_route_proposal_from_prior_selection_is_rejected() {
        let next_route = AtomicI64::new(1);
        let mut state = SharedState::default();
        let plan_a = sample_plan(0xaaaa, "10.244.1.1".parse().unwrap());
        let plan_b = sample_plan(0xbbbb, "10.244.2.1".parse().unwrap());

        state.selection_id = 2;
        state.retire_active();

        // Stale proposal from selection 1 must be rejected without touching state.active.
        assert!(!state.install_proposal(&next_route, 1, Some(plan_a), 1));
        assert!(state.active.is_none());

        // Proposal matching selection 2 installs with selection = 2.
        assert!(state.install_proposal(&next_route, 2, Some(plan_b.clone()), 1));
        let active = state.active.as_ref().unwrap();
        assert_eq!(active.selection, 2);
        assert_eq!(active.plan, plan_b);
    }
}
