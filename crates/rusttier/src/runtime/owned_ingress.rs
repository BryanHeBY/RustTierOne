//! Explicit IPv4 input ownership for the private Android packet actor.

use std::collections::BTreeMap;
use std::io;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard};

use tokio::sync::{Notify, mpsc};

use crate::{EthernetFrame, OwnedIpFrame, OwnedIpOrigin};

mod claims;
use claims::Claim;

const MAX_DESTINATIONS: usize = 32;
const QUEUE_DEPTH: usize = 16;

type Destination = (u64, Ipv4Addr);

pub(crate) struct WriteGate(RwLock<bool>);

impl WriteGate {
    pub(crate) fn acquire(&self) -> io::Result<RwLockReadGuard<'_, bool>> {
        self.0
            .try_read()
            .ok()
            .filter(|active| **active)
            .ok_or_else(|| io::ErrorKind::PermissionDenied.into())
    }

    fn retire(&self) {
        *self.0.write().unwrap_or_else(|error| error.into_inner()) = false;
    }
}

/// A host-approved source and local IPv4 destination on an exact network.
/// A permit still requires normal native peer/member/address verification.
#[derive(Clone, Copy)]
pub struct OwnedIpRoute {
    /// Network for the private destination.
    pub network: u64,
    /// Authorized remote member for this scope.
    pub member: u64,
    /// Exact source approved by the host and authenticated by the native node.
    pub source: Ipv4Addr,
    /// Exact destination on the active host interface.
    pub destination: Ipv4Addr,
}

impl OwnedIpRoute {
    fn destination_key(self) -> Destination {
        (self.network, self.destination)
    }

    fn allows(self, origin: OwnedIpOrigin, uses_managed_route: bool) -> bool {
        // A gateway's ownership of its next hop does not certify the exact
        // source requested by an exclusive subscription.
        !uses_managed_route
            && self.network == origin.network
            && self.network >> 24 == origin.controller
            && self.member == origin.member
            && self.source == origin.source
            && self.destination == origin.destination
    }
}

enum Admission {
    Exact(OwnedIpRoute),
    #[cfg(feature = "hosted-service-ports")]
    Service(crate::hosted_service_ports::ServicePortPolicy),
}

struct Installed {
    admission: Admission,
    gate: Arc<WriteGate>,
    packets: mpsc::Sender<OwnedIpFrame>,
}

struct ClaimedDestination {
    ownership: Claim,
    installed: Option<Installed>,
}

struct State {
    epoch: u64,
    revision: u64,
    closed: bool,
    bound: bool,
    // Keep the exact ownership of retired work. Mapped ports retain their
    // deny entry, while unrelated packets on a shared address stay ordinary.
    claimed: BTreeMap<Destination, ClaimedDestination>,
}

impl State {
    fn changed(&mut self) {
        if let Some(next) = self.revision.checked_add(1) {
            self.revision = next;
        } else {
            self.closed = true;
        }
    }
}

/// One inbox per runtime instance. Unclaimed destinations use the ordinary port.
pub struct OwnedIpInbox {
    state: Mutex<State>,
    wire_revision: AtomicU64,
    queue_full: AtomicU64,
    ready: Notify,
}

pub(crate) struct WireDispatch<'a>(&'a AtomicU64);

impl Drop for WireDispatch<'_> {
    fn drop(&mut self) {
        self.0.store(0, Ordering::Release);
    }
}

impl Default for OwnedIpInbox {
    fn default() -> Self {
        Self {
            state: Mutex::new(State {
                epoch: 1,
                revision: 1,
                closed: false,
                bound: false,
                claimed: BTreeMap::new(),
            }),
            wire_revision: AtomicU64::new(0),
            queue_full: AtomicU64::new(0),
            ready: Notify::new(),
        }
    }
}

impl OwnedIpInbox {
    /// The current owner epoch. Zero denotes a stopped runtime.
    pub fn epoch(&self) -> u64 {
        let state = self.state.lock().unwrap();
        if state.closed { 0 } else { state.epoch }
    }

    /// Count authenticated receipts rejected at capacity across this inbox's
    /// lifetime. A full mapping still owns the frame. Falling through to the
    /// ordinary TUN would change which service receives it under load.
    pub fn queue_full(&self) -> u64 {
        self.queue_full.load(Ordering::Relaxed)
    }

    fn reserve<'a, T>(&self, packets: &'a mpsc::Sender<T>) -> Option<mpsc::Permit<'a, T>> {
        match packets.try_reserve() {
            Ok(permit) => Some(permit),
            Err(mpsc::error::TrySendError::Full(())) => {
                self.queue_full.fetch_add(1, Ordering::Relaxed);
                None
            }
            Err(mpsc::error::TrySendError::Closed(())) => None,
        }
    }

    /// Wait for the packet actor to have work. The actor drains its current scopes.
    pub async fn ready(&self) {
        self.ready.notified().await;
    }

    /// Replace the current host epoch and invalidate all queued receipts.
    pub fn advance(&self) {
        let mut state = self.state.lock().unwrap();
        state.changed();
        if let Some(next) = state.epoch.checked_add(1) {
            state.epoch = next;
        } else {
            state.closed = true;
        }
        for registration in state.claimed.values_mut() {
            if let Some(old) = registration.installed.take() {
                old.gate.retire();
            }
        }
    }

    pub(crate) fn bind_runtime(&self) -> io::Result<()> {
        let mut state = self.state.lock().unwrap();
        if state.closed || state.bound {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        state.bound = true;
        Ok(())
    }

    /// Invalidate all receipts and reject future registration permanently.
    pub(crate) fn close(&self) {
        let mut state = self.state.lock().unwrap();
        state.closed = true;
        for registration in state.claimed.values_mut() {
            if let Some(old) = registration.installed.take() {
                old.gate.retire();
            }
        }
    }

    /// Claim a private exact destination and accept only the approved source.
    /// The actor must independently hold its current interface/route guard at write time.
    pub fn attach(
        self: &Arc<Self>,
        epoch: u64,
        route: OwnedIpRoute,
    ) -> io::Result<OwnedIpSubscription> {
        if route.network >> 24 == 0
            || route.member == 0
            || route.member >> 40 != 0
            || route.source == route.destination
            || !route.source.is_private()
            || !route.destination.is_private()
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.install(epoch, route.destination_key(), Admission::Exact(route))
    }

    /// Own only configured transport ports on a shared network IPv4 address.
    #[cfg(feature = "hosted-service-ports")]
    pub fn attach_service(
        self: &Arc<Self>,
        epoch: u64,
        policy: crate::hosted_service_ports::ServicePortPolicy,
    ) -> io::Result<OwnedIpSubscription> {
        self.install(epoch, policy.key(), Admission::Service(policy))
    }

    fn install(
        self: &Arc<Self>,
        epoch: u64,
        key: Destination,
        admission: Admission,
    ) -> io::Result<OwnedIpSubscription> {
        let mut state = self.state.lock().unwrap();
        if state.closed || state.epoch != epoch {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let ownership = match &admission {
            Admission::Exact(_) => Claim::exact(),
            #[cfg(feature = "hosted-service-ports")]
            Admission::Service(policy) => Claim::service(policy),
        };
        if let Some(old) = state.claimed.get(&key) {
            if old.installed.is_some() {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            if !old.ownership.can_follow(&ownership) {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        } else if state.claimed.len() >= MAX_DESTINATIONS {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        state.changed();
        if state.closed {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let gate = Arc::new(WriteGate(RwLock::new(true)));
        let (packets, receiver) = mpsc::channel(QUEUE_DEPTH);
        let installed = Some(Installed {
            admission,
            gate: gate.clone(),
            packets,
        });
        match state.claimed.entry(key) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(ClaimedDestination {
                    ownership,
                    installed,
                });
            }
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                let claimed = entry.get_mut();
                claimed.ownership.extend(ownership);
                claimed.installed = installed;
            }
        }
        Ok(OwnedIpSubscription {
            inbox: self.clone(),
            key,
            gate,
            receiver,
        })
    }

    // The owner thread processes native callbacks synchronously. An older
    // packet cannot bind a new subscription after a same-address reattach.
    pub(crate) fn enter_wire(&self) -> WireDispatch<'_> {
        let revision = self.state.lock().unwrap().revision;
        self.wire_revision.store(revision, Ordering::Release);
        WireDispatch(&self.wire_revision)
    }

    pub(crate) fn deliver(&self, mut frame: OwnedIpFrame) -> bool {
        let origin = frame.origin();
        let state = self.state.lock().unwrap();
        let Some(claim) = state.claimed.get(&(origin.network, origin.destination)) else {
            return false;
        };
        // Ownership answers whether ordinary ingress is allowed. Admission
        // below separately authenticates the source and current write lease.
        if !claim.ownership.matches(frame.ip_bytes()) {
            return false;
        }
        if !state.closed
            && self.wire_revision.load(Ordering::Acquire) == state.revision
            && let Some(installed) = &claim.installed
            && match &installed.admission {
                Admission::Exact(route) => route.allows(origin, frame.uses_managed_route()),
                #[cfg(feature = "hosted-service-ports")]
                Admission::Service(policy) => {
                    (!frame.uses_managed_route() || policy.accepts_managed_route_source())
                        && policy.accepts(origin, frame.ip_bytes())
                }
            }
            && let Some(slot) = self.reserve(&installed.packets)
        {
            frame.scope_to(installed.gate.clone());
            slot.send(frame);
            self.ready.notify_one();
        }
        true
    }

    pub(crate) fn claims_frame(&self, network: u64, frame: &EthernetFrame<'_>) -> bool {
        if frame.ether_type != 0x0800 {
            return false;
        }
        let Some(bytes) = frame
            .payload
            .get(16..20)
            .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
        else {
            return false;
        };
        self.state
            .lock()
            .unwrap()
            .claimed
            .get(&(network, bytes.into()))
            .is_some_and(|claim| claim.ownership.matches(frame.payload))
    }
}

/// Unique consumer for one approved route in the current host epoch.
pub struct OwnedIpSubscription {
    inbox: Arc<OwnedIpInbox>,
    key: Destination,
    gate: Arc<WriteGate>,
    receiver: mpsc::Receiver<OwnedIpFrame>,
}

impl OwnedIpSubscription {
    /// Whether this subscription's generation still allows packet operations.
    #[cfg(feature = "hosted-service-ports")]
    pub fn is_current(&self) -> bool {
        self.gate.acquire().is_ok()
    }

    /// Restore a coalesced wake after a bounded turn of dropped frames.
    /// Never call for a pending writer. That case needs a TUN-writable event.
    #[cfg(feature = "hosted-service-ports")]
    pub fn rearm_if_queued(&self) {
        rearm_pending(&self.receiver, &self.gate, &self.inbox.ready);
    }

    /// Take one authenticated receipt for dispatch on the app's packet actor.
    /// Empty returns None and a revoked route reports PermissionDenied.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> io::Result<Option<OwnedIpFrame>> {
        let _active = self.gate.acquire()?;
        for _ in 0..QUEUE_DEPTH {
            match self.receiver.try_recv() {
                Ok(frame) if frame.still_native_current() => return Ok(Some(frame)),
                Ok(_) => {}
                Err(mpsc::error::TryRecvError::Empty) => return Ok(None),
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    return Err(io::ErrorKind::NotConnected.into());
                }
            }
        }
        Ok(None)
    }
}

#[cfg(feature = "hosted-service-ports")]
fn rearm_pending<T>(receiver: &mpsc::Receiver<T>, gate: &WriteGate, ready: &Notify) {
    // A producer arriving after an empty check issues its own notification.
    if let Ok(_live) = gate.acquire()
        && !receiver.is_empty()
    {
        ready.notify_one();
    }
}

#[cfg(all(test, feature = "hosted-service-ports"))]
#[test]
fn rearm_only_queued_work_on_a_live_subscription() {
    let (sender, mut receiver) = mpsc::channel(QUEUE_DEPTH);
    let ready = Notify::new();
    let gate = WriteGate(RwLock::new(true));
    let woken = || std::pin::pin!(ready.notified()).enable();
    rearm_pending(&receiver, &gate, &ready);
    assert!(!woken());
    for i in 0..QUEUE_DEPTH {
        sender.try_send(i).unwrap();
    }
    let inbox = OwnedIpInbox::default();
    assert!(inbox.reserve(&sender).is_none());
    assert_eq!(inbox.queue_full(), 1);
    assert_eq!(receiver.try_recv(), Ok(0));
    inbox.reserve(&sender).unwrap().send(QUEUE_DEPTH);
    assert_eq!(inbox.queue_full(), 1);
    for i in 1..QUEUE_DEPTH {
        assert_eq!(receiver.try_recv(), Ok(i));
    }
    rearm_pending(&receiver, &gate, &ready);
    assert!(woken());
    assert!(!woken());
    gate.retire();
    rearm_pending(&receiver, &gate, &ready);
    assert!(!woken());
    receiver.close();
    assert!(inbox.reserve(&sender).is_none());
    assert_eq!(inbox.queue_full(), 1);
}

impl Drop for OwnedIpSubscription {
    fn drop(&mut self) {
        let mut state = self.inbox.state.lock().unwrap();
        if let Some(slot) = state.claimed.get_mut(&self.key)
            && slot
                .installed
                .as_ref()
                .is_some_and(|entry| Arc::ptr_eq(&entry.gate, &self.gate))
        {
            slot.installed = None;
            state.changed();
        }
        self.gate.retire();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_route_always_requires_direct_source_ownership() {
        let route = OwnedIpRoute {
            network: 0x1234_5678_9a00_0001,
            member: 0x0011_2233_4455,
            source: Ipv4Addr::new(10, 244, 9, 2),
            destination: Ipv4Addr::new(10, 244, 4, 1),
        };
        let origin = OwnedIpOrigin {
            network: route.network,
            member: route.member,
            controller: route.network >> 24,
            receiver: 1,
            source: route.source,
            destination: route.destination,
        };
        assert!(route.allows(origin, false));
        assert!(!route.allows(origin, true));
    }

    #[test]
    fn inbox_epoch_advance_and_close_invalidate_subscriptions() {
        let inbox = Arc::new(OwnedIpInbox::default());
        let initial = inbox.epoch();
        assert!(initial > 0);
        inbox.bind_runtime().unwrap();
        assert!(inbox.bind_runtime().is_err());

        let route = OwnedIpRoute {
            network: 0x1234_5678_9a00_0001,
            member: 0x0011_2233_4455,
            source: Ipv4Addr::new(10, 244, 4, 2),
            destination: Ipv4Addr::new(10, 244, 4, 1),
        };
        let mut sub = inbox.attach(initial, route).unwrap();
        assert!(sub.next().unwrap().is_none());
        assert!(inbox.claims_frame(
            route.network,
            &EthernetFrame {
                source: [1; 6],
                destination: [2; 6],
                ether_type: 0x0800,
                vlan_id: 0,
                payload: &[
                    0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 10, 244, 4, 2, 10, 244, 4, 1,
                ],
            },
        ));

        inbox.advance();
        assert!(inbox.epoch() > initial);
        assert_eq!(
            sub.next().err().unwrap().kind(),
            io::ErrorKind::PermissionDenied
        );
        inbox.close();
        assert_eq!(inbox.epoch(), 0);
        assert!(inbox.attach(initial, route).is_err());
    }

    #[test]
    fn attach_rejects_non_private_or_duplicate_endpoints() {
        let inbox = Arc::new(OwnedIpInbox::default());
        let epoch = inbox.epoch();
        let public = OwnedIpRoute {
            network: 0x1234_5678_9a00_0001,
            member: 1,
            source: Ipv4Addr::new(8, 8, 8, 8),
            destination: Ipv4Addr::new(10, 244, 4, 1),
        };
        assert_eq!(
            inbox.attach(epoch, public).err().unwrap().kind(),
            io::ErrorKind::InvalidInput
        );
        let same = OwnedIpRoute {
            source: Ipv4Addr::new(10, 244, 4, 1),
            ..public
        };
        assert_eq!(
            inbox.attach(epoch, same).err().unwrap().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
