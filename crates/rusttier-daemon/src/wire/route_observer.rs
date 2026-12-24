//! Bounded, independent Linux routing observer. No daemon startup hook.
//!
//! Currently compiled only for the documented manual integration check:
//! `cargo test -p rusttier-daemon --lib real_linux_explicit_observer -- --ignored`.
//! Run the check in a private Linux network namespace for a quiet route table.
//! This module reads kernel state, publishes no route details, and neither
//! modifies routes nor requests a tunnel reconnect. An epoch is a local
//! observation, not an atomic guarantee that kernel routing cannot change.

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use netlink_packet_core::{NLM_F_DUMP, NLM_F_MULTIPART, NLM_F_REQUEST, NLMSG_DONE, NLMSG_OVERRUN};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
use tokio::sync::watch;

use super::{Changes, NLM_F_DUMP_INTR, next_message};

const DEADLINE: Duration = Duration::from_secs(2);
const MAX_SNAPSHOT_READS: usize = 256;
const MAX_NOTIFICATION_READS: usize = 64;
const RTNL_HEADER: usize = 16;
const RTNL_ROW_HEADER: usize = 12;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Observation {
    Ready(u64),
    NotReady(Incomplete),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Incomplete {
    Deadline,
    SnapshotReadBound,
    NotificationReadBound,
    SocketLoss,
    InvalidSnapshot,
    NotificationChanged,
    SequenceExhausted,
}

// The async boundary publishes only validity, never route details. The
// refresh capability is unique across observer restarts, even when a fresh
// kernel observer starts its local epoch counter over. A future caller must
// still recheck the token around flow readback and cannot assume validity
// across an await or an atomic kernel-route guarantee.
#[derive(Clone)]
struct SnapshotPermit(Arc<()>);

#[derive(Clone)]
struct PublishedEpoch {
    observed: u64,
    valid: Arc<AtomicBool>,
}

impl PublishedEpoch {
    fn is_current(&self) -> bool {
        self.valid.load(Ordering::Acquire)
    }
}

struct EpochHandoff {
    pending: Option<SnapshotPermit>,
    ready: Option<PublishedEpoch>,
    view: watch::Sender<Option<PublishedEpoch>>,
}

impl EpochHandoff {
    fn new() -> (Self, watch::Receiver<Option<PublishedEpoch>>) {
        let (view, receiver) = watch::channel(None);
        (
            Self {
                pending: None,
                ready: None,
                view,
            },
            receiver,
        )
    }

    fn revoke(&mut self) {
        self.pending = None;
        if let Some(ready) = self.ready.take() {
            ready.valid.store(false, Ordering::Release);
        }
    }

    fn invalidate(&mut self) {
        self.revoke();
        self.view.send_replace(None);
    }

    fn begin(&mut self) -> SnapshotPermit {
        self.invalidate();
        let permit = SnapshotPermit(Arc::new(()));
        self.pending = Some(permit.clone());
        permit
    }

    fn complete(&mut self, permit: &SnapshotPermit, observation: Observation) -> bool {
        if !self
            .pending
            .as_ref()
            .is_some_and(|pending| Arc::ptr_eq(&pending.0, &permit.0))
        {
            return false;
        }
        self.pending = None;
        if let Observation::Ready(observed) = observation {
            let ready = PublishedEpoch {
                observed,
                valid: Arc::new(AtomicBool::new(true)),
            };
            self.ready = Some(ready.clone());
            self.view.send_replace(Some(ready));
        }
        true
    }
}

impl Drop for EpochHandoff {
    fn drop(&mut self) {
        // Dropping a cancelled observer also invalidates copies a consumer
        // might still hold, before closing the publication channel.
        self.revoke();
    }
}

struct Observer {
    notifications: Socket,
    notification_port: u32,
    buffer: Vec<u8>,
    barrier: Barrier,
}

impl Observer {
    fn new() -> io::Result<Self> {
        let (notifications, before) = local_socket()?;
        for group in GROUPS {
            notifications.add_membership(group)?;
        }
        let mut after = SocketAddr::new(0, 0);
        notifications.get_address(&mut after)?;
        let subscribed = GROUPS
            .into_iter()
            .fold(0, |bits, group| bits | (1 << (group - 1)));
        if before.port_number() != after.port_number() || after.multicast_groups() != subscribed {
            return Err(io::Error::other(
                "rtnetlink notification subscription mismatch",
            ));
        }
        Ok(Self {
            notifications,
            notification_port: after.port_number(),
            buffer: vec![0; 65536],
            barrier: Barrier::default(),
        })
    }

    fn observe_once(&mut self) -> io::Result<Observation> {
        self.observe_before(Instant::now() + DEADLINE)
    }

    fn observe_before(&mut self, deadline: Instant) -> io::Result<Observation> {
        self.observe_with_checkpoint(deadline, || Ok(()))
    }

    fn observe_with_checkpoint(
        &mut self,
        deadline: Instant,
        after_serial_dumps: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<Observation> {
        let result = self.observe_until(deadline, after_serial_dumps);
        if !matches!(result, Ok(Observation::Ready(_))) {
            self.barrier.lose();
        }
        result
    }

    fn observe_until(
        &mut self,
        deadline: Instant,
        after_serial_dumps: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<Observation> {
        if let Some(reason) = self.drain_notifications(deadline)? {
            return Ok(Observation::NotReady(reason));
        }
        self.barrier.start();

        // A fresh unicast socket on each snapshot ensures a previous
        // interrupted dump cannot still be in flight on the request socket.
        let (snapshots, address) = local_socket()?;
        if address.multicast_groups() != 0 || address.port_number() == self.notification_port {
            return Err(io::Error::other(
                "rtnetlink dump socket is not separate unicast",
            ));
        }

        for (index, (_, family)) in ROWS.into_iter().enumerate() {
            let Some(sequence) = self.barrier.last_sequence.checked_add(1) else {
                return Ok(Observation::NotReady(Incomplete::SequenceExhausted));
            };
            if !self.barrier.request(sequence) {
                return Ok(Observation::NotReady(Incomplete::InvalidSnapshot));
            }
            let request = dump_request(index, family, sequence, address.port_number());
            if snapshots.send_to(&request, &SocketAddr::new(0, 0), 0)? != request.len() {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short rtnetlink request",
                ));
            }
            if let Some(reason) = read_snapshot_dump(
                &mut self.barrier,
                &mut self.buffer,
                index + 1,
                deadline,
                MAX_SNAPSHOT_READS,
                Instant::now,
                |buffer| snapshots.recv_from(&mut &mut buffer[..], libc::MSG_TRUNC),
                std::thread::sleep,
            )? {
                return Ok(Observation::NotReady(reason));
            }
        }

        after_serial_dumps()?;
        if let Some(reason) = self.drain_notifications(deadline)? {
            return Ok(Observation::NotReady(reason));
        }
        Ok(match self.barrier.checkpoint_after_notification_drain() {
            Some(epoch) => Observation::Ready(epoch),
            None => Observation::NotReady(Incomplete::NotificationChanged),
        })
    }

    fn drain_notifications(&mut self, deadline: Instant) -> io::Result<Option<Incomplete>> {
        let mut reads = 0;
        while reads < MAX_NOTIFICATION_READS {
            if Instant::now() >= deadline {
                return Ok(Some(Incomplete::Deadline));
            }
            match self
                .notifications
                .recv_from(&mut &mut self.buffer[..], libc::MSG_TRUNC)
            {
                Ok((length, source)) => {
                    reads += 1;
                    self.barrier
                        .receive(SocketRole::Multicast, source, self.buffer.get(..length));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if error.raw_os_error() == Some(libc::ENOBUFS) => {
                    return Ok(Some(Incomplete::SocketLoss));
                }
                Err(error) => return Err(error),
            }
        }
        Ok(Some(Incomplete::NotificationReadBound))
    }
}

#[allow(clippy::too_many_arguments)]
fn read_snapshot_dump(
    barrier: &mut Barrier,
    buffer: &mut [u8],
    expected_next: usize,
    deadline: Instant,
    max_reads: usize,
    mut now: impl FnMut() -> Instant,
    mut recv: impl FnMut(&mut [u8]) -> io::Result<(usize, SocketAddr)>,
    mut wait: impl FnMut(Duration),
) -> io::Result<Option<Incomplete>> {
    let mut reads = 0;
    while reads < max_reads {
        let current = now();
        if current >= deadline {
            return Ok(Some(Incomplete::Deadline));
        }
        match recv(buffer) {
            Ok((length, source)) => {
                reads += 1;
                barrier.receive(SocketRole::Dump, source, buffer.get(..length));
                if barrier.next.is_none() {
                    return Ok(Some(Incomplete::InvalidSnapshot));
                }
                if barrier.outstanding.is_none() {
                    break;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                let remaining = deadline.saturating_duration_since(current);
                wait(Duration::from_millis(2).min(remaining));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.raw_os_error() == Some(libc::ENOBUFS) => {
                return Ok(Some(Incomplete::SocketLoss));
            }
            Err(error) => return Err(error),
        }
    }
    if barrier.next != Some(expected_next) || barrier.outstanding.is_some() {
        return Ok(Some(Incomplete::SnapshotReadBound));
    }
    Ok(None)
}

fn local_socket() -> io::Result<(Socket, SocketAddr)> {
    let mut socket = Socket::new(NETLINK_ROUTE)?;
    let address = socket.bind_auto()?;
    socket.set_non_blocking(true)?;
    Ok((socket, address))
}

fn dump_request(
    index: usize,
    family: u8,
    sequence: u32,
    local_port: u32,
) -> [u8; RTNL_HEADER + RTNL_ROW_HEADER] {
    let kind = if index < 2 {
        libc::RTM_GETROUTE
    } else {
        libc::RTM_GETRULE
    };
    let mut request = [0_u8; RTNL_HEADER + RTNL_ROW_HEADER];
    let length = request.len() as u32;
    request[..4].copy_from_slice(&length.to_ne_bytes());
    request[4..6].copy_from_slice(&kind.to_ne_bytes());
    request[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    request[8..12].copy_from_slice(&sequence.to_ne_bytes());
    request[12..16].copy_from_slice(&local_port.to_ne_bytes());
    request[RTNL_HEADER] = family;
    request
}

const ROWS: [(u16, u8); 4] = [
    (libc::RTM_NEWROUTE, libc::AF_INET as u8),
    (libc::RTM_NEWROUTE, libc::AF_INET6 as u8),
    (libc::RTM_NEWRULE, libc::AF_INET as u8),
    (libc::RTM_NEWRULE, libc::AF_INET6 as u8),
];
const GROUPS: [u32; 8] = [
    libc::RTNLGRP_LINK,
    libc::RTNLGRP_IPV4_IFADDR,
    libc::RTNLGRP_IPV4_ROUTE,
    libc::RTNLGRP_IPV4_RULE,
    libc::RTNLGRP_IPV6_IFADDR,
    libc::RTNLGRP_IPV6_ROUTE,
    libc::RTNLGRP_IPV6_RULE,
    libc::RTNLGRP_NEXTHOP,
];

#[derive(Clone, Copy)]
enum SocketRole {
    Multicast,
    Dump,
}

#[derive(Default)]
struct Barrier {
    epoch: u64,
    ready: bool,
    next: Option<usize>,
    outstanding: Option<u32>,
    // Do not reuse a sequence, including after an interrupted baseline.
    last_sequence: u32,
}

impl Barrier {
    fn lose(&mut self) {
        self.epoch = self.epoch.saturating_add(1);
        self.ready = false;
        self.next = None;
        self.outstanding = None;
    }

    fn start(&mut self) {
        self.lose();
        if self.epoch != u64::MAX {
            self.next = Some(0);
        }
    }

    fn request(&mut self, sequence: u32) -> bool {
        if self.next.is_none_or(|next| next >= ROWS.len())
            || self.outstanding.is_some()
            || sequence <= self.last_sequence
        {
            return false;
        }
        self.outstanding = Some(sequence);
        self.last_sequence = sequence;
        true
    }

    fn checkpoint_after_notification_drain(&mut self) -> Option<u64> {
        // The future caller must actually drain the notification socket to
        // WouldBlock here. A bounded batch ending early is not a checkpoint.
        if self.next == Some(ROWS.len()) && self.outstanding.is_none() {
            self.next = None;
            self.ready = true;
        }
        self.ticket()
    }

    fn ticket(&self) -> Option<u64> {
        self.ready.then_some(self.epoch)
    }

    fn receive(&mut self, role: SocketRole, source: SocketAddr, datagram: Option<&[u8]>) {
        if source.port_number() != 0 {
            return;
        }
        let Some(mut datagram) = datagram.filter(|bytes| !bytes.is_empty()) else {
            self.lose();
            return;
        };
        let group = source.multicast_groups();
        match role {
            SocketRole::Multicast => {
                if !GROUPS.iter().any(|&n| group == 1 << (n - 1)) {
                    self.lose();
                    return;
                }
                let mut changes = Changes::default();
                changes.received(source, Some(datagram));
                if changes.lost || changes.route_transitions != 0 {
                    self.lose();
                }
            }
            SocketRole::Dump => {
                if group != 0 {
                    self.lose();
                    return;
                }
                while !datagram.is_empty() {
                    let Some((header, rest)) = next_message(datagram) else {
                        self.lose();
                        return;
                    };
                    if header.message_type() == NLMSG_OVERRUN {
                        self.lose();
                        return;
                    }
                    if self.outstanding == Some(header.sequence_number()) {
                        let Some((kind, family)) =
                            self.next.and_then(|index| ROWS.get(index).copied())
                        else {
                            self.lose();
                            return;
                        };
                        let body = header.payload();
                        if header.flags() & NLM_F_DUMP_INTR != 0
                            || header.flags() & NLM_F_MULTIPART == 0
                        {
                            self.lose();
                            return;
                        }
                        match header.message_type() {
                            NLMSG_DONE if body.get(..4) == Some(&[0; 4]) => {
                                self.next = self.next.map(|next| next + 1);
                                self.outstanding = None;
                            }
                            message_type
                                if message_type == kind
                                    && body.len() >= 12
                                    && body[0] == family =>
                            {
                                // Validate row attributes with the real parser,
                                // not only its type, family and row header.
                                let mut row = Changes::default();
                                row.received(source, Some(&datagram[..header.length() as usize]));
                                if row.lost || row.route_transitions != 1 {
                                    self.lose();
                                    return;
                                }
                            }
                            _ => {
                                self.lose();
                                return;
                            }
                        }
                    }
                    datagram = rest;
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "interfaces_route_baseline_tests.rs"]
mod tests;
