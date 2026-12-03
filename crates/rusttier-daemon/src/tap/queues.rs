//! Read and write guarded Ethernet frames across TAP queues with flow affinity.

use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{self, IoSlice};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};

use rusttier::{FrameSender, OwnedFrame, ReceivedFrame};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tun_rs::AsyncDevice;

use super::device;
use super::frames::{HEADER_LEN, decode_frame, ethernet_header, forward_frame};

const WRITE_CAPACITY: usize = 64;

pub(super) struct TapQueues {
    workers: JoinSet<io::Result<()>>,
    outgoing: Vec<mpsc::Sender<ReceivedFrame>>,
    mtu: Arc<AtomicU16>,
}

impl TapQueues {
    pub(super) fn attach(
        primary: &Arc<AsyncDevice>,
        name: &str,
        sender: FrameSender,
        mtu: u16,
        count: usize,
    ) -> io::Result<Self> {
        let index = primary.if_index()?;
        let mut devices = Vec::with_capacity(count);
        devices.push(primary.clone());
        for _ in 1..count {
            devices.push(Arc::new(device::attach_queue(name, index)?));
        }
        let mut workers = JoinSet::new();
        let mtu = Arc::new(AtomicU16::new(mtu));
        let mut outgoing = Vec::with_capacity(count);
        for device in devices {
            let (frames, receive) = mpsc::channel(WRITE_CAPACITY);
            outgoing.push(frames);
            workers.spawn(serve_queue(device, sender.clone(), receive, mtu.clone()));
        }
        Ok(Self {
            workers,
            outgoing,
            mtu,
        })
    }

    pub(super) fn set_mtu(&self, mtu: u16) {
        self.mtu.store(mtu, Ordering::Relaxed);
    }

    pub(super) fn deliver(&self, frame: ReceivedFrame) {
        let slot = (flow_hash(frame.frame()) % self.outgoing.len() as u64) as usize;
        // Backpressure on one kernel queue must not delay other flows or the control loop.
        let _ = self.outgoing[slot].try_send(frame);
    }

    pub(super) async fn stopped(&mut self) -> io::Error {
        match self.workers.join_next().await {
            Some(Ok(Err(error))) => error,
            Some(Err(error)) => io::Error::other(error),
            _ => io::Error::new(io::ErrorKind::BrokenPipe, "TAP queue stopped"),
        }
    }

    pub(super) async fn close(mut self) {
        self.workers.shutdown().await;
    }
}

async fn serve_queue(
    device: Arc<AsyncDevice>,
    sender: FrameSender,
    mut outgoing: mpsc::Receiver<ReceivedFrame>,
    mtu: Arc<AtomicU16>,
) -> io::Result<()> {
    let mut buffer = vec![0; 65_536];
    loop {
        tokio::select! {
            size = device.recv(&mut buffer) => {
                let size = size?;
                if size == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                if size <= HEADER_LEN + usize::from(mtu.load(Ordering::Relaxed))
                    && let Some(frame) = decode_frame(&buffer[..size])
                {
                    forward_frame(&sender, frame).await?;
                }
            }
            frame = outgoing.recv() => {
                let Some(frame) = frame else { return Ok(()) };
                if frame.frame().payload.len() <= usize::from(mtu.load(Ordering::Relaxed)) {
                    write_frame(&device, &frame).await?;
                }
            }
        }
    }
}

pub(super) async fn write_frame(device: &AsyncDevice, received: &ReceivedFrame) -> io::Result<()> {
    let frame = received.frame();
    let header = ethernet_header(frame);
    let buffers = [IoSlice::new(&header), IoSlice::new(&frame.payload)];
    while received.is_authorized() {
        match device.try_send_vectored(&buffers) {
            Ok(written) if written == header.len() + frame.payload.len() => return Ok(()),
            Ok(_) => return Err(io::ErrorKind::WriteZero.into()),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                tokio::select! {
                    () = received.authorization_lost() => return Ok(()),
                    ready = device.writable() => ready?,
                }
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn flow_hash(frame: &OwnedFrame) -> u64 {
    let mut hash = DefaultHasher::new();
    (
        frame.source,
        frame.destination,
        frame.vlan_id,
        frame.ether_type,
    )
        .hash(&mut hash);
    let packet = &frame.payload;
    let transport = match frame.ether_type {
        0x0800 if packet.len() >= 20 && packet[0] >> 4 == 4 => {
            packet[12..20].hash(&mut hash);
            let fragmented = u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0;
            let header_length = usize::from(packet[0] & 0x0f) * 4;
            let transport = if fragmented || header_length < 20 {
                &[][..]
            } else {
                packet.get(header_length..).unwrap_or_default()
            };
            Some((packet[9], transport))
        }
        0x86dd if packet.len() >= 40 && packet[0] >> 4 == 6 => {
            packet[8..40].hash(&mut hash);
            ipv6_transport(packet[6], &packet[40..])
        }
        _ => None,
    };
    if let Some((protocol, transport)) = transport {
        protocol.hash(&mut hash);
        if matches!(protocol, 6 | 17 | 132 | 136)
            && let Some(ports) = transport.get(..4)
        {
            ports.hash(&mut hash);
        }
    }
    hash.finish()
}

fn ipv6_transport(mut protocol: u8, mut payload: &[u8]) -> Option<(u8, &[u8])> {
    loop {
        let length = match protocol {
            0 | 43 | 60 | 135 => (usize::from(*payload.get(1)?) + 1) * 8,
            51 => (usize::from(*payload.get(1)?) + 2) * 4,
            44 => return Some((*payload.first()?, &[])),
            _ => return Some((protocol, payload)),
        };
        protocol = *payload.first()?;
        payload = payload.get(length..)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separates_transport_flows_and_keeps_fragments_together() {
        let mut frame = OwnedFrame {
            source: [2, 0, 0, 0, 0, 1],
            destination: [2, 0, 0, 0, 0, 2],
            ether_type: 0x0800,
            vlan_id: 0,
            payload: vec![0; 29],
        };
        frame.payload[0] = 0x45;
        frame.payload[9] = 17;
        frame.payload[12..20].copy_from_slice(&[192, 0, 2, 1, 192, 0, 2, 2]);
        frame.payload[20..24].copy_from_slice(&[0xf0, 1, 0xc0, 2]);
        let flow = flow_hash(&frame);
        frame.payload[28] = 1;
        assert_eq!(flow_hash(&frame), flow);
        frame.payload[21] = 2;
        assert_ne!(flow_hash(&frame), flow);

        frame.payload[6] = 0x20; // The first fragment still carries transport ports.
        let first_fragment = flow_hash(&frame);
        frame.payload[6..8].copy_from_slice(&[0, 1]);
        frame.payload[20..24].fill(0xff);
        assert_eq!(flow_hash(&frame), first_fragment);
    }
}
