use std::future::pending;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rusttier::{OutgoingPacket, is_global_underlay_address};
use socket2::SockRef;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, sleep, timeout};

use super::{Datagram, Underlay};
use crate::metrics::Traffic;

pub(super) const SOCKET_ID: i64 = -1;
const FALLBACK_AFTER: Duration = Duration::from_secs(60);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const RETRY_DELAY: Duration = Duration::from_secs(2);
const READ_TIMEOUT: Duration = Duration::from_secs(300);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const RECORD_PREFIX: [u8; 3] = [0x17, 0x03, 0x03];
const MIN_DATAGRAM: usize = 16;
const IPV4_ADDRESS_LENGTH: usize = 7;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelaySettings {
    pub address: SocketAddr,
    pub allowed: bool,
    pub forced: bool,
}

impl Default for RelaySettings {
    fn default() -> Self {
        Self {
            address: (Ipv4Addr::new(204, 80, 128, 1), 443).into(),
            allowed: true,
            forced: false,
        }
    }
}

impl RelaySettings {
    pub fn option_value(self) -> String {
        format!("{}/{}", self.address.ip(), self.address.port())
    }
}

pub(super) struct Relay {
    pub settings: RelaySettings,
    pub id: i64,
    outgoing: mpsc::Sender<RelayDatagram>,
    direct: watch::Sender<Instant>,
    active: watch::Receiver<bool>,
    task: Option<JoinHandle<()>>,
}

struct RelayInput {
    id: i64,
    packets: mpsc::Sender<Datagram>,
    traffic: Arc<Traffic>,
}

struct RelayDatagram {
    remote: SocketAddrV4,
    data: Vec<u8>,
}

impl Relay {
    pub(super) fn start(
        settings: RelaySettings,
        id: i64,
        incoming: mpsc::Sender<Datagram>,
        underlay: Underlay,
        traffic: Arc<Traffic>,
        last_direct: Instant,
    ) -> Self {
        let (outgoing, queued) = mpsc::channel(64);
        let (direct, last_direct) = watch::channel(last_direct);
        let (connected, active) = watch::channel(false);
        let task = settings.allowed.then(|| {
            tokio::spawn(run(
                settings,
                RelayInput {
                    id,
                    packets: incoming,
                    traffic,
                },
                queued,
                last_direct,
                connected,
                underlay,
            ))
        });
        Self {
            settings,
            id,
            outgoing,
            direct,
            active,
            task,
        }
    }

    pub(super) fn active(&self) -> bool {
        self.active.has_changed().is_ok() && *self.active.borrow()
    }

    pub(super) fn next_direct_time(&self) -> Instant {
        if self.settings.allowed && !self.settings.forced {
            *self.direct.borrow()
        } else {
            Instant::now()
        }
    }

    pub(super) fn forced(&self) -> bool {
        self.settings.forced
    }

    pub(super) fn record_direct(&self, remote: SocketAddr, length: usize) {
        if self.settings.allowed
            && !self.forced()
            && length >= MIN_DATAGRAM
            && is_global_underlay_address(remote)
        {
            self.direct.send_replace(Instant::now());
        }
    }

    pub(super) fn enqueue(&self, packet: &OutgoingPacket) -> bool {
        let SocketAddr::V4(remote) = packet.remote else {
            return false;
        };
        if !self.settings.allowed
            || (!self.forced() && self.direct.borrow().elapsed() < FALLBACK_AFTER)
            || !(MIN_DATAGRAM..=usize::from(u16::MAX) - IPV4_ADDRESS_LENGTH)
                .contains(&packet.payload.len())
            || !is_global_underlay_address(packet.remote)
        {
            return false;
        }
        let Ok(slot) = self.outgoing.try_reserve() else {
            return false;
        };
        slot.send(RelayDatagram {
            remote,
            data: packet.payload.clone(),
        });
        true
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

async fn run(
    settings: RelaySettings,
    incoming: RelayInput,
    mut outgoing: mpsc::Receiver<RelayDatagram>,
    mut last_direct: watch::Receiver<Instant>,
    connected: watch::Sender<bool>,
    underlay: Underlay,
) {
    while let Some(first) = outgoing.recv().await {
        if !settings.forced && last_direct.borrow().elapsed() < FALLBACK_AFTER {
            continue;
        }
        let connection = tokio::select! {
            biased;
            _ = direct_available(&mut last_direct, settings.forced) => continue,
            result = timeout(CONNECT_TIMEOUT, connect(settings.address, &underlay)) => result,
        };
        if let Ok(Ok(mut stream)) = connection {
            let (major, minor, revision) = rusttier::core_version();
            let [high, low] = (revision as u16).to_be_bytes();
            let greeting = [0x17, 0x03, 0x03, 0, 4, major as u8, minor as u8, high, low];
            if let Ok(Ok(())) = timeout(
                WRITE_TIMEOUT,
                write_counted(&mut stream, &greeting, &incoming.traffic.tcp_sent),
            )
            .await
            {
                connected.send_replace(true);
                let (read, mut write) = stream.split();
                let send = async {
                    let mut packet = first;
                    loop {
                        timeout(
                            WRITE_TIMEOUT,
                            write_counted(&mut write, &encode(&packet), &incoming.traffic.tcp_sent),
                        )
                        .await??;
                        let Some(next) = outgoing.recv().await else {
                            return Ok::<_, io::Error>(());
                        };
                        packet = next;
                    }
                };
                tokio::select! {
                    biased;
                    _ = direct_available(&mut last_direct, settings.forced) => {}
                    _ = receive(read, &incoming) => {}
                    _ = send => {}
                }
                connected.send_replace(false);
            }
        }
        sleep(RETRY_DELAY).await;
    }
}

async fn direct_available(last_direct: &mut watch::Receiver<Instant>, forced: bool) {
    if forced {
        pending::<()>().await;
    } else {
        let _ = last_direct
            .wait_for(|last| last.elapsed() < FALLBACK_AFTER)
            .await;
    }
}

async fn connect(remote: SocketAddr, underlay: &Underlay) -> io::Result<TcpStream> {
    if !underlay.policy().allows_address(remote.ip()) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if remote.ip().is_loopback() {
        return TcpStream::connect(remote).await;
    }
    let mut attempts = JoinSet::new();
    for binding in underlay.bindings()? {
        if binding.address.is_ipv4() == remote.is_ipv4() {
            attempts.spawn(async move {
                let socket = if remote.is_ipv4() {
                    TcpSocket::new_v4()?
                } else {
                    TcpSocket::new_v6()?
                };
                SockRef::from(&socket).bind_device(Some(binding.name.as_bytes()))?;
                socket.bind((binding.address, 0).into())?;
                socket.connect(remote).await
            });
        }
    }
    let mut last_error = io::ErrorKind::AddrNotAvailable.into();
    while let Some(attempt) = attempts.join_next().await {
        match attempt? {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

fn encode(packet: &RelayDatagram) -> Vec<u8> {
    let length = (IPV4_ADDRESS_LENGTH + packet.data.len()) as u16;
    let mut record = Vec::with_capacity(5 + usize::from(length));
    record.extend(RECORD_PREFIX);
    record.extend(length.to_be_bytes());
    record.push(4);
    record.extend(packet.remote.ip().octets());
    record.extend(packet.remote.port().to_be_bytes());
    record.extend_from_slice(&packet.data);
    record
}

async fn receive(mut reader: impl AsyncRead + Unpin, incoming: &RelayInput) -> io::Result<()> {
    let mut record = Vec::new();
    loop {
        timeout(
            READ_TIMEOUT,
            read_record(&mut reader, &mut record, &incoming.traffic.tcp_received),
        )
        .await??;
        let Some((remote, data)) = decode(&record)? else {
            continue;
        };
        if let Ok(slot) = incoming.packets.try_reserve() {
            slot.send(Datagram {
                id: incoming.id,
                remote,
                data: data.to_vec(),
            });
        }
    }
}

async fn read_record(
    reader: &mut (impl AsyncRead + Unpin),
    record: &mut Vec<u8>,
    received: &AtomicU64,
) -> io::Result<()> {
    let mut header = [0; 5];
    read_counted(reader, &mut header, received).await?;
    if header[..3] != RECORD_PREFIX {
        return Err(io::ErrorKind::InvalidData.into());
    }
    record.resize(usize::from(u16::from_be_bytes([header[3], header[4]])), 0);
    read_counted(reader, record, received).await
}

async fn read_counted(
    reader: &mut (impl AsyncRead + Unpin),
    mut data: &mut [u8],
    received: &AtomicU64,
) -> io::Result<()> {
    while !data.is_empty() {
        let length = reader.read(data).await?;
        if length == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        received.fetch_add(length as u64, Ordering::Relaxed);
        data = &mut data[length..];
    }
    Ok(())
}

async fn write_counted(
    writer: &mut (impl AsyncWrite + Unpin),
    mut data: &[u8],
    sent: &AtomicU64,
) -> io::Result<()> {
    while !data.is_empty() {
        let length = writer.write(data).await?;
        if length == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        sent.fetch_add(length as u64, Ordering::Relaxed);
        data = &data[length..];
    }
    Ok(())
}

fn decode(record: &[u8]) -> io::Result<Option<(SocketAddr, &[u8])>> {
    let (remote, data) = match record {
        [] | [_, _, _, _] | [0, ..] => return Ok(None),
        [4, a, b, c, d, high, low, data @ ..] => (
            SocketAddr::from(([*a, *b, *c, *d], u16::from_be_bytes([*high, *low]))),
            data,
        ),
        [6, rest @ ..] => {
            let (address, rest) = rest
                .split_first_chunk::<16>()
                .ok_or(io::ErrorKind::InvalidData)?;
            let (port, data) = rest
                .split_first_chunk::<2>()
                .ok_or(io::ErrorKind::InvalidData)?;
            (
                SocketAddr::from((Ipv6Addr::from(*address), u16::from_be_bytes(*port))),
                data,
            )
        }
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    Ok((data.len() >= MIN_DATAGRAM).then_some((remote, data)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reads_relay_records_that_span_multiple_socket_reads() {
        let (mut writer, mut reader) = tokio::io::duplex(4);
        let remote = "192.0.0.1:9993".parse().unwrap();
        let first = RelayDatagram {
            remote,
            data: vec![1; 32],
        };
        let second = RelayDatagram {
            remote,
            data: vec![2; 16],
        };
        let sent = AtomicU64::new(0);
        let received = AtomicU64::new(0);
        let send = async {
            write_counted(&mut writer, &encode(&first), &sent)
                .await
                .unwrap();
            write_counted(&mut writer, &encode(&second), &sent)
                .await
                .unwrap();
        };
        let receive = async {
            let mut record = Vec::new();
            for packet in [&first, &second] {
                read_record(&mut reader, &mut record, &received)
                    .await
                    .unwrap();
                assert_eq!(
                    decode(&record).unwrap(),
                    Some((remote.into(), packet.data.as_slice()))
                );
            }
        };
        tokio::join!(send, receive);
        let expected = (encode(&first).len() + encode(&second).len()) as u64;
        assert_eq!(sent.load(Ordering::Relaxed), expected);
        assert_eq!(received.load(Ordering::Relaxed), expected);
    }
}
