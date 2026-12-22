//! Real local framing, independent of the native controller and workload data.

use std::{cell::Cell, future, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::oneshot,
    time::timeout,
};

use super::*;
use crate::{IncomingPacket, MoonTcpTransport, OutgoingPacket, WirePacket, WireTransport};

#[cfg(all(target_os = "linux", feature = "speed-diagnostics"))]
#[path = "moon_diagnostic_opening_fixture.rs"]
mod opening_fixture;

const WORLD: u64 = 0x123;
const ROOT: u64 = 0x456;
const DATA: usize = 1200;
const WAIT: Duration = Duration::from_secs(2);

struct NoUdp;

impl WireTransport for NoUdp {
    async fn receive(&self, _: &mut [u8]) -> io::Result<IncomingPacket> {
        future::pending().await
    }

    async fn send(&self, _: OutgoingPacket) -> io::Result<()> {
        panic!("a TCP measurement must not fall back to UDP")
    }
}

async fn pairs(listener: &TcpListener) -> (TcpStream, TcpStream) {
    let local = listener.local_addr().unwrap();
    let (dialed, (accepted, _)) =
        tokio::try_join!(TcpStream::connect(local), listener.accept()).unwrap();
    (dialed, accepted)
}

async fn accept_preface(peer: &mut TcpStream) {
    let mut preface = [0; 4];
    timeout(WAIT, peer.read_exact(&mut preface))
        .await
        .unwrap()
        .unwrap();
    peer.write_all(&preface).await.unwrap();
}

async fn persistent(
    streams: &MoonTcpStreams,
    listener: &TcpListener,
) -> (ResolvedMoonEndpoint, TcpStream) {
    let (local, mut peer) = pairs(listener).await;
    let (attached, ()) = tokio::join!(
        streams.connect(local, WORLD, ROOT),
        accept_preface(&mut peer)
    );
    (attached.unwrap(), peer)
}

async fn temporary<'a>(
    streams: &'a MoonTcpStreams,
    listener: &TcpListener,
) -> (DiagnosticPath<'a>, TcpStream) {
    let (local, mut peer) = pairs(listener).await;
    let (attached, ()) = tokio::join!(
        streams.attach_diagnostic_path(WORLD, ROOT, listener.local_addr().unwrap(), Some(local)),
        accept_preface(&mut peer),
    );
    (attached.unwrap(), peer)
}

async fn read_write(
    wire: &MoonTcpTransport<NoUdp>,
    path: ResolvedMoonEndpoint,
    peer: &mut TcpStream,
    marker: u8,
) {
    let socket = path.stream_socket().unwrap();
    let outgoing = [marker; DATA];
    wire.try_enqueue_direct(WirePacket {
        socket,
        remote: path.address,
        ttl: 0,
        payload: &outgoing,
    })
    .unwrap()
    .unwrap();
    assert_eq!(
        timeout(WAIT, peer.read_u16()).await.unwrap().unwrap(),
        DATA as u16
    );
    let mut received = [0; DATA];
    timeout(WAIT, peer.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, outgoing);

    let returned = [!marker; DATA];
    peer.write_u16(DATA as u16).await.unwrap();
    peer.write_all(&returned).await.unwrap();
    let packet = timeout(WAIT, wire.receive(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (packet.socket, packet.remote, packet.length),
        (socket, path.address, DATA)
    );
    assert_eq!(received, returned);
}

async fn expect_eof(peer: &mut TcpStream) {
    assert_eq!(
        timeout(WAIT, peer.read_u8())
            .await
            .unwrap()
            .unwrap_err()
            .kind(),
        io::ErrorKind::UnexpectedEof
    );
}

#[tokio::test]
async fn temporary_measurement_completion_keeps_persistent_same_endpoint_read_write() {
    let (wire, streams) = MoonTcpTransport::new(NoUdp);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (service, mut service_peer) = persistent(&streams, &listener).await;
    let (measurement, mut measure_peer) = temporary(&streams, &listener).await;
    read_write(&wire, service, &mut service_peer, 0x21).await;

    let (check_wire, check_service, check_peer) = (&wire, &mut service_peer, &mut measure_peer);
    let measured = measurement
        .run(|exact| async move {
            assert_eq!(
                (exact.world, exact.root, exact.address),
                (service.world, service.root, service.address)
            );
            assert_ne!(exact.stream_socket(), service.stream_socket());
            read_write(check_wire, exact, check_peer, 0x31).await;
            read_write(check_wire, service, check_service, 0x22).await;
            exact.stream_socket().unwrap()
        })
        .await
        .unwrap();

    expect_eof(&mut measure_peer).await;
    assert!(!streams.is_connected(measured));
    assert!(streams.is_connected(service.stream_socket().unwrap()));
    read_write(&wire, service, &mut service_peer, 0x23).await;
}

#[tokio::test]
async fn temporary_measurement_cancel_discards_only_its_owned_socket() {
    let (wire, streams) = MoonTcpTransport::new(NoUdp);
    let mut io_detaches = streams.closed_streams();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (service, mut service_peer) = persistent(&streams, &listener).await;
    let (measurement, mut measure_peer) = temporary(&streams, &listener).await;
    let (entered, dispatch) = oneshot::channel();
    let mut call = Box::pin(measurement.run(|path| async move {
        entered.send(path.stream_socket().unwrap()).unwrap();
        future::pending::<()>().await
    }));
    let id = tokio::select! {
        biased;
        _ = &mut call => panic!("measurement unexpectedly finished"),
        id = dispatch => id.unwrap(),
    };
    assert_ne!(Some(id), service.stream_socket());
    assert!(streams.is_connected(id));
    drop(call);

    expect_eof(&mut measure_peer).await;
    assert!(!streams.is_connected(id));
    // A user cancellation is not a witnessed transport failure.
    assert!(matches!(
        io_detaches.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));
    read_write(&wire, service, &mut service_peer, 0x41).await;
}

#[tokio::test]
async fn temporary_measurement_detach_before_dispatch_never_starts_or_falls_back() {
    let (wire, streams) = MoonTcpTransport::new(NoUdp);
    let mut io_detaches = streams.closed_streams();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (service, mut service_peer) = persistent(&streams, &listener).await;
    let (measurement, mut measure_peer) = temporary(&streams, &listener).await;
    let DiagnosticPath::Tcp(exact) = &measurement else {
        panic!("expected TCP")
    };
    let id = exact.socket;
    measure_peer.shutdown().await.unwrap();
    assert_eq!(
        timeout(WAIT, io_detaches.recv()).await.unwrap().unwrap(),
        id
    );
    let called = Cell::new(false);
    assert_eq!(
        measurement
            .run(|_| async {
                called.set(true);
            })
            .await,
        None
    );
    assert!(!called.get());
    assert!(!streams.is_connected(id));
    assert!(streams.is_connected(service.stream_socket().unwrap()));
    read_write(&wire, service, &mut service_peer, 0x51).await;
}

#[tokio::test]
async fn temporary_measurement_mid_transfer_detach_cannot_switch_to_persistent_socket() {
    let (wire, streams) = MoonTcpTransport::new(NoUdp);
    let mut io_detaches = streams.closed_streams();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (service, mut service_peer) = persistent(&streams, &listener).await;
    let (measurement, mut measure_peer) = temporary(&streams, &listener).await;
    let (check_wire, check_service, check_peer) = (&wire, &mut service_peer, &mut measure_peer);
    let check_streams = &streams;
    measurement
        .run(|exact| async move {
            let id = exact.stream_socket().unwrap();
            read_write(check_wire, exact, check_peer, 0x61).await;
            check_peer.shutdown().await.unwrap();
            assert_eq!(
                timeout(WAIT, io_detaches.recv()).await.unwrap().unwrap(),
                id
            );
            let rejected = check_wire
                .try_enqueue_direct(WirePacket {
                    socket: id,
                    remote: exact.address,
                    ttl: 0,
                    payload: &[0x62; DATA],
                })
                .unwrap()
                .unwrap_err();
            assert_eq!(rejected.kind(), io::ErrorKind::NotConnected);
            assert!(!check_streams.is_connected(id));
            read_write(check_wire, service, check_service, 0x63).await;
        })
        .await
        .unwrap();
    read_write(&wire, service, &mut service_peer, 0x64).await;
}

#[tokio::test]
async fn temporary_measurement_rejects_different_peer_port_before_writing_preface() {
    let (_wire, streams) = MoonTcpTransport::new(NoUdp);
    let actual = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let requested = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (local, mut peer) = pairs(&actual).await;
    let error = streams
        .attach_diagnostic_path(WORLD, ROOT, requested.local_addr().unwrap(), Some(local))
        .await
        .err()
        .expect("different port is not the requested exact TCP path");
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    expect_eof(&mut peer).await;
}
