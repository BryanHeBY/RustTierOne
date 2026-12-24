//! Publish transport counters and serve authenticated Prometheus snapshots.

use std::error::Error;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use rusttier::{RuntimeQueueStats, TransportMetrics, export_metrics};
use serde_json::json;
use subtle::ConstantTimeEq;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::control::request_token;
use crate::credentials::{open_nofollow, write_private};

#[derive(Default)]
pub(crate) struct QueueDrops {
    full: AtomicU64,
    closed: AtomicU64,
}

impl QueueDrops {
    // The socket readers cannot wait on a slow consumer. Reserve before
    // copying, distinguishing recoverable pressure from a retired receiver.
    pub(crate) fn reserve<'a, T>(
        &self,
        queue: &'a mpsc::Sender<T>,
    ) -> io::Result<Option<mpsc::Permit<'a, T>>> {
        match queue.try_reserve() {
            Ok(slot) => Ok(Some(slot)),
            Err(mpsc::error::TrySendError::Full(())) => {
                self.full.fetch_add(1, Ordering::Relaxed);
                Ok(None)
            }
            Err(mpsc::error::TrySendError::Closed(())) => {
                self.closed.fetch_add(1, Ordering::Relaxed);
                Err(io::ErrorKind::BrokenPipe.into())
            }
        }
    }
}

pub(crate) struct QueueMetrics {
    pub runtime: Arc<RuntimeQueueStats>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub tap: Arc<QueueDrops>,
}

impl QueueMetrics {
    fn append(&self, output: &mut Vec<u8>, traffic: &Traffic) -> io::Result<()> {
        // Use fixed labels only. A peer, network or endpoint must never
        // become part of a metric name or unbounded label set.
        if !output.is_empty() && !output.ends_with(b"\n") {
            output.push(b'\n');
        }
        writeln!(output, "# TYPE rusttier_queue_rejections_total counter")?;
        for (queue, full, closed) in [
            ("wire_tx", self.runtime.tx_full(), self.runtime.tx_closed()),
            ("port_rx", self.runtime.rx_full(), self.runtime.rx_closed()),
            (
                "udp_rx",
                traffic.udp_input.full.load(Ordering::Relaxed),
                traffic.udp_input.closed.load(Ordering::Relaxed),
            ),
            (
                "relay_rx",
                traffic.relay_input.full.load(Ordering::Relaxed),
                traffic.relay_input.closed.load(Ordering::Relaxed),
            ),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            (
                "tap_tx",
                self.tap.full.load(Ordering::Relaxed),
                self.tap.closed.load(Ordering::Relaxed),
            ),
        ] {
            for (reason, count) in [("full", full), ("closed", closed)] {
                writeln!(
                    output,
                    "rusttier_queue_rejections_total{{queue=\"{queue}\",reason=\"{reason}\"}} {count}"
                )?;
            }
        }
        writeln!(
            output,
            "# TYPE rusttier_fragment_groups_rejected_total counter"
        )?;
        writeln!(
            output,
            "rusttier_fragment_groups_rejected_total {}",
            self.runtime.fragment_rejections()
        )?;
        writeln!(
            output,
            "# TYPE rusttier_transport_send_errors_total counter"
        )?;
        writeln!(
            output,
            "rusttier_transport_send_errors_total {}",
            self.runtime.transmit_errors()
        )
    }
}

#[derive(Default)]
pub struct Traffic {
    pub(crate) udp_input: QueueDrops,
    pub(crate) relay_input: QueueDrops,
    pub udp_received: AtomicU64,
    pub udp_sent: AtomicU64,
    pub tcp_received: AtomicU64,
    pub tcp_sent: AtomicU64,
}

impl Traffic {
    fn snapshot(&self) -> TransportMetrics {
        TransportMetrics {
            udp_received: self.udp_received.load(Ordering::Relaxed),
            udp_sent: self.udp_sent.load(Ordering::Relaxed),
            tcp_received: self.tcp_received.load(Ordering::Relaxed),
            tcp_sent: self.tcp_sent.load(Ordering::Relaxed),
        }
    }
}

struct Endpoint {
    path: PathBuf,
    management_token: Box<[u8]>,
    metrics_token: Box<[u8]>,
}

pub fn router(path: PathBuf, management_token: &str, metrics_token: &str) -> Router {
    Router::new()
        .route("/metrics", get(serve))
        .route_layer(axum::middleware::from_fn(crate::jsonp::render))
        .with_state(Arc::new(Endpoint {
            path,
            management_token: management_token.as_bytes().into(),
            metrics_token: metrics_token.as_bytes().into(),
        }))
}

async fn serve(State(endpoint): State<Arc<Endpoint>>, request: Request) -> Response {
    if !request_token(&request).is_some_and(|token| {
        bool::from(token.ct_eq(&endpoint.metrics_token) | token.ct_eq(&endpoint.management_token))
    }) {
        return (StatusCode::UNAUTHORIZED, Json(json!({}))).into_response();
    }
    match tokio::task::spawn_blocking(move || read_snapshot(&endpoint.path)).await {
        Ok(Ok(snapshot)) => (
            [(
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            )],
            snapshot,
        )
            .into_response(),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({}))).into_response(),
    }
}

fn read_snapshot(path: &Path) -> io::Result<Vec<u8>> {
    let mut file = open_nofollow(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut snapshot = Vec::new();
    file.read_to_end(&mut snapshot)?;
    Ok(snapshot)
}

pub fn start(
    path: PathBuf,
    enabled: watch::Receiver<bool>,
    traffic: Arc<Traffic>,
    queues: QueueMetrics,
) -> (oneshot::Sender<()>, JoinHandle<()>) {
    if let Err(error) = write_private(&path, b"") {
        eprintln!("rusttier-one could not initialize metrics.prom: {error}");
    }
    let (stop, stopped) = oneshot::channel();
    (
        stop,
        tokio::spawn(run(path, enabled, traffic, queues, stopped)),
    )
}

async fn run(
    path: PathBuf,
    mut options: watch::Receiver<bool>,
    traffic: Arc<Traffic>,
    queues: QueueMetrics,
    mut stop: oneshot::Receiver<()>,
) {
    let mut timer = tokio::time::interval(Duration::from_secs(5));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let path = Arc::new(path);
    let queues = Arc::new(queues);
    let mut enabled = *options.borrow_and_update();
    let mut config_open = true;
    loop {
        let stopping = tokio::select! {
            _ = &mut stop => {
                if !enabled { return; }
                true
            },
            changed = options.changed(), if config_open => {
                config_open = changed.is_ok();
                if !config_open { continue; }
                enabled = *options.borrow_and_update();
                false
            },
            _ = timer.tick() => {
                if !enabled { continue; }
                false
            },
        };
        let target = path.clone();
        let traffic = traffic.clone();
        let queues = queues.clone();
        match tokio::task::spawn_blocking(move || {
            if enabled {
                publish(&target, &traffic, &queues)
            } else {
                write_private(&target, b"").map_err(Into::into)
            }
        })
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(error)) => eprintln!("rusttier-one could not publish metrics: {error}"),
            Err(error) => eprintln!("rusttier-one could not publish metrics: {error}"),
        }
        if stopping {
            return;
        }
    }
}

fn publish(
    path: &Path,
    traffic: &Traffic,
    queues: &QueueMetrics,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let mut output = export_metrics(traffic.snapshot())?;
    queues.append(&mut output, traffic)?;
    write_private(path, &output)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_pressure_and_shutdown_have_distinct_counts() {
        let traffic = Traffic::default();
        let queues = QueueMetrics {
            runtime: Arc::default(),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            tap: Arc::default(),
        };
        let (sender, receiver) = mpsc::channel(1);
        traffic
            .udp_input
            .reserve(&sender)
            .unwrap()
            .unwrap()
            .send(1u8);
        assert!(traffic.udp_input.reserve(&sender).unwrap().is_none());
        drop(receiver);
        assert_eq!(
            traffic.relay_input.reserve(&sender).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        let mut output = b"native_metric 1".to_vec();
        queues.append(&mut output, &traffic).unwrap();
        let output = String::from_utf8(output).unwrap();
        assert!(output.starts_with("native_metric 1\n# TYPE"));
        assert!(
            output.contains(r#"rusttier_queue_rejections_total{queue="udp_rx",reason="full"} 1"#)
        );
        assert!(
            output
                .contains(r#"rusttier_queue_rejections_total{queue="relay_rx",reason="closed"} 1"#)
        );
        assert!(
            output.contains(r#"rusttier_queue_rejections_total{queue="udp_rx",reason="closed"} 0"#)
        );
    }
}
