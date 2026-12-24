//! Keep a TAP and its frame port in sync while the network is authorized.

use std::collections::BTreeSet;
use std::io;
use std::time::Duration;

use rusttier::{FramePort, NetworkConfig, NetworkStatus, NodeHandle, ReceivedFrame};

use crate::policy::{NetworkPolicies, NetworkPolicy};
use crate::routes::RouteWorker;

use super::link::Tap;
use super::queues::{TapQueues, write_frame};
use super::{MulticastGroup, TapState, TapStates};

struct ActiveTap {
    routes: RouteWorker,
    queues: TapQueues,
    pending: Option<ReceivedFrame>,
    tap: Tap,
}

impl ActiveTap {
    async fn close(self) {
        self.queues.close().await;
        self.routes.stop().await;
        // The primary device is released when all queue descriptors are closed.
    }
}

pub(super) async fn run_port(
    node: NodeHandle,
    port: &mut FramePort,
    states: &TapStates,
    policies: &NetworkPolicies,
    network: u64,
    queue_count: usize,
) -> io::Result<()> {
    let mut subscriptions = BTreeSet::new();
    let result = bridge(
        node,
        port,
        states,
        policies,
        network,
        queue_count,
        &mut subscriptions,
    )
    .await;
    // Remove multicast groups even if a queue or a device failed mid-session.
    for (mac, adi) in subscriptions {
        let _ = port.multicast(mac, adi, false).await;
    }
    result
}

async fn bridge(
    node: NodeHandle,
    port: &mut FramePort,
    states: &TapStates,
    policies: &NetworkPolicies,
    network: u64,
    queue_count: usize,
    subscriptions: &mut BTreeSet<MulticastGroup>,
) -> io::Result<()> {
    let mut configuration = port.configuration();
    let sender = port.sender();
    let mut policy_updates = policies.subscribe(network);
    let mut tap = None::<ActiveTap>;
    let mut scan = tokio::time::interval(Duration::from_secs(1));
    scan.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut route_retry = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(5),
        Duration::from_secs(5),
    );
    route_retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let result = async {
        loop {
            let config = configuration.borrow_and_update().clone();
            let Some(config) = config else { return Ok(()) };
            let policy = policy_updates.borrow_and_update().clone();
            if config.status != NetworkStatus::Ok {
                states.remove(network);
                if let Some(active) = tap.take() {
                    active.close().await;
                }
                sync_groups(port, subscriptions, BTreeSet::new()).await?;
                if configuration.changed().await.is_err() {
                    return Ok(());
                }
                continue;
            }
            if tap.is_none() {
                let mut device = Tap::open(&config, states, queue_count > 1).await?;
                // Start readers only after applying the initial MTU and policy.
                device.apply(&config, &policy).await?;
                let queues = TapQueues::attach(
                    &device.device,
                    &device.name,
                    sender.clone(),
                    device.mtu,
                    queue_count,
                )?;
                tap = Some(ActiveTap {
                    routes: device.route_worker(),
                    queues,
                    pending: None,
                    tap: device,
                });
            } else if let Some(active) = tap.as_mut() {
                active.tap.apply(&config, &policy).await?;
                active.queues.set_mtu(active.tap.mtu);
            }
            let ActiveTap { routes, queues, pending, tap } = tap.as_mut().unwrap();
            let mtu = queues.mtu.clone();
            routes.submit(tap.route_plan(
                &config,
                &policy,
                default_route_available(node.clone(), &config, &policy).await?,
            ));
            #[cfg(all(target_os = "linux", feature = "linux-split-dns"))]
            tap.dns.configure(&config.dns, policy.dns);
            sync_groups(port, subscriptions, tap.groups_async().await).await?;
            states.set(network, TapState::Ready(tap.name.clone()));

            loop {
                tokio::select! {
                    update = configuration.changed() => {
                        if update.is_err() {
                            return Ok(());
                        }
                        break;
                    }
                    _ = policy_updates.changed() => break,
                    error = queues.stopped() => return Err(error),
                    frame = port.receive_guarded(), if pending.is_none() => {
                        let Some(frame) = frame else { return Ok(()) };
                        if queue_count > 1 {
                            queues.deliver(frame, &states.write_drops)?;
                        } else {
                            // Preserve single-queue backpressure. Only one frame
                            // may be in flight, with no extra FIFO or drop point.
                            *pending = Some(frame);
                        }
                    }
                    result = async {
                        write_frame(&tap.device, pending.as_ref().unwrap(), &mtu).await
                    }, if pending.is_some() => {
                        // write_frame only yields before a write, so cancellation
                        // on policy refresh can safely retry this guarded frame.
                        result?;
                        *pending = None;
                    }
                    _ = scan.tick() => {
                        if tap.reconcile_link().await? {
                            routes.submit(tap.route_plan(&config, &policy, default_route_available(node.clone(), &config, &policy).await?));
                            sync_groups(port, subscriptions, tap.groups_async().await).await?;
                        }
                    }
                    _ = route_retry.tick() => {
                        routes.submit(tap.route_plan(&config, &policy, default_route_available(node.clone(), &config, &policy).await?));
                        sync_groups(port, subscriptions, tap.groups_async().await).await?;
                    }
                }
            }
        }
    }
    .await;
    if let Some(active) = tap {
        active.close().await;
    }
    result
}

async fn default_route_available(
    node: NodeHandle,
    config: &NetworkConfig,
    policy: &NetworkPolicy,
) -> io::Result<bool> {
    if policy.managed
        && policy.default_route
        && config
            .routes
            .iter()
            .any(|route| route.target.prefix_len == 0)
    {
        return node.is_online().await.map_err(io::Error::other);
    }
    Ok(false)
}

async fn sync_groups(
    port: &FramePort,
    subscribed: &mut BTreeSet<MulticastGroup>,
    current: BTreeSet<MulticastGroup>,
) -> io::Result<()> {
    let removed: Vec<_> = subscribed.difference(&current).copied().collect();
    for (mac, adi) in removed {
        port.multicast(mac, adi, false)
            .await
            .map_err(io::Error::other)?;
        subscribed.remove(&(mac, adi));
    }
    for (mac, adi) in current {
        if !subscribed.contains(&(mac, adi)) {
            port.multicast(mac, adi, true)
                .await
                .map_err(io::Error::other)?;
            subscribed.insert((mac, adi));
        }
    }
    Ok(())
}
