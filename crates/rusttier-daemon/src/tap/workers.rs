//! Configure the TAP worker runtime, queue count, and optional CPU affinity.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::mem::size_of_val;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;

use tokio::runtime::{Builder, Handle, Runtime};

const MAX_TAP_QUEUES: usize = 256;

pub struct WorkerOptions {
    pub enabled: bool,
    pub concurrency: usize,
    pub pin_cpus: bool,
}

pub struct TapWorkers {
    pub queues: usize,
    runtime: Option<Runtime>,
}

impl TapWorkers {
    pub fn start(options: WorkerOptions) -> io::Result<Self> {
        if !options.enabled {
            return Ok(Self {
                queues: 1,
                runtime: None,
            });
        }
        let (words, cpus) = available_cpus()?;
        let queues = if (2..cpus.len()).contains(&options.concurrency)
            && options.concurrency <= MAX_TAP_QUEUES
        {
            options.concurrency
        } else if cpus.len() >= 4 {
            2
        } else {
            1
        };
        let mut builder = Builder::new_multi_thread();
        builder.enable_all().worker_threads(queues);
        let next_name = AtomicUsize::new(0);
        builder.thread_name_fn(move || {
            format!(
                "rusttier-tap{:03}",
                next_name.fetch_add(1, Ordering::Relaxed)
            )
        });
        let (ready, startup) = mpsc::channel();
        if options.pin_cpus {
            let cpus = select_pin_cpus(&cpus, queues);
            let next_cpu = AtomicUsize::new(0);
            builder.on_thread_start(move || {
                // Startup launches the scheduler workers before any tasks can create a blocking thread.
                if let Some(&cpu) = cpus.get(next_cpu.fetch_add(1, Ordering::Relaxed)) {
                    let _ = ready.send(pin_current_thread(words, cpu));
                }
            });
        }
        let pool = Self {
            queues,
            runtime: Some(builder.build()?),
        };
        if options.pin_cpus {
            for _ in 0..queues {
                startup
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .map_err(io::Error::other)??;
            }
        }
        Ok(pool)
    }

    pub fn handle(&self) -> Handle {
        self.runtime
            .as_ref()
            .map_or_else(Handle::current, |runtime| runtime.handle().clone())
    }

    pub async fn shutdown(mut self) -> io::Result<()> {
        if let Some(runtime) = self.runtime.take() {
            tokio::task::spawn_blocking(move || drop(runtime))
                .await
                .map_err(io::Error::other)?;
        }
        Ok(())
    }
}

impl Drop for TapWorkers {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

fn available_cpus() -> io::Result<(usize, Vec<usize>)> {
    let bits = usize::BITS as usize;
    #[allow(
        clippy::unnecessary_cast,
        reason = "bionic defines CPU_SETSIZE as usize while glibc and musl define it as c_int"
    )]
    let mut mask = vec![0_usize; libc::CPU_SETSIZE as usize / bits];
    loop {
        // SAFETY: The kernel writes at most the given number of bytes into this aligned mask.
        let result =
            unsafe { libc::sched_getaffinity(0, size_of_val(&*mask), mask.as_mut_ptr().cast()) };
        if result == 0 {
            let cpus: Vec<_> = (0..mask.len() * bits)
                .filter(|cpu| mask[cpu / bits] & (1 << (cpu % bits)) != 0)
                .collect();
            if cpus.is_empty() {
                return Err(io::Error::other(
                    "the process has no CPUs in its affinity mask",
                ));
            }
            return Ok((mask.len(), cpus));
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EINVAL) || mask.len() >= 16_384 {
            return Err(error);
        }
        mask.resize(mask.len() * 2, 0);
    }
}

fn rank_cpus(cpus: &[usize], capacities: &BTreeMap<usize, u64>) -> Vec<usize> {
    let mut ranked = cpus.to_vec();
    ranked.sort_by(|a, b| {
        let cap_a = capacities.get(a).copied().unwrap_or(0);
        let cap_b = capacities.get(b).copied().unwrap_or(0);
        cap_b.cmp(&cap_a).then_with(|| a.cmp(b))
    });
    ranked
}

fn read_cpu_capacity(cpu: usize) -> Option<u64> {
    for path in [
        format!("/sys/devices/system/cpu/cpu{cpu}/cpu_capacity"),
        format!("/sys/devices/system/cpu/cpu{cpu}/cpufreq/cpuinfo_max_freq"),
    ] {
        if let Ok(raw) = fs::read_to_string(path)
            && let Ok(value) = raw.trim().parse::<u64>()
            && value > 0
        {
            return Some(value);
        }
    }
    None
}

fn select_pin_cpus(cpus: &[usize], queues: usize) -> Vec<usize> {
    let capacities: BTreeMap<usize, u64> = cpus
        .iter()
        .copied()
        .filter_map(|cpu| read_cpu_capacity(cpu).map(|cap| (cpu, cap)))
        .collect();
    let mut ranked = rank_cpus(cpus, &capacities);
    ranked.truncate(queues);
    ranked
}

fn pin_current_thread(words: usize, cpu: usize) -> io::Result<()> {
    let bits = usize::BITS as usize;
    let mut mask = vec![0_usize; words];
    mask[cpu / bits] = 1 << (cpu % bits);
    // SAFETY: The kernel reads the given number of bytes from this aligned mask. PID 0 selects this thread.
    if unsafe { libc::sched_setaffinity(0, size_of_val(&*mask), mask.as_ptr().cast()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rank_cpus_prefers_higher_capacity_with_ascending_tie_break() {
        let cpus = [0, 1, 2, 3, 4, 5, 6, 7];
        let capacities = BTreeMap::from([
            (0, 320),
            (1, 320),
            (2, 320),
            (3, 320),
            (4, 780),
            (5, 780),
            (6, 780),
            (7, 1024),
        ]);
        assert_eq!(rank_cpus(&cpus, &capacities), vec![7, 4, 5, 6, 0, 1, 2, 3]);

        // Homogeneous or missing capacity data keeps ascending CPU ID order.
        assert_eq!(rank_cpus(&[3, 1, 2, 0], &BTreeMap::new()), vec![0, 1, 2, 3]);
    }
}
