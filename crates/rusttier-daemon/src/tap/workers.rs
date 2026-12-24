//! Configure the TAP worker runtime, queue count, and optional CPU affinity.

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
            let cpus = cpus[..queues].to_vec();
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
