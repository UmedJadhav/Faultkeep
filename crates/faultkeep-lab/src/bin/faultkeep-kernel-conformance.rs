//! Live Linux NUMA and completion-backend conformance probe.

#[cfg(target_os = "linux")]
mod linux {
    use faultkeep_runtime_kernel::{
        epoll_reactor::{EpollConfig, EpollReactor, Interest},
        io_uring_driver::{CompletionResult, RingConfig, RingDriver, Submission},
        placement::{
            LinuxTopologyProvider, PlacementPolicy, ThreadRole, TopologyProvider, resolve_placement,
        },
    };
    use serde::Serialize;
    use sha2::{Digest, Sha256};
    use std::{
        error::Error,
        fs::{self, File},
        future::Future,
        io::{Read, Write},
        os::fd::OwnedFd,
        os::unix::net::UnixStream,
        pin::pin,
        sync::Arc,
        task::{Context, Poll, Wake, Waker},
        time::{Duration, Instant},
    };

    #[derive(Serialize)]
    struct Report {
        schema_version: u16,
        discovered_numa_nodes: usize,
        applied_numa_node: u32,
        requested_cpus: Vec<u32>,
        observed_cpus: Vec<u32>,
        mems_allowed: String,
        numa_policy_applied: bool,
        epoll_io_sha256: String,
        epoll_cancellation: bool,
        io_uring_io_sha256: String,
        io_uring_cancellation: bool,
        equivalent_results: bool,
    }

    pub fn run() -> Result<(), Box<dyn Error>> {
        let topology_provider = LinuxTopologyProvider::default();
        let topology = topology_provider.discover()?;
        let selected_node = topology
            .nodes
            .first()
            .ok_or("no process-visible NUMA node")?
            .id;
        let placement = resolve_placement(
            &topology,
            &PlacementPolicy::RequireNode(selected_node),
            None,
            ThreadRole::Workload,
        )?;
        topology_provider.bind_current(&placement.cpus)?;
        let observed = topology_provider.discover()?;
        let requested_cpus = placement
            .cpus
            .iter()
            .map(|cpu| cpu.get())
            .collect::<Vec<_>>();
        let observed_cpus = observed
            .allowed_cpus
            .iter()
            .map(|cpu| cpu.get())
            .collect::<Vec<_>>();
        let numa_policy_applied = placement.node == Some(selected_node)
            && placement.fallback_reason.is_none()
            && requested_cpus == observed_cpus;
        if !numa_policy_applied {
            return Err("NUMA placement was not observably applied".into());
        }
        let status = bounded_status()?;
        let mems_allowed = status_field(&status, "Mems_allowed_list")?;
        let (epoll_digest, epoll_cancellation) = epoll_suite()?;
        let (uring_digest, uring_cancellation) = io_uring_suite()?;
        let equivalent_results =
            epoll_digest == uring_digest && epoll_cancellation && uring_cancellation;
        let report = Report {
            schema_version: 1,
            discovered_numa_nodes: topology.nodes.len(),
            applied_numa_node: selected_node.get(),
            requested_cpus,
            observed_cpus,
            mems_allowed,
            numa_policy_applied,
            epoll_io_sha256: epoll_digest,
            epoll_cancellation,
            io_uring_io_sha256: uring_digest,
            io_uring_cancellation: uring_cancellation,
            equivalent_results,
        };
        println!("{}", serde_json::to_string(&report)?);
        if equivalent_results {
            Ok(())
        } else {
            Err("backend conformance mismatch".into())
        }
    }

    fn epoll_suite() -> Result<(String, bool), Box<dyn Error>> {
        let reactor = EpollReactor::new(EpollConfig {
            command_capacity: 2,
            maximum_registrations: 2,
            events_per_wait: 4,
        })?;
        let (mut left, mut right) = UnixStream::pair()?;
        left.set_nonblocking(true)?;
        right.set_nonblocking(true)?;
        let readiness = reactor.handle().register(&left, Interest::Readable)?;
        right.write_all(b"faultkeep-kernel-conformance")?;
        let event = wait_ready(readiness)??;
        if !event.readable {
            return Err("epoll did not report readability".into());
        }
        let mut bytes = [0_u8; 28];
        let read = left.read(&mut bytes)?;
        let pending = reactor.handle().register(&left, Interest::Readable)?;
        drop(pending);
        let deadline = Instant::now() + Duration::from_secs(2);
        while reactor.metrics().cancelled == 0 && Instant::now() < deadline {
            std::thread::yield_now();
        }
        let cancelled = reactor.metrics().cancelled > 0;
        let shutdown = reactor.shutdown(Instant::now() + Duration::from_secs(2));
        if !shutdown.driver_joined || shutdown.unfinished_registrations != 0 {
            return Err("epoll shutdown incomplete".into());
        }
        Ok((format!("{:x}", Sha256::digest(&bytes[..read])), cancelled))
    }

    fn io_uring_suite() -> Result<(String, bool), Box<dyn Error>> {
        let mut driver = RingDriver::new(RingConfig {
            entries: 8,
            maximum_operations: 2,
        })?;
        let path = std::env::temp_dir().join(format!(
            "faultkeep-kernel-conformance-{}",
            std::process::id()
        ));
        let payload = b"faultkeep-kernel-conformance".to_vec();
        let payload_len = u32::try_from(payload.len())?;
        let write = driver.submit(Submission::Write {
            descriptor: OwnedFd::from(File::options().create_new(true).write(true).open(&path)?),
            buffer: payload.clone(),
            offset: 0,
        })?;
        let write_completion = wait_completion(&mut driver)?;
        if write_completion.id != write
            || write_completion.result != CompletionResult::Completed(payload_len)
        {
            return Err("io_uring write mismatch".into());
        }
        let read = driver.submit(Submission::Read {
            descriptor: OwnedFd::from(File::open(&path)?),
            buffer: vec![0; payload.len()],
            offset: 0,
        })?;
        let read_completion = wait_completion(&mut driver)?;
        if read_completion.id != read {
            return Err("io_uring read identity mismatch".into());
        }
        let Some(Submission::Read { buffer, .. }) = read_completion.submission else {
            return Err("io_uring read buffer absent".into());
        };
        let timeout = driver.submit(Submission::Timeout {
            duration: Duration::from_secs(30),
        })?;
        driver.flush()?;
        driver.cancel(timeout)?;
        let cancelled = loop {
            let completion = wait_completion(&mut driver)?;
            if completion.id == timeout {
                break completion.result == CompletionResult::Cancelled;
            }
        };
        fs::remove_file(path)?;
        Ok((format!("{:x}", Sha256::digest(buffer)), cancelled))
    }

    fn wait_completion(
        driver: &mut RingDriver,
    ) -> Result<faultkeep_runtime_kernel::io_uring_driver::Completion, Box<dyn Error>> {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            driver.wait()?;
            driver.drain_completions();
            if let Some(completion) = driver.pop_completion() {
                return Ok(completion);
            }
            if Instant::now() >= deadline {
                return Err("io_uring completion deadline".into());
            }
        }
    }

    fn wait_ready<F: Future>(future: F) -> Result<F::Output, Box<dyn Error>> {
        struct ThreadWake(std::thread::Thread);
        impl Wake for ThreadWake {
            fn wake(self: Arc<Self>) {
                self.0.unpark();
            }
        }
        let waker = Waker::from(Arc::new(ThreadWake(std::thread::current())));
        let mut context = Context::from_waker(&waker);
        let mut future = pin!(future);
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
                return Ok(output);
            }
            if Instant::now() >= deadline {
                return Err("epoll readiness deadline".into());
            }
            std::thread::park_timeout(Duration::from_millis(10));
        }
    }

    fn bounded_status() -> Result<String, Box<dyn Error>> {
        let status = fs::read_to_string("/proc/self/status")?;
        if status.len() > 1024 * 1024 {
            return Err("process status exceeded bound".into());
        }
        Ok(status)
    }

    fn status_field(status: &str, name: &str) -> Result<String, Box<dyn Error>> {
        let value = status
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
            .map(str::trim)
            .filter(|value| !value.is_empty() && value.len() <= 256)
            .ok_or("required process status field absent")?;
        Ok(value.to_owned())
    }
}

fn main() {
    #[cfg(target_os = "linux")]
    if let Err(error) = linux::run() {
        eprintln!("kernel conformance failed: {error}");
        std::process::exit(1);
    }
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("kernel conformance requires Linux");
        std::process::exit(1);
    }
}
