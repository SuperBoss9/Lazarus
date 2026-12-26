//! User-initiated readiness wait. Sending a Magic Packet is not a successful wake.
use crate::probe::{Probe, ProbeResult, ProbeTarget};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitOutcome {
    Available,
    Unavailable,
    Cancelled,
    Unknown,
}

pub fn wait_until_ready(
    probe: &dyn Probe,
    target: &ProbeTarget,
    timeout: Duration,
    interval: Duration,
    cancel: &Arc<AtomicBool>,
) -> WaitOutcome {
    let started = Instant::now();
    loop {
        if cancel.load(Ordering::SeqCst) {
            return WaitOutcome::Cancelled;
        }
        match probe.check(target) {
            ProbeResult::Available => return WaitOutcome::Available,
            ProbeResult::Unknown => return WaitOutcome::Unknown,
            ProbeResult::Unavailable => {}
        }
        if started.elapsed() >= timeout {
            return WaitOutcome::Unavailable;
        }
        std::thread::sleep(interval);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::ProbeTarget;
    use std::cell::Cell;

    struct Scripted {
        results: Vec<ProbeResult>,
        index: Cell<usize>,
    }
    impl Probe for Scripted {
        fn check(&self, _target: &ProbeTarget) -> ProbeResult {
            let index = self.index.get();
            self.index.set(index + 1);
            self.results
                .get(index)
                .copied()
                .unwrap_or(ProbeResult::Unavailable)
        }
    }

    #[test]
    fn wait_succeeds_only_after_probe_and_honours_cancel() {
        let cancel = Arc::new(AtomicBool::new(false));
        let probe = Scripted {
            results: vec![ProbeResult::Unavailable, ProbeResult::Available],
            index: Cell::new(0),
        };
        assert_eq!(
            wait_until_ready(
                &probe,
                &ProbeTarget::Unknown,
                Duration::from_secs(1),
                Duration::from_millis(1),
                &cancel,
            ),
            WaitOutcome::Available
        );
        let cancel = Arc::new(AtomicBool::new(true));
        let probe = Scripted {
            results: vec![ProbeResult::Unavailable],
            index: Cell::new(0),
        };
        assert_eq!(
            wait_until_ready(
                &probe,
                &ProbeTarget::Tcp {
                    host: "192.0.2.10".into(),
                    port: 9,
                },
                Duration::from_secs(1),
                Duration::from_millis(1),
                &cancel,
            ),
            WaitOutcome::Cancelled
        );
    }
}
