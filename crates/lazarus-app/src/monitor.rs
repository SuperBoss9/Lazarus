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
        let result = probe.check(target);
        if cancel.load(Ordering::SeqCst) {
            return WaitOutcome::Cancelled;
        }
        match result {
            ProbeResult::Available => return WaitOutcome::Available,
            ProbeResult::Unknown => return WaitOutcome::Unknown,
            ProbeResult::Unavailable => {}
        }
        let left = timeout.saturating_sub(started.elapsed());
        if left.is_zero() {
            return WaitOutcome::Unavailable;
        }
        let pause = interval.min(left);
        let paused = Instant::now();
        while !cancel.load(Ordering::SeqCst) {
            let rest = pause.saturating_sub(paused.elapsed());
            if rest.is_zero() {
                break;
            }
            std::thread::sleep(rest.min(Duration::from_millis(100)));
        }
    }
}

pub enum WakeStep<'a, E> {
    Sending(usize),
    Sent(usize),
    Failed(usize, &'a E),
    Waiting(usize),
    NextMethod(usize),
}

/// Tries wake methods in order. Each method that was sent gets an equal share
/// of the remaining time, and the last one gets all of it. The failure is
/// returned only when no method could be sent.
pub fn wake_and_wait<E>(
    probe: &dyn Probe,
    target: &ProbeTarget,
    methods: usize,
    (timeout, interval): (Duration, Duration),
    cancel: &Arc<AtomicBool>,
    mut send: impl FnMut(usize) -> Result<(), E>,
    mut step: impl FnMut(WakeStep<'_, E>),
) -> (WaitOutcome, Option<(usize, E)>) {
    let started = Instant::now();
    let mut sent_any = false;
    let mut failure = None;
    for index in 0..methods {
        if cancel.load(Ordering::SeqCst) {
            return (WaitOutcome::Cancelled, None);
        }
        if sent_any && started.elapsed() >= timeout {
            break;
        }
        step(WakeStep::Sending(index));
        let result = send(index);
        if cancel.load(Ordering::SeqCst) {
            return (WaitOutcome::Cancelled, None);
        }
        if let Err(error) = result {
            step(WakeStep::Failed(index, &error));
            failure = Some((index, error));
            continue;
        }
        sent_any = true;
        step(WakeStep::Sent(index));
        step(WakeStep::Waiting(index));
        let left = timeout.saturating_sub(started.elapsed());
        let remaining = u32::try_from(methods - index).unwrap_or(u32::MAX);
        let outcome = wait_until_ready(probe, target, left / remaining, interval, cancel);
        if outcome != WaitOutcome::Unavailable {
            return (outcome, None);
        }
        if index + 1 < methods && started.elapsed() < timeout {
            step(WakeStep::NextMethod(index));
        }
    }
    if !sent_any {
        return (WaitOutcome::Unavailable, failure);
    }
    let left = timeout.saturating_sub(started.elapsed());
    if left.is_zero() {
        return (WaitOutcome::Unavailable, None);
    }
    (
        wait_until_ready(probe, target, left, interval, cancel),
        None,
    )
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

    struct Wakeable<'a>(&'a Cell<usize>, usize);
    impl Probe for Wakeable<'_> {
        fn check(&self, _target: &ProbeTarget) -> ProbeResult {
            if self.0.get() >= self.1 {
                ProbeResult::Available
            } else {
                ProbeResult::Unavailable
            }
        }
    }

    #[test]
    fn next_wake_method_is_tried_when_the_computer_stays_asleep() {
        let cancel = Arc::new(AtomicBool::new(false));
        let sent = Cell::new(0);
        let mut next = Vec::new();
        let (outcome, failure) = wake_and_wait(
            &Wakeable(&sent, 2),
            &ProbeTarget::Unknown,
            3,
            (Duration::from_millis(300), Duration::from_millis(5)),
            &cancel,
            |_| {
                sent.set(sent.get() + 1);
                Ok::<(), ()>(())
            },
            |step| {
                if let WakeStep::NextMethod(index) = step {
                    next.push(index);
                }
            },
        );
        assert_eq!(outcome, WaitOutcome::Available);
        assert!(failure.is_none());
        assert_eq!(sent.get(), 2);
        assert_eq!(next, vec![0]);
    }

    #[test]
    fn wake_reports_the_failure_when_no_method_was_sent() {
        let cancel = Arc::new(AtomicBool::new(false));
        let sent = Cell::new(0);
        let started = Instant::now();
        let (outcome, failure) = wake_and_wait(
            &Wakeable(&sent, 1),
            &ProbeTarget::Unknown,
            2,
            (Duration::from_secs(30), Duration::from_millis(5)),
            &cancel,
            Err,
            |_| {},
        );
        assert_eq!(outcome, WaitOutcome::Unavailable);
        assert_eq!(failure, Some((1, 1)));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn failed_send_moves_on_and_later_failure_keeps_waiting() {
        let cancel = Arc::new(AtomicBool::new(false));
        let sent = Cell::new(0);
        let started = Instant::now();
        let (outcome, failure) = wake_and_wait(
            &Wakeable(&sent, 1),
            &ProbeTarget::Unknown,
            3,
            (Duration::from_millis(120), Duration::from_millis(5)),
            &cancel,
            |index| if index == 1 { Ok(()) } else { Err(index) },
            |_| {},
        );
        assert_eq!(outcome, WaitOutcome::Unavailable);
        assert!(failure.is_none());
        assert!(started.elapsed() >= Duration::from_millis(120));
    }
}
