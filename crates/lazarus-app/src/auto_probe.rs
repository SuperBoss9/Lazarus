//! Background availability checks. A failed probe is not proof that a computer is off.
use crate::{
    browser::{Browser, Presence},
    probe::{Probe, ProbeResult, TcpProbe},
};
use lazarus_core::ComputerId;
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

const PROBE_WORKERS: usize = 8;

pub struct ProbeBatch {
    pub generation: u64,
    pub results: Vec<(ComputerId, Presence)>,
}

pub fn next_generation(counter: &AtomicU64) -> u64 {
    counter.fetch_add(1, Ordering::SeqCst) + 1
}

pub fn spawn_checks(
    catalog: lazarus_core::Catalog,
    ids: Vec<ComputerId>,
    generation: u64,
    slot: Arc<Mutex<Option<ProbeBatch>>>,
    in_flight: Arc<AtomicBool>,
) {
    std::thread::spawn(move || {
        let ids: Vec<_> = ids.into_iter().take(64).collect();
        let mut results = Vec::with_capacity(ids.len());
        for chunk in ids.chunks(PROBE_WORKERS) {
            std::thread::scope(|scope| {
                let handles: Vec<_> = chunk
                    .iter()
                    .copied()
                    .map(|id| {
                        let catalog = &catalog;
                        scope.spawn(move || (id, probe_one(catalog, id)))
                    })
                    .collect();
                for handle in handles {
                    if let Ok(item) = handle.join() {
                        results.push(item);
                    }
                }
            });
        }
        *slot.lock().expect("probe batch") = Some(ProbeBatch {
            generation,
            results,
        });
        in_flight.store(false, Ordering::SeqCst);
    });
}

fn probe_one(catalog: &lazarus_core::Catalog, id: ComputerId) -> Presence {
    let probe = TcpProbe {
        timeout: Duration::from_millis(800),
    };
    let target =
        crate::probe::target_for(catalog, id).unwrap_or(crate::probe::ProbeTarget::Unknown);
    match probe.check(&target) {
        ProbeResult::Available => Presence::Available,
        ProbeResult::Unavailable => Presence::Unavailable,
        ProbeResult::Unknown => Presence::Unknown,
    }
}

pub fn visible_ids(browser: &Browser) -> Vec<ComputerId> {
    browser
        .computers()
        .into_iter()
        .filter_map(|row| browser.computer_id(&row.key))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser::Browser;

    #[test]
    fn visible_ids_follow_the_current_section() {
        let mut browser = Browser::with_sample_catalog();
        let all = visible_ids(&browser);
        assert!(!all.is_empty());
        browser.navigate(crate::browser::Section::Favorites);
        let favorites = visible_ids(&browser);
        assert!(favorites.len() <= all.len());
    }
}
