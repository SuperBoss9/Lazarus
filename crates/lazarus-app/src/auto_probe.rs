//! Background availability checks. A failed probe is not proof that a computer is off.
use crate::{
    browser::{Browser, Presence},
    probe::{Probe, ProbeResult, ProbeTarget, RouterTarget, TcpProbe, router_for},
};
use lazarus_core::{ComputerId, NetworkId};
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

const PROBE_WORKERS: usize = 8;
const PROBE_TIMEOUT: Duration = Duration::from_millis(800);

pub struct ProbeBatch {
    pub generation: u64,
    pub results: Vec<(ComputerId, Presence)>,
    pub networks: Vec<(NetworkId, RouterTarget, Presence)>,
}

pub fn router_targets(catalog: &lazarus_core::Catalog) -> Vec<(NetworkId, RouterTarget)> {
    catalog
        .networks()
        .filter_map(|network| router_for(network.data()).map(|target| (network.id(), target)))
        .take(64)
        .collect()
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
        let routers = router_targets(&catalog);
        let mut networks = Vec::with_capacity(routers.len());
        for chunk in routers.chunks(PROBE_WORKERS) {
            std::thread::scope(|scope| {
                let handles: Vec<_> = chunk
                    .iter()
                    .cloned()
                    .map(|(id, target)| {
                        scope.spawn(move || {
                            let presence = presence_of(target.check(PROBE_TIMEOUT));
                            (id, target, presence)
                        })
                    })
                    .collect();
                for handle in handles {
                    if let Ok(item) = handle.join() {
                        networks.push(item);
                    }
                }
            });
        }
        *slot.lock().expect("probe batch") = Some(ProbeBatch {
            generation,
            results,
            networks,
        });
        in_flight.store(false, Ordering::SeqCst);
    });
}

fn probe_one(catalog: &lazarus_core::Catalog, id: ComputerId) -> Presence {
    probe_target(&crate::probe::target_for(catalog, id).unwrap_or(ProbeTarget::Unknown))
}

fn probe_target(target: &ProbeTarget) -> Presence {
    presence_of(
        TcpProbe {
            timeout: PROBE_TIMEOUT,
        }
        .check(target),
    )
}

fn presence_of(result: ProbeResult) -> Presence {
    match result {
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

    #[test]
    fn network_status_follows_its_router() {
        use lazarus_core::{Endpoint, Host, Port, RouterTransport, WakeKind, WakeMethod};
        let mut browser = Browser::with_sample_catalog();
        assert!(
            router_targets(&browser.catalog)
                .iter()
                .all(|(_, target)| matches!(target, RouterTarget::Ping(_)))
        );
        assert!(
            browser
                .networks()
                .iter()
                .all(|row| row.status == Presence::Unknown)
        );
        let network = browser.catalog.networks().next().unwrap();
        let id = network.id();
        let mut data = network.data().clone();
        let router = |host: &str| WakeKind::Keenetic {
            endpoint: Endpoint {
                host: Host::parse(host).unwrap(),
                port: Port::new(22).unwrap(),
            },
            transport: RouterTransport::Ssh,
        };
        data.wake_methods
            .push(WakeMethod::new("Router", router("router.example")));
        browser.catalog.update_network(id, data.clone()).unwrap();
        let (_, target) = router_targets(&browser.catalog)
            .into_iter()
            .find(|(network, _)| *network == id)
            .unwrap();
        assert!(browser.set_network_presence(id, target, Presence::Available));
        let key = id.as_uuid().to_string();
        let row = browser
            .networks()
            .into_iter()
            .find(|row| row.key == key)
            .unwrap();
        assert_eq!(row.status, Presence::Available);
        assert!(row.status_label.contains("router.example:22"));
        data.wake_methods.last_mut().unwrap().kind = router("other.example");
        browser.catalog.update_network(id, data).unwrap();
        let row = browser
            .networks()
            .into_iter()
            .find(|row| row.key == key)
            .unwrap();
        assert_eq!(row.status, Presence::Unknown);
    }
}
