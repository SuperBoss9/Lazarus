use crate::validation::text;
use crate::*;
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    Unchanged,
    Changed,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DeleteNetwork {
    #[default]
    Restrict,
    Cascade,
}

/// All mutations stage a candidate, validate the entire graph and commit once.
/// This favors correctness over scale for the compact in-memory stage 01A.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Catalog {
    pub(crate) networks: BTreeMap<NetworkId, Network>,
    pub(crate) computers: BTreeMap<ComputerId, Computer>,
    pub(crate) profiles: BTreeMap<ProfileId, ConnectionProfile>,
}

impl Catalog {
    pub fn network(&self, id: NetworkId) -> Result<&Network> {
        self.networks
            .get(&id)
            .ok_or_else(|| DomainError::new(ErrorCode::NotFound, "network").at(id.as_uuid()))
    }
    pub fn computer(&self, id: ComputerId) -> Result<&Computer> {
        self.computers
            .get(&id)
            .ok_or_else(|| DomainError::new(ErrorCode::NotFound, "computer").at(id.as_uuid()))
    }
    pub fn profile(&self, id: ProfileId) -> Result<&ConnectionProfile> {
        self.profiles
            .get(&id)
            .ok_or_else(|| DomainError::new(ErrorCode::NotFound, "profile").at(id.as_uuid()))
    }
    /// Rebuild a catalog from stored records, preserving IDs and reviews.
    /// Defaults are applied after profiles exist so graph validation can succeed.
    pub fn from_stored(
        networks: Vec<(NetworkId, NetworkDraft, RecipientReview)>,
        computers: Vec<(
            ComputerId,
            ComputerDraft,
            RecipientReview,
            Option<ProfileId>,
        )>,
        profiles: Vec<(ProfileId, ProfileDraft, RecipientReview)>,
    ) -> Result<Self> {
        let mut catalog = Self::default();
        for (id, data, review) in networks {
            let method_reviews: Vec<_> = data
                .wake_methods
                .iter()
                .map(|method| (method.id, method.review))
                .collect();
            catalog.insert_network(id, data)?;
            let network = catalog.networks.get_mut(&id).expect("inserted");
            network.review = review;
            for method in &mut network.data.wake_methods {
                if let Some((_, stored)) =
                    method_reviews.iter().find(|(wake, _)| *wake == method.id)
                {
                    method.review = *stored;
                }
            }
        }
        for (id, mut data, review, _) in computers.iter().cloned() {
            data.default_profile = None;
            catalog.insert_computer(id, data)?;
            catalog.computers.get_mut(&id).expect("inserted").review = review;
        }
        for (id, data, review) in profiles {
            catalog.insert_profile(id, data)?;
            catalog.profiles.get_mut(&id).expect("inserted").review = review;
        }
        for (id, _, review, default_profile) in computers {
            if let Some(profile) = default_profile {
                let mut data = catalog.computer(id)?.data().clone();
                data.default_profile = Some(profile);
                catalog.update_computer(id, data)?;
            }
            catalog.computers.get_mut(&id).expect("inserted").review = review;
        }
        catalog.validate()?;
        Ok(catalog)
    }

    pub fn networks(&self) -> impl Iterator<Item = &Network> {
        self.networks.values()
    }
    pub fn computers(&self) -> impl Iterator<Item = &Computer> {
        self.computers.values()
    }
    pub fn profiles(&self) -> impl Iterator<Item = &ConnectionProfile> {
        self.profiles.values()
    }

    pub(crate) fn transaction(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<()>,
    ) -> Result<Change> {
        let mut candidate = self.clone();
        f(&mut candidate)?;
        candidate.validate()?;
        candidate.invalidate_reviews(self);
        if candidate == *self {
            return Ok(Change::Unchanged);
        }
        *self = candidate;
        Ok(Change::Changed)
    }

    pub fn create_network(&mut self, data: NetworkDraft) -> Result<NetworkId> {
        let id = NetworkId::random();
        self.insert_network(id, data)?;
        Ok(id)
    }
    pub fn insert_network(&mut self, id: NetworkId, data: NetworkDraft) -> Result<Change> {
        self.restore_network(id, data, RecipientReview::Required)
    }
    pub fn restore_network(
        &mut self,
        id: NetworkId,
        data: NetworkDraft,
        review: RecipientReview,
    ) -> Result<Change> {
        self.transaction(|s| {
            if s.networks.contains_key(&id) {
                return Err(DomainError::new(ErrorCode::DuplicateId, "network").at(id.as_uuid()));
            }
            s.networks.insert(id, Record { id, data, review });
            Ok(())
        })
    }
    pub fn update_network(&mut self, id: NetworkId, mut data: NetworkDraft) -> Result<Change> {
        self.transaction(|s| {
            let previous = s.network(id)?;
            // Drafts may contain cloned methods. Only the explicit acknowledgement
            // command may set review; never trust review bits carried by a draft.
            for method in &mut data.wake_methods {
                method.review = previous
                    .data
                    .wake_methods
                    .iter()
                    .find(|m| m.id == method.id)
                    .map_or(RecipientReview::Required, |m| m.review);
            }
            s.networks.get_mut(&id).expect("checked key").data = data;
            Ok(())
        })
    }
    pub fn create_computer(&mut self, data: ComputerDraft) -> Result<ComputerId> {
        let id = ComputerId::random();
        self.insert_computer(id, data)?;
        Ok(id)
    }
    pub fn insert_computer(&mut self, id: ComputerId, data: ComputerDraft) -> Result<Change> {
        self.restore_computer(id, data, RecipientReview::Required)
    }
    pub fn restore_computer(
        &mut self,
        id: ComputerId,
        data: ComputerDraft,
        review: RecipientReview,
    ) -> Result<Change> {
        self.transaction(|s| {
            if s.computers.contains_key(&id) {
                return Err(DomainError::new(ErrorCode::DuplicateId, "computer").at(id.as_uuid()));
            }
            s.network(data.network)?;
            s.computers.insert(id, Record { id, data, review });
            Ok(())
        })
    }
    pub fn update_computer(&mut self, id: ComputerId, data: ComputerDraft) -> Result<Change> {
        self.transaction(|s| {
            s.computer(id)?;
            s.computers.get_mut(&id).expect("checked key").data = data;
            Ok(())
        })
    }
    /// Atomically remove/reassign used addresses/accounts and their profile links.
    /// The submitted profile IDs must already belong to this computer.
    pub fn edit_computer_with_profiles(
        &mut self,
        id: ComputerId,
        data: ComputerDraft,
        profiles: Vec<(ProfileId, ProfileDraft)>,
    ) -> Result<Change> {
        self.transaction(|s| {
            s.computer(id)?;
            let mut seen = BTreeSet::new();
            for (profile, draft) in profiles {
                if !seen.insert(profile) {
                    return Err(DomainError::new(ErrorCode::DuplicateId, "profile"));
                }
                if s.profile(profile)?.data.computer != id || draft.computer != id {
                    return Err(DomainError::new(
                        ErrorCode::ForeignReference,
                        "profile.computer",
                    ));
                }
                s.profiles.get_mut(&profile).expect("checked key").data = draft;
            }
            s.computers.get_mut(&id).expect("checked key").data = data;
            Ok(())
        })
    }
    pub fn create_profile(&mut self, data: ProfileDraft) -> Result<ProfileId> {
        let id = ProfileId::random();
        self.insert_profile(id, data)?;
        Ok(id)
    }
    pub fn insert_profile(&mut self, id: ProfileId, data: ProfileDraft) -> Result<Change> {
        self.restore_profile(id, data, RecipientReview::Required)
    }
    pub fn restore_profile(
        &mut self,
        id: ProfileId,
        data: ProfileDraft,
        review: RecipientReview,
    ) -> Result<Change> {
        self.transaction(|s| {
            if s.profiles.contains_key(&id) {
                return Err(DomainError::new(ErrorCode::DuplicateId, "profile").at(id.as_uuid()));
            }
            s.computer(data.computer)?;
            let owner = s.computers.get_mut(&data.computer).expect("checked key");
            if owner.data.default_profile.is_none() {
                owner.data.default_profile = Some(id);
            }
            s.profiles.insert(id, Record { id, data, review });
            Ok(())
        })
    }
    pub fn update_profile(&mut self, id: ProfileId, data: ProfileDraft) -> Result<Change> {
        self.transaction(|s| {
            let old = s.profile(id)?;
            if old.data.computer != data.computer {
                return Err(
                    DomainError::new(ErrorCode::ExplicitRemapRequired, "computer").at(id.as_uuid()),
                );
            }
            s.profiles.get_mut(&id).expect("checked key").data = data;
            Ok(())
        })
    }
    pub fn set_default(&mut self, computer: ComputerId, profile: ProfileId) -> Result<Change> {
        self.transaction(|s| {
            s.computer(computer)?;
            s.computers
                .get_mut(&computer)
                .expect("checked key")
                .data
                .default_profile = Some(profile);
            Ok(())
        })
    }
    pub fn delete_network(&mut self, id: NetworkId, policy: DeleteNetwork) -> Result<Change> {
        self.transaction(|s| {
            s.network(id)?;
            let children: Vec<_> = s
                .computers
                .values()
                .filter(|c| c.data.network == id)
                .map(|c| c.id)
                .collect();
            if !children.is_empty() && policy == DeleteNetwork::Restrict {
                return Err(DomainError::new(ErrorCode::InUse, "network")
                    .at(id.as_uuid())
                    .related(children.iter().map(|i| i.as_uuid())));
            }
            for child in children {
                s.remove_computer(child);
            }
            s.networks.remove(&id);
            Ok(())
        })
    }
    fn remove_computer(&mut self, id: ComputerId) {
        self.profiles.retain(|_, p| p.data.computer != id);
        self.computers.remove(&id);
    }
    pub fn delete_computer(&mut self, id: ComputerId) -> Result<Change> {
        self.transaction(|s| {
            s.computer(id)?;
            s.remove_computer(id);
            Ok(())
        })
    }
    pub fn delete_profile(
        &mut self,
        id: ProfileId,
        replacement: Option<ProfileId>,
    ) -> Result<Change> {
        self.transaction(|s| {
            let computer = s.profile(id)?.data.computer;
            let is_default = s.computer(computer)?.data.default_profile == Some(id);
            if !is_default && replacement.is_some() {
                return Err(DomainError::new(ErrorCode::InvalidDefault, "replacement"));
            }
            s.profiles.remove(&id);
            if is_default {
                s.computers
                    .get_mut(&computer)
                    .expect("existing owner")
                    .data
                    .default_profile = replacement;
            }
            Ok(())
        })
    }

    /// Explicit local acknowledgement, not permission to obtain any credential.
    pub fn acknowledge_computer(&mut self, id: ComputerId) -> Result<Change> {
        self.transaction(|s| {
            s.computer(id)?;
            s.computers.get_mut(&id).expect("checked key").review = RecipientReview::Acknowledged;
            Ok(())
        })
    }
    pub fn acknowledge_profile(&mut self, id: ProfileId) -> Result<Change> {
        self.transaction(|s| {
            s.profile(id)?;
            s.profiles.get_mut(&id).expect("checked key").review = RecipientReview::Acknowledged;
            Ok(())
        })
    }
    pub fn acknowledge_wake_method(
        &mut self,
        network: NetworkId,
        id: WakeMethodId,
    ) -> Result<Change> {
        self.transaction(|s| {
            s.network(network)?;
            let method = s
                .networks
                .get_mut(&network)
                .expect("checked key")
                .data
                .wake_methods
                .iter_mut()
                .find(|m| m.id == id)
                .ok_or_else(|| {
                    DomainError::new(ErrorCode::NotFound, "wake_method").at(id.as_uuid())
                })?;
            method.review = RecipientReview::Acknowledged;
            Ok(())
        })
    }

    pub(crate) fn invalidate_reviews(&mut self, old: &Self) {
        for (id, c) in &mut self.computers {
            if let Some(before) = old.computers.get(id) {
                if c.data.network != before.data.network
                    || c.data.mac != before.data.mac
                    || c.data.addresses != before.data.addresses
                {
                    c.review = RecipientReview::Required;
                }
            } else {
                c.review = RecipientReview::Required;
            }
        }
        let reset: Vec<_> = self
            .profiles
            .keys()
            .filter(|id| self.profile_binding(**id) != old.profile_binding(**id))
            .copied()
            .collect();
        for id in reset {
            self.profiles.get_mut(&id).expect("collected key").review = RecipientReview::Required;
        }
        for (id, n) in &mut self.networks {
            let locality_changed = old.networks.get(id).is_none_or(|previous| {
                previous.data.locality != n.data.locality
                    || previous.data.routes != n.data.routes
                    || previous.data.subnets != n.data.subnets
            });
            for m in &mut n.data.wake_methods {
                let previous = old
                    .networks
                    .get(id)
                    .and_then(|n| n.data.wake_methods.iter().find(|w| w.id == m.id));
                let changed = previous.is_none_or(|w| {
                    w.kind != m.kind
                        || w.credentials != m.credentials
                        || w.applicability != m.applicability
                        || w.login != m.login
                }) || locality_changed;
                if changed {
                    m.review = RecipientReview::Required;
                }
            }
        }
    }

    fn profile_binding(&self, id: ProfileId) -> Option<ProfileBinding> {
        let p = self.profiles.get(&id)?;
        let c = self.computers.get(&p.data.computer)?;
        let (host, port) = match &p.data.target {
            ProfileTarget::Rdp { address, port, .. } | ProfileTarget::Ssh { address, port, .. } => {
                (
                    c.data
                        .addresses
                        .iter()
                        .find(|a| a.id == *address)
                        .map(|a| a.host.to_string()),
                    Some(*port),
                )
            }
            ProfileTarget::Web { url } | ProfileTarget::TailRemote { url, .. } => {
                (Some(url.as_str().to_owned()), None)
            }
            ProfileTarget::TwinDesk { peer } => (Some(peer.clone()), None),
        };
        let credential = p.data.account.and_then(|id| {
            c.data
                .accounts
                .iter()
                .find(|a| a.id == id)
                .map(|a| a.source)
        });
        Some(ProfileBinding {
            computer: c.id,
            network: c.data.network,
            protocol: p.data.target.protocol(),
            address: p.data.target.address(),
            host,
            port,
            account: p.data.account,
            credential,
        })
    }

    pub(crate) fn validate(&mut self) -> Result<()> {
        let mut ids = BTreeSet::new();
        fn unique(ids: &mut BTreeSet<Uuid>, id: Uuid) -> Result<()> {
            if !ids.insert(id) {
                return Err(DomainError::new(ErrorCode::DuplicateId, "id").at(id));
            }
            Ok(())
        }
        for n in self.networks.values_mut() {
            unique(&mut ids, n.id.as_uuid())?;
            n.data.name = text(&n.data.name, "network.name", 128, false, true)?;
            n.data.description = text(
                &n.data.description,
                "network.description",
                8192,
                true,
                false,
            )?;
            for criterion in &mut n.data.locality {
                if let LocalityCriterion::ActiveInterface { label } = criterion {
                    *label = text(label, "interface.label", 128, false, true)?;
                }
            }
            for route in &mut n.data.routes {
                route.label = text(&route.label, "route.label", 128, false, false)?;
            }
            for m in &mut n.data.wake_methods {
                unique(&mut ids, m.id.as_uuid())?;
                m.name = text(&m.name, "wake.name", 128, false, true)?;
                m.login = text(&m.login, "wake.login", 128, false, false)?;
                if !(1..=3600).contains(&m.timeout_seconds) {
                    return Err(
                        DomainError::new(ErrorCode::OutOfRange, "wake.timeout").at(m.id.as_uuid())
                    );
                }
                if let WakeKind::LocalUdp { broadcast, .. } = m.kind
                    && (invalid_manual_broadcast(broadcast)
                        || m.credentials != CredentialSource::Ask
                        || !m.login.is_empty())
                {
                    return Err(
                        DomainError::new(ErrorCode::ForeignReference, "wake.local_udp")
                            .at(m.id.as_uuid()),
                    );
                }
                if let WakeKind::LinuxSshRelay { broadcast, .. } = m.kind
                    && invalid_manual_broadcast(broadcast)
                {
                    return Err(DomainError::new(ErrorCode::InvalidHost, "wake.broadcast")
                        .at(m.id.as_uuid()));
                }
            }
        }
        for c in self.computers.values_mut() {
            unique(&mut ids, c.id.as_uuid())?;
            if !self.networks.contains_key(&c.data.network) {
                return Err(
                    DomainError::new(ErrorCode::ForeignReference, "computer.network")
                        .at(c.id.as_uuid()),
                );
            }
            c.data.name = text(&c.data.name, "computer.name", 128, false, true)?;
            c.data.notes = text(&c.data.notes, "computer.notes", 8192, true, false)?;
            for a in &mut c.data.addresses {
                unique(&mut ids, a.id.as_uuid())?;
                a.title = text(&a.title, "address.title", 128, false, false)?;
                if let AddressPurpose::Other(label) = &mut a.purpose {
                    *label = text(label, "address.purpose", 128, false, true)?;
                }
            }
            for a in &mut c.data.accounts {
                unique(&mut ids, a.id.as_uuid())?;
                a.label = text(&a.label, "account.label", 128, false, true)?;
                a.username = text(&a.username, "account.username", 128, false, false)?;
                a.domain = text(&a.domain, "account.domain", 128, false, false)?;
            }
            let owned: Vec<_> = self
                .profiles
                .values()
                .filter(|p| p.data.computer == c.id)
                .map(|p| p.id)
                .collect();
            if (owned.is_empty() && c.data.default_profile.is_some())
                || (!owned.is_empty()
                    && !c.data.default_profile.is_some_and(|id| owned.contains(&id)))
            {
                return Err(DomainError::new(
                    ErrorCode::InvalidDefault,
                    "computer.default_profile",
                )
                .at(c.id.as_uuid()));
            }
        }
        for p in self.profiles.values_mut() {
            unique(&mut ids, p.id.as_uuid())?;
            p.data.name = text(&p.data.name, "profile.name", 128, false, true)?;
            let c = self.computers.get(&p.data.computer).ok_or_else(|| {
                DomainError::new(ErrorCode::ForeignReference, "profile.computer").at(p.id.as_uuid())
            })?;
            if p.data
                .target
                .address()
                .is_some_and(|id| !c.data.addresses.iter().any(|a| a.id == id))
            {
                return Err(
                    DomainError::new(ErrorCode::ForeignReference, "profile.address")
                        .at(p.id.as_uuid()),
                );
            }
            if p.data
                .account
                .is_some_and(|id| !c.data.accounts.iter().any(|a| a.id == id))
            {
                return Err(
                    DomainError::new(ErrorCode::ForeignReference, "profile.account")
                        .at(p.id.as_uuid()),
                );
            }
            match &mut p.data.target {
                ProfileTarget::Rdp { settings, .. } => match &mut settings.display {
                    DisplayMode::Windowed { width, height, .. }
                        if !(320..=16384).contains(width) || !(200..=16384).contains(height) =>
                    {
                        return Err(DomainError::new(ErrorCode::OutOfRange, "rdp.window_size")
                            .at(p.id.as_uuid()));
                    }
                    DisplayMode::SelectedMonitors(labels) => {
                        if labels.is_empty() || labels.len() > 16 {
                            return Err(DomainError::new(ErrorCode::OutOfRange, "rdp.monitors"));
                        }
                        let mut seen = BTreeSet::new();
                        for label in labels {
                            *label = text(label, "rdp.monitor", 128, false, true)?;
                            if !seen.insert(label.clone()) {
                                return Err(DomainError::new(
                                    ErrorCode::InvalidText,
                                    "rdp.monitors",
                                ));
                            }
                        }
                    }
                    _ => {}
                },
                ProfileTarget::TwinDesk { peer } => {
                    *peer = text(peer, "twindesk.peer", 256, false, true)?;
                }
                _ => {}
            }
        }
        Ok(())
    }
}

fn invalid_manual_broadcast(broadcast: BroadcastTarget) -> bool {
    match broadcast {
        BroadcastTarget::Auto => false,
        BroadcastTarget::Manual(address) => address.is_unspecified() || address.is_multicast(),
    }
}

#[derive(PartialEq, Eq)]
struct ProfileBinding {
    computer: ComputerId,
    network: NetworkId,
    protocol: u8,
    address: Option<AddressId>,
    host: Option<String>,
    port: Option<Port>,
    account: Option<AccountId>,
    credential: Option<CredentialSource>,
}
