use crate::*;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ComputerSort {
    #[default]
    Name,
    Network,
    FavoriteFirst,
}
#[derive(Clone, Debug, Default)]
pub struct ComputerQuery {
    pub network: Option<NetworkId>,
    pub favorites_only: bool,
    pub search: String,
    pub sort: ComputerSort,
}

/// Configuration diagnostics, never a service availability or auth result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Diagnostic {
    NoAddresses,
    NoProfiles,
    WakeDisabled,
    MissingMac,
    NoEnabledWakeMethod,
    RecipientReviewRequired,
    ExternalCredentialProviderRequired,
    LaunchCapabilityUnverified,
    OverlappingSubnets,
    DuplicateAddresses,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dependencies {
    pub computers: Vec<ComputerId>,
    pub profiles: Vec<ProfileId>,
}

impl Catalog {
    pub fn profiles_for(&self, computer: ComputerId) -> Result<Vec<&ConnectionProfile>> {
        self.computer(computer)?;
        Ok(self
            .profiles
            .values()
            .filter(|p| p.data.computer == computer)
            .collect())
    }
    pub fn default_profile(&self, computer: ComputerId) -> Result<Option<&ConnectionProfile>> {
        self.computer(computer)?
            .data
            .default_profile
            .map(|id| self.profile(id))
            .transpose()
    }
    pub fn query_computers(&self, query: &ComputerQuery) -> Vec<&Computer> {
        let needle = query.search.trim().to_lowercase();
        let mut result: Vec<_> = self
            .computers
            .values()
            .filter(|c| {
                if query.network.is_some_and(|id| id != c.data.network)
                    || query.favorites_only && !c.data.favorite
                {
                    return false;
                }
                let network = &self.networks[&c.data.network].data.name;
                needle.is_empty()
                    || [&c.data.name, network, &c.data.notes]
                        .iter()
                        .any(|v| v.to_lowercase().contains(&needle))
                    || c.data
                        .addresses
                        .iter()
                        .any(|a| a.host.as_str().to_lowercase().contains(&needle))
            })
            .collect();
        result.sort_by_cached_key(|c| {
            let group = match query.sort {
                ComputerSort::Name => String::new(),
                ComputerSort::Network => self.networks[&c.data.network].data.name.to_lowercase(),
                ComputerSort::FavoriteFirst => if c.data.favorite { "0" } else { "1" }.to_owned(),
            };
            (group, c.data.name.to_lowercase(), c.id)
        });
        result
    }
    pub fn network_dependencies(&self, id: NetworkId) -> Result<Dependencies> {
        self.network(id)?;
        let computers: Vec<_> = self
            .computers
            .values()
            .filter(|c| c.data.network == id)
            .map(|c| c.id)
            .collect();
        let profiles = self
            .profiles
            .values()
            .filter(|p| computers.contains(&p.data.computer))
            .map(|p| p.id)
            .collect();
        Ok(Dependencies {
            computers,
            profiles,
        })
    }
    pub fn address_users(&self, computer: ComputerId, id: AddressId) -> Result<Vec<ProfileId>> {
        let c = self.computer(computer)?;
        if !c.data.addresses.iter().any(|a| a.id == id) {
            return Err(DomainError::new(ErrorCode::NotFound, "address"));
        }
        Ok(self
            .profiles
            .values()
            .filter(|p| p.data.computer == computer && p.data.target.address() == Some(id))
            .map(|p| p.id)
            .collect())
    }
    pub fn account_users(&self, computer: ComputerId, id: AccountId) -> Result<Vec<ProfileId>> {
        let c = self.computer(computer)?;
        if !c.data.accounts.iter().any(|a| a.id == id) {
            return Err(DomainError::new(ErrorCode::NotFound, "account"));
        }
        Ok(self
            .profiles
            .values()
            .filter(|p| p.data.computer == computer && p.data.account == Some(id))
            .map(|p| p.id)
            .collect())
    }
    pub fn computer_diagnostics(&self, id: ComputerId) -> Result<Vec<Diagnostic>> {
        let c = self.computer(id)?;
        let mut result = Vec::new();
        if c.data.addresses.is_empty() {
            result.push(Diagnostic::NoAddresses);
        }
        if c.data.default_profile.is_none() {
            result.push(Diagnostic::NoProfiles);
        }
        if !c.data.wake_enabled {
            result.push(Diagnostic::WakeDisabled);
        }
        if c.data.mac.is_none() {
            result.push(Diagnostic::MissingMac);
        }
        if !self
            .network(c.data.network)?
            .data
            .wake_methods
            .iter()
            .any(|m| m.enabled)
        {
            result.push(Diagnostic::NoEnabledWakeMethod);
        }
        if c.review == RecipientReview::Required {
            result.push(Diagnostic::RecipientReviewRequired);
        }
        if c.data
            .addresses
            .iter()
            .enumerate()
            .any(|(i, a)| c.data.addresses[..i].iter().any(|b| b.host == a.host))
        {
            result.push(Diagnostic::DuplicateAddresses);
        }
        Ok(result)
    }
    pub fn profile_diagnostics(&self, id: ProfileId) -> Result<Vec<Diagnostic>> {
        let p = self.profile(id)?;
        let mut result = Vec::new();
        if p.review == RecipientReview::Required {
            result.push(Diagnostic::RecipientReviewRequired);
        }
        if p.data.account.is_some_and(|id| {
            self.computers[&p.data.computer]
                .data
                .accounts
                .iter()
                .any(|a| a.id == id && a.source != CredentialSource::Ask)
        }) {
            result.push(Diagnostic::ExternalCredentialProviderRequired);
        }
        if matches!(
            p.data.target,
            ProfileTarget::TwinDesk { .. } | ProfileTarget::TailRemote { .. }
        ) {
            result.push(Diagnostic::LaunchCapabilityUnverified);
        }
        Ok(result)
    }
    pub fn wake_diagnostics(
        &self,
        network: NetworkId,
        id: WakeMethodId,
    ) -> Result<Vec<Diagnostic>> {
        let m = self
            .network(network)?
            .data
            .wake_methods
            .iter()
            .find(|m| m.id == id)
            .ok_or_else(|| DomainError::new(ErrorCode::NotFound, "wake_method"))?;
        let mut result = Vec::new();
        if m.review == RecipientReview::Required {
            result.push(Diagnostic::RecipientReviewRequired);
        }
        if m.credentials != CredentialSource::Ask {
            result.push(Diagnostic::ExternalCredentialProviderRequired);
        }
        if !matches!(m.kind, WakeKind::LocalUdp { .. }) {
            result.push(Diagnostic::LaunchCapabilityUnverified);
        }
        Ok(result)
    }
    pub fn network_diagnostics(&self, id: NetworkId) -> Result<Vec<Diagnostic>> {
        let subnets = &self.network(id)?.data.subnets;
        let overlapping = subnets
            .iter()
            .enumerate()
            .any(|(i, a)| subnets[..i].iter().any(|b| a.overlaps(*b)));
        Ok(if overlapping {
            vec![Diagnostic::OverlappingSubnets]
        } else {
            Vec::new()
        })
    }
}
