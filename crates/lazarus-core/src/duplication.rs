use crate::*;
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default)]
pub struct NetworkCopy {
    pub name: String,
    pub include_computers: bool,
    pub credentials: CredentialCopy,
}

#[derive(Clone, Debug)]
pub struct ComputerCopy {
    pub name: String,
    pub network: NetworkId,
    pub credentials: CredentialCopy,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CopyMap {
    pub networks: BTreeMap<NetworkId, NetworkId>,
    pub methods: BTreeMap<WakeMethodId, WakeMethodId>,
    pub computers: BTreeMap<ComputerId, ComputerId>,
    pub addresses: BTreeMap<AddressId, AddressId>,
    pub accounts: BTreeMap<AccountId, AccountId>,
    pub profiles: BTreeMap<ProfileId, ProfileId>,
}

/// No implicit reuse of child IDs across computers. For Web/TailRemote/TwinDesk
/// the full standalone target is explicitly supplied (even when unchanged).
#[derive(Clone, Debug)]
pub enum ProfilePlacement {
    SameComputer,
    OtherComputer {
        computer: ComputerId,
        target: TargetRemap,
        account: AccountRemap,
    },
}
#[derive(Clone, Debug)]
pub enum TargetRemap {
    Address(AddressId),
    Standalone(ProfileTarget),
}
#[derive(Clone, Copy, Debug)]
pub enum AccountRemap {
    Clear,
    Use(AccountId),
}

#[derive(Clone, Debug)]
pub struct ProfileCopy {
    pub name: String,
    pub placement: ProfilePlacement,
    pub credentials: CredentialCopy,
    pub make_default: bool,
}

impl Catalog {
    pub fn duplicate_network(
        &mut self,
        source: NetworkId,
        options: NetworkCopy,
    ) -> Result<CopyMap> {
        let original = self.network(source)?.clone();
        let mut map = CopyMap::default();
        self.transaction(|s| {
            let id = NetworkId::random();
            if s.networks.contains_key(&id) {
                return Err(DomainError::new(ErrorCode::DuplicateId, "network").at(id.as_uuid()));
            }
            let mut data = original.data;
            data.name = options.name;
            for m in &mut data.wake_methods {
                let old = m.id;
                m.id = WakeMethodId::random();
                map.methods.insert(old, m.id);
                m.credentials = options.credentials.source(m.credentials);
                m.review = RecipientReview::Required;
            }
            map.networks.insert(source, id);
            s.networks.insert(
                id,
                Record {
                    id,
                    data,
                    review: RecipientReview::Required,
                },
            );
            if options.include_computers {
                let children: Vec<_> = s
                    .computers
                    .values()
                    .filter(|c| c.data.network == source)
                    .map(|c| (c.id, c.data.name.clone()))
                    .collect();
                for (child, name) in children {
                    s.copy_computer_graph(
                        child,
                        ComputerCopy {
                            name,
                            network: id,
                            credentials: options.credentials,
                        },
                        &mut map,
                    )?;
                }
            }
            Ok(())
        })?;
        Ok(map)
    }

    pub fn duplicate_computer(
        &mut self,
        source: ComputerId,
        options: ComputerCopy,
    ) -> Result<CopyMap> {
        self.computer(source)?;
        let mut map = CopyMap::default();
        self.transaction(|s| s.copy_computer_graph(source, options, &mut map))?;
        Ok(map)
    }

    fn copy_computer_graph(
        &mut self,
        source: ComputerId,
        options: ComputerCopy,
        map: &mut CopyMap,
    ) -> Result<()> {
        self.network(options.network)?;
        let mut data = self.computer(source)?.data.clone();
        let id = ComputerId::random();
        if self.computers.contains_key(&id) {
            return Err(DomainError::new(ErrorCode::DuplicateId, "computer").at(id.as_uuid()));
        }
        map.computers.insert(source, id);
        data.name = options.name;
        data.network = options.network;
        for a in &mut data.addresses {
            let old = a.id;
            a.id = AddressId::random();
            map.addresses.insert(old, a.id);
        }
        for a in &mut data.accounts {
            let old = a.id;
            a.id = AccountId::random();
            map.accounts.insert(old, a.id);
            a.source = options.credentials.source(a.source);
        }
        let profiles: Vec<_> = self
            .profiles
            .values()
            .filter(|p| p.data.computer == source)
            .cloned()
            .collect();
        for original in profiles {
            let new = ProfileId::random();
            if self.profiles.contains_key(&new) {
                return Err(DomainError::new(ErrorCode::DuplicateId, "profile").at(new.as_uuid()));
            }
            map.profiles.insert(original.id, new);
            let mut profile = original.data;
            profile.computer = id;
            if let Some(address) = profile.target.address() {
                let new_address = *map.addresses.get(&address).ok_or_else(|| {
                    DomainError::new(ErrorCode::ForeignReference, "profile.address")
                })?;
                profile.target.remap_address(new_address);
            }
            profile.account = profile.account.map(|a| map.accounts[&a]);
            self.profiles.insert(
                new,
                Record {
                    id: new,
                    data: profile,
                    review: RecipientReview::Required,
                },
            );
        }
        data.default_profile = data.default_profile.map(|p| map.profiles[&p]);
        self.computers.insert(
            id,
            Record {
                id,
                data,
                review: RecipientReview::Required,
            },
        );
        Ok(())
    }

    pub fn duplicate_profile(
        &mut self,
        source: ProfileId,
        options: ProfileCopy,
    ) -> Result<ProfileId> {
        let original = self.profile(source)?.clone();
        let new = ProfileId::random();
        self.transaction(|s| {
            if s.profiles.contains_key(&new) {
                return Err(DomainError::new(ErrorCode::DuplicateId, "profile").at(new.as_uuid()));
            }
            let mut data = original.data;
            data.name = options.name;
            match options.placement {
                ProfilePlacement::SameComputer => {
                    if options.credentials == CredentialCopy::Clear {
                        data.account = None;
                    }
                }
                ProfilePlacement::OtherComputer {
                    computer,
                    target,
                    account,
                } => {
                    if computer == data.computer {
                        return Err(DomainError::new(
                            ErrorCode::ExplicitRemapRequired,
                            "computer",
                        ));
                    }
                    let recipient = s.computer(computer)?;
                    data.target = match (data.target.address(), target) {
                        (Some(_), TargetRemap::Address(address)) => {
                            if !recipient.data.addresses.iter().any(|a| a.id == address) {
                                return Err(DomainError::new(
                                    ErrorCode::ForeignReference,
                                    "profile.address",
                                ));
                            }
                            data.target.remap_address(address);
                            data.target
                        }
                        (None, TargetRemap::Standalone(target))
                            if target.address().is_none()
                                && target.protocol() == data.target.protocol() =>
                        {
                            target
                        }
                        _ => {
                            return Err(DomainError::new(
                                ErrorCode::ExplicitRemapRequired,
                                "profile.target",
                            ));
                        }
                    };
                    data.account = match account {
                        AccountRemap::Clear => None,
                        AccountRemap::Use(id) => {
                            if options.credentials
                                != CredentialCopy::RetainReferencesRequiringAuthorization
                            {
                                return Err(DomainError::new(
                                    ErrorCode::ExplicitRemapRequired,
                                    "profile.account",
                                ));
                            }
                            if !recipient.data.accounts.iter().any(|a| a.id == id) {
                                return Err(DomainError::new(
                                    ErrorCode::ForeignReference,
                                    "profile.account",
                                ));
                            }
                            Some(id)
                        }
                    };
                    data.computer = computer;
                }
            }
            s.computer(data.computer)?;
            let owner = s.computers.get_mut(&data.computer).expect("checked owner");
            if options.make_default || owner.data.default_profile.is_none() {
                owner.data.default_profile = Some(new);
            }
            s.profiles.insert(
                new,
                Record {
                    id: new,
                    data,
                    review: RecipientReview::Required,
                },
            );
            Ok(())
        })?;
        Ok(new)
    }
}
