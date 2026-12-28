//! Three-way merge of independently edited catalogs. Freshness is causal, not a clock.
use crate::*;
use std::collections::BTreeSet;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ConflictKind {
    #[default]
    Field,
    Delete,
    Secret,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConflictChoice {
    Left,
    Right,
    KeepBoth,
    AcceptDelete,
    KeepObject,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeConflict {
    pub id: String,
    pub network: String,
    pub computer: String,
    pub object: String,
    pub object_id: String,
    pub field: String,
    pub left: String,
    pub right: String,
    pub left_origin: String,
    pub right_origin: String,
    pub kind: ConflictKind,
    pub keep_both: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeOutcome {
    pub catalog: Catalog,
    pub conflicts: Vec<MergeConflict>,
}

pub fn common_ancestor(
    left: &RevisionRef,
    right: &RevisionRef,
    revisions: &[RevisionRef],
) -> Option<Uuid> {
    if left.revision_id == right.revision_id {
        return Some(left.revision_id);
    }
    if is_ancestor(left.revision_id, right, revisions) {
        return Some(left.revision_id);
    }
    if is_ancestor(right.revision_id, left, revisions) {
        return Some(right.revision_id);
    }
    let left_anc = ancestors(left, revisions);
    let right_anc = ancestors(right, revisions);
    let common: Vec<Uuid> = left_anc
        .iter()
        .copied()
        .filter(|id| right_anc.contains(id))
        .collect();
    if common.is_empty() {
        return None;
    }
    let closest: Vec<Uuid> = common
        .iter()
        .copied()
        .filter(|candidate| {
            !common
                .iter()
                .any(|other| other != candidate && is_uuid_ancestor(*candidate, *other, revisions))
        })
        .collect();
    match closest.as_slice() {
        [only] => Some(*only),
        [] => common.into_iter().max(),
        _many => {
            // Incomparable merge bases cannot be reduced safely. Callers must
            // keep the original heads instead of guessing a silent ancestor.
            None
        }
    }
}

fn ancestors(revision: &RevisionRef, revisions: &[RevisionRef]) -> Vec<Uuid> {
    let mut out = Vec::new();
    let mut stack = revision.parent_ids.clone();
    while let Some(current) = stack.pop() {
        if out.contains(&current) {
            continue;
        }
        out.push(current);
        if let Some(parent) = revisions.iter().find(|item| item.revision_id == current) {
            stack.extend(parent.parent_ids.iter().copied());
        }
    }
    out
}

fn is_uuid_ancestor(ancestor: Uuid, descendant: Uuid, revisions: &[RevisionRef]) -> bool {
    if ancestor == descendant {
        return false;
    }
    let Some(node) = revisions.iter().find(|item| item.revision_id == descendant) else {
        return false;
    };
    is_ancestor(ancestor, node, revisions)
}

pub fn three_way(base: &Catalog, left: &Catalog, right: &Catalog) -> MergeOutcome {
    three_way_named(base, left, right, "left", "right")
}

pub fn three_way_named(
    base: &Catalog,
    left: &Catalog,
    right: &Catalog,
    left_origin: &str,
    right_origin: &str,
) -> MergeOutcome {
    let mut ctx = MergeCtx {
        conflicts: Vec::new(),
        left_origin: left_origin.into(),
        right_origin: right_origin.into(),
    };
    let mut networks = merge_networks(base, left, right, &mut ctx);
    let mut computers = merge_computers(base, left, right, &networks, &mut ctx);
    let mut profiles = merge_profiles(base, left, right, &computers, &mut ctx);
    restore_missing_parents(
        base,
        left,
        right,
        &mut networks,
        &mut computers,
        &mut profiles,
        &mut ctx,
    );
    let catalog = match Catalog::from_stored(networks.clone(), computers.clone(), profiles.clone())
    {
        Ok(catalog) => catalog,
        Err(_) => {
            ctx.push(conflict(
                "",
                "",
                "catalog",
                "graph",
                "integrity",
                "left",
                "right",
                ConflictKind::Field,
                false,
            ));
            repair_graph(left, right, networks, computers, profiles).unwrap_or_else(|| left.clone())
        }
    };
    MergeOutcome {
        catalog,
        conflicts: ctx.conflicts,
    }
}

struct MergeCtx {
    conflicts: Vec<MergeConflict>,
    left_origin: String,
    right_origin: String,
}

fn network_branch_changed(base: &Catalog, side: &Catalog, id: NetworkId) -> bool {
    match (base.networks.get(&id), side.networks.get(&id)) {
        (Some(base_item), Some(side_item)) if base_item.data() != side_item.data() => return true,
        (Some(_), None) | (None, Some(_)) => return true,
        _ => {}
    }
    for computer in side.computers() {
        if computer.data().network != id {
            continue;
        }
        if computer_branch_changed(base, side, computer.id()) {
            return true;
        }
        if base.computer(computer.id()).is_err() {
            return true;
        }
    }
    for computer in base.computers() {
        if computer.data().network == id && side.computer(computer.id()).is_err() {
            return true;
        }
    }
    false
}

fn computer_branch_changed(base: &Catalog, side: &Catalog, id: ComputerId) -> bool {
    match (base.computers.get(&id), side.computers.get(&id)) {
        (Some(base_item), Some(side_item)) if base_item.data() != side_item.data() => return true,
        (Some(_), None) | (None, Some(_)) => return true,
        _ => {}
    }
    for profile in side.profiles() {
        if profile.data().computer != id {
            continue;
        }
        match base.profile(profile.id()) {
            Ok(base_profile) if base_profile.data() == profile.data() => {}
            _ => return true,
        }
    }
    for profile in base.profiles() {
        if profile.data().computer == id && side.profile(profile.id()).is_err() {
            return true;
        }
    }
    false
}

#[allow(clippy::ptr_arg)]
fn restore_missing_parents(
    base: &Catalog,
    left: &Catalog,
    right: &Catalog,
    networks: &mut Vec<(NetworkId, NetworkDraft, RecipientReview)>,
    computers: &mut Vec<(
        ComputerId,
        ComputerDraft,
        RecipientReview,
        Option<ProfileId>,
    )>,
    profiles: &mut Vec<(ProfileId, ProfileDraft, RecipientReview)>,
    ctx: &mut MergeCtx,
) {
    let mut kept_networks: BTreeSet<_> = networks.iter().map(|item| item.0).collect();
    for (_, data, _, _) in computers.iter() {
        if kept_networks.contains(&data.network) {
            continue;
        }
        if let Some(parent) = parent_network(base, left, right, data.network) {
            ctx.push(conflict(
                &parent.1.name,
                "",
                &parent.1.name,
                &data.network.to_string(),
                "deleted/changed",
                "parent-required",
                "deleted-or-missing",
                ConflictKind::Delete,
                false,
            ));
            networks.push(parent);
            kept_networks.insert(data.network);
        }
    }
    let mut kept_computers: BTreeSet<_> = computers.iter().map(|item| item.0).collect();
    for (_, data, _) in profiles.iter() {
        if kept_computers.contains(&data.computer) {
            continue;
        }
        if let Some(parent) = parent_computer(base, left, right, data.computer) {
            ctx.push(conflict(
                "",
                &parent.1.name,
                &parent.1.name,
                &data.computer.to_string(),
                "deleted/changed",
                "parent-required",
                "deleted-or-missing",
                ConflictKind::Delete,
                false,
            ));
            if !kept_networks.contains(&parent.1.network)
                && let Some(network) = parent_network(base, left, right, parent.1.network)
            {
                networks.push(network);
                kept_networks.insert(parent.1.network);
            }
            computers.push(parent);
            kept_computers.insert(data.computer);
        }
    }
}

fn parent_network(
    base: &Catalog,
    left: &Catalog,
    right: &Catalog,
    id: NetworkId,
) -> Option<(NetworkId, NetworkDraft, RecipientReview)> {
    left.network(id)
        .ok()
        .or_else(|| right.network(id).ok())
        .or_else(|| base.network(id).ok())
        .map(|item| (id, item.data().clone(), item.recipient_review()))
}

fn parent_computer(
    base: &Catalog,
    left: &Catalog,
    right: &Catalog,
    id: ComputerId,
) -> Option<(
    ComputerId,
    ComputerDraft,
    RecipientReview,
    Option<ProfileId>,
)> {
    left.computer(id)
        .ok()
        .or_else(|| right.computer(id).ok())
        .or_else(|| base.computer(id).ok())
        .map(|item| {
            (
                id,
                item.data().clone(),
                item.recipient_review(),
                item.data().default_profile,
            )
        })
}

fn repair_graph(
    left: &Catalog,
    right: &Catalog,
    mut networks: Vec<(NetworkId, NetworkDraft, RecipientReview)>,
    mut computers: Vec<(
        ComputerId,
        ComputerDraft,
        RecipientReview,
        Option<ProfileId>,
    )>,
    mut profiles: Vec<(ProfileId, ProfileDraft, RecipientReview)>,
) -> Option<Catalog> {
    let extra_computers: Vec<_> = left.computers().chain(right.computers()).cloned().collect();
    for computer in extra_computers {
        if computers.iter().any(|item| item.0 == computer.id()) {
            continue;
        }
        computers.push((
            computer.id(),
            computer.data().clone(),
            computer.recipient_review(),
            computer.data().default_profile,
        ));
    }
    let extra_networks: Vec<_> = left.networks().chain(right.networks()).cloned().collect();
    for network in extra_networks {
        if networks.iter().any(|item| item.0 == network.id()) {
            continue;
        }
        networks.push((
            network.id(),
            network.data().clone(),
            network.recipient_review(),
        ));
    }
    let extra_profiles: Vec<_> = left.profiles().chain(right.profiles()).cloned().collect();
    for profile in extra_profiles {
        if profiles.iter().any(|item| item.0 == profile.id()) {
            continue;
        }
        profiles.push((
            profile.id(),
            profile.data().clone(),
            profile.recipient_review(),
        ));
    }
    Catalog::from_stored(networks, computers, profiles).ok()
}

fn merge_networks(
    base: &Catalog,
    left: &Catalog,
    right: &Catalog,
    ctx: &mut MergeCtx,
) -> Vec<(NetworkId, NetworkDraft, RecipientReview)> {
    let ids = union_ids(
        base.networks.keys().copied(),
        left.networks.keys().copied(),
        right.networks.keys().copied(),
    );
    let mut out = Vec::new();
    for id in ids {
        let b = base.networks.get(&id);
        let l = left.networks.get(&id);
        let r = right.networks.get(&id);
        match (b, l, r) {
            (_, Some(item), None) if b.is_none() => {
                out.push((id, item.data().clone(), item.recipient_review()));
            }
            (_, None, Some(item)) if b.is_none() => {
                out.push((id, item.data().clone(), item.recipient_review()));
            }
            (Some(base_item), Some(left_item), None) => {
                if network_branch_changed(base, left, id) {
                    ctx.push(conflict(
                        "network",
                        "",
                        &left_item.data().name,
                        &id.to_string(),
                        "deleted/changed",
                        "changed",
                        "deleted",
                        ConflictKind::Delete,
                        false,
                    ));
                    out.push((id, left_item.data().clone(), left_item.recipient_review()));
                }
                let _ = base_item;
            }
            (Some(base_item), None, Some(right_item)) => {
                if network_branch_changed(base, right, id) {
                    ctx.push(conflict(
                        "network",
                        "",
                        &right_item.data().name,
                        &id.to_string(),
                        "deleted/changed",
                        "deleted",
                        "changed",
                        ConflictKind::Delete,
                        false,
                    ));
                    out.push((id, right_item.data().clone(), right_item.recipient_review()));
                }
                let _ = base_item;
            }
            (_, Some(left_item), Some(right_item)) => {
                if left_item.data() == right_item.data() {
                    out.push((id, left_item.data().clone(), left_item.recipient_review()));
                    continue;
                }
                let base_data = b.map(|item| item.data().clone()).unwrap_or_default();
                let merged =
                    merge_network_fields(id, &base_data, left_item.data(), right_item.data(), ctx);
                out.push((id, merged, left_item.recipient_review()));
            }
            _ => {}
        }
    }
    out
}

fn merge_network_fields(
    id: NetworkId,
    base: &NetworkDraft,
    left: &NetworkDraft,
    right: &NetworkDraft,
    ctx: &mut MergeCtx,
) -> NetworkDraft {
    let mut merged = base.clone();
    merged.name = pick_field(
        ctx,
        &left.name,
        "",
        &id.to_string(),
        "network",
        "name",
        &base.name,
        &left.name,
        &right.name,
    );
    merged.description = pick_field(
        ctx,
        &merged.name,
        "",
        &id.to_string(),
        "network",
        "description",
        &base.description,
        &left.description,
        &right.description,
    );
    merged.subnets = pick_debug(
        ctx,
        &merged.name,
        "",
        &id.to_string(),
        "network",
        "subnets",
        &base.subnets,
        &left.subnets,
        &right.subnets,
    );
    merged.locality = pick_debug(
        ctx,
        &merged.name,
        "",
        &id.to_string(),
        "network",
        "locality",
        &base.locality,
        &left.locality,
        &right.locality,
    );
    merged.routes = pick_debug(
        ctx,
        &merged.name,
        "",
        &id.to_string(),
        "network",
        "routes",
        &base.routes,
        &left.routes,
        &right.routes,
    );
    merged.wake_methods = merge_wake_methods(
        &merged.name,
        id,
        &base.wake_methods,
        &left.wake_methods,
        &right.wake_methods,
        ctx,
    );
    merged
}

fn merge_computers(
    base: &Catalog,
    left: &Catalog,
    right: &Catalog,
    _networks: &[(NetworkId, NetworkDraft, RecipientReview)],
    ctx: &mut MergeCtx,
) -> Vec<(
    ComputerId,
    ComputerDraft,
    RecipientReview,
    Option<ProfileId>,
)> {
    let ids = union_ids(
        base.computers.keys().copied(),
        left.computers.keys().copied(),
        right.computers.keys().copied(),
    );
    let mut out = Vec::new();
    for id in ids {
        let b = base.computers.get(&id);
        let l = left.computers.get(&id);
        let r = right.computers.get(&id);
        match (b, l, r) {
            (_, Some(item), None) if b.is_none() => {
                out.push((
                    id,
                    item.data().clone(),
                    item.recipient_review(),
                    item.data().default_profile,
                ));
            }
            (_, None, Some(item)) if b.is_none() => {
                out.push((
                    id,
                    item.data().clone(),
                    item.recipient_review(),
                    item.data().default_profile,
                ));
            }
            (Some(base_item), Some(left_item), None) => {
                if computer_branch_changed(base, left, id) {
                    ctx.push(conflict(
                        &network_name(left, left_item.data().network),
                        &left_item.data().name,
                        &left_item.data().name,
                        &id.to_string(),
                        "deleted/changed",
                        "changed",
                        "deleted",
                        ConflictKind::Delete,
                        false,
                    ));
                    out.push((
                        id,
                        left_item.data().clone(),
                        left_item.recipient_review(),
                        left_item.data().default_profile,
                    ));
                }
                let _ = base_item;
            }
            (Some(base_item), None, Some(right_item)) => {
                if computer_branch_changed(base, right, id) {
                    ctx.push(conflict(
                        &network_name(right, right_item.data().network),
                        &right_item.data().name,
                        &right_item.data().name,
                        &id.to_string(),
                        "deleted/changed",
                        "deleted",
                        "changed",
                        ConflictKind::Delete,
                        false,
                    ));
                    out.push((
                        id,
                        right_item.data().clone(),
                        right_item.recipient_review(),
                        right_item.data().default_profile,
                    ));
                }
                let _ = base_item;
            }
            (_, Some(left_item), Some(right_item)) => {
                if left_item.data() == right_item.data() {
                    out.push((
                        id,
                        left_item.data().clone(),
                        left_item.recipient_review(),
                        left_item.data().default_profile,
                    ));
                    continue;
                }
                let base_data = b
                    .map(|item| item.data().clone())
                    .unwrap_or_else(|| left_item.data().clone());
                let mut merged = base_data.clone();
                let network_label = network_name(left, left_item.data().network);
                merged.name = pick_field(
                    ctx,
                    &network_label,
                    &left_item.data().name,
                    &id.to_string(),
                    "computer",
                    "name",
                    &base_data.name,
                    &left_item.data().name,
                    &right_item.data().name,
                );
                merged.notes = pick_field(
                    ctx,
                    &network_label,
                    &merged.name,
                    &id.to_string(),
                    "computer",
                    "notes",
                    &base_data.notes,
                    &left_item.data().notes,
                    &right_item.data().notes,
                );
                merged.favorite = pick_debug(
                    ctx,
                    &network_label,
                    &merged.name,
                    &id.to_string(),
                    "computer",
                    "favorite",
                    &base_data.favorite,
                    &left_item.data().favorite,
                    &right_item.data().favorite,
                );
                merged.wake_enabled = pick_debug(
                    ctx,
                    &network_label,
                    &merged.name,
                    &id.to_string(),
                    "computer",
                    "wake_enabled",
                    &base_data.wake_enabled,
                    &left_item.data().wake_enabled,
                    &right_item.data().wake_enabled,
                );
                merged.mac = pick_debug(
                    ctx,
                    &network_label,
                    &merged.name,
                    &id.to_string(),
                    "computer",
                    "mac",
                    &base_data.mac,
                    &left_item.data().mac,
                    &right_item.data().mac,
                );
                merged.os = pick_debug(
                    ctx,
                    &network_label,
                    &merged.name,
                    &id.to_string(),
                    "computer",
                    "os",
                    &base_data.os,
                    &left_item.data().os,
                    &right_item.data().os,
                );
                merged.network = pick_debug(
                    ctx,
                    &network_label,
                    &merged.name,
                    &id.to_string(),
                    "computer",
                    "network",
                    &base_data.network,
                    &left_item.data().network,
                    &right_item.data().network,
                );
                merged.addresses = merge_addresses(
                    &network_label,
                    &merged.name,
                    id,
                    &base_data.addresses,
                    &left_item.data().addresses,
                    &right_item.data().addresses,
                    ctx,
                );
                merged.accounts = merge_accounts(
                    &network_label,
                    &merged.name,
                    id,
                    &base_data.accounts,
                    &left_item.data().accounts,
                    &right_item.data().accounts,
                    ctx,
                );
                merged.default_profile = pick_debug(
                    ctx,
                    &network_label,
                    &merged.name,
                    &id.to_string(),
                    "computer",
                    "default_profile",
                    &base_data.default_profile,
                    &left_item.data().default_profile,
                    &right_item.data().default_profile,
                );
                out.push((
                    id,
                    merged.clone(),
                    left_item.recipient_review(),
                    merged.default_profile,
                ));
            }
            _ => {}
        }
    }
    out
}

fn merge_profiles(
    base: &Catalog,
    left: &Catalog,
    right: &Catalog,
    _computers: &[(
        ComputerId,
        ComputerDraft,
        RecipientReview,
        Option<ProfileId>,
    )],
    ctx: &mut MergeCtx,
) -> Vec<(ProfileId, ProfileDraft, RecipientReview)> {
    let ids = union_ids(
        base.profiles.keys().copied(),
        left.profiles.keys().copied(),
        right.profiles.keys().copied(),
    );
    let mut out = Vec::new();
    for id in ids {
        let b = base.profiles.get(&id);
        let l = left.profiles.get(&id);
        let r = right.profiles.get(&id);
        match (b, l, r) {
            (_, Some(item), None) if b.is_none() => {
                out.push((id, item.data().clone(), item.recipient_review()));
            }
            (_, None, Some(item)) if b.is_none() => {
                out.push((id, item.data().clone(), item.recipient_review()));
            }
            (Some(base_item), Some(left_item), None) => {
                if left_item.data() != base_item.data() {
                    ctx.push(conflict(
                        "",
                        &computer_name(left, left_item.data().computer),
                        &left_item.data().name,
                        &id.to_string(),
                        "deleted/changed",
                        "changed",
                        "deleted",
                        ConflictKind::Delete,
                        false,
                    ));
                    out.push((id, left_item.data().clone(), left_item.recipient_review()));
                }
            }
            (Some(base_item), None, Some(right_item)) => {
                if right_item.data() != base_item.data() {
                    ctx.push(conflict(
                        "",
                        &computer_name(right, right_item.data().computer),
                        &right_item.data().name,
                        &id.to_string(),
                        "deleted/changed",
                        "deleted",
                        "changed",
                        ConflictKind::Delete,
                        false,
                    ));
                    out.push((id, right_item.data().clone(), right_item.recipient_review()));
                }
            }
            (_, Some(left_item), Some(right_item)) => {
                if left_item.data() == right_item.data() {
                    out.push((id, left_item.data().clone(), left_item.recipient_review()));
                    continue;
                }
                let base_data = b
                    .map(|item| item.data().clone())
                    .unwrap_or_else(|| left_item.data().clone());
                let mut merged = base_data.clone();
                let computer = computer_name(left, left_item.data().computer);
                merged.name = pick_field(
                    ctx,
                    "",
                    &computer,
                    &id.to_string(),
                    "profile",
                    "name",
                    &base_data.name,
                    &left_item.data().name,
                    &right_item.data().name,
                );
                merged.account = pick_debug(
                    ctx,
                    "",
                    &computer,
                    &id.to_string(),
                    "profile",
                    "account",
                    &base_data.account,
                    &left_item.data().account,
                    &right_item.data().account,
                );
                merged.target = merge_target(
                    &computer,
                    &merged.name,
                    id,
                    &base_data.target,
                    &left_item.data().target,
                    &right_item.data().target,
                    ctx,
                );
                merged.computer = pick_debug(
                    ctx,
                    "",
                    &computer,
                    &id.to_string(),
                    "profile",
                    "computer",
                    &base_data.computer,
                    &left_item.data().computer,
                    &right_item.data().computer,
                );
                out.push((id, merged, left_item.recipient_review()));
            }
            _ => {}
        }
    }
    out
}

fn merge_addresses(
    network: &str,
    computer: &str,
    computer_id: ComputerId,
    base: &[Address],
    left: &[Address],
    right: &[Address],
    ctx: &mut MergeCtx,
) -> Vec<Address> {
    merge_children(
        base,
        left,
        right,
        |item| item.id,
        |network_name, object, id, field, left_value, right_value, kind, keep_both| {
            ctx.push(conflict(
                network_name,
                computer,
                object,
                id,
                field,
                left_value,
                right_value,
                kind,
                keep_both,
            ));
        },
        network,
        &computer_id.to_string(),
        "address",
        true,
        |base_item, left_item, right_item, ctx_push| {
            let mut merged = base_item.cloned().unwrap_or_else(|| left_item.clone());
            merged.host = pick_owned(
                ctx_push,
                computer,
                &left_item.id.to_string(),
                "host",
                base_item.map(|item| item.host.clone()),
                left_item.host.clone(),
                right_item.host.clone(),
                false,
            );
            merged.title = pick_owned(
                ctx_push,
                computer,
                &left_item.id.to_string(),
                "title",
                base_item.map(|item| item.title.clone()),
                left_item.title.clone(),
                right_item.title.clone(),
                false,
            );
            merged.purpose = pick_owned(
                ctx_push,
                computer,
                &left_item.id.to_string(),
                "purpose",
                base_item.map(|item| item.purpose.clone()),
                left_item.purpose.clone(),
                right_item.purpose.clone(),
                false,
            );
            merged
        },
        |item| item.host.to_string(),
    )
}

fn merge_accounts(
    network: &str,
    computer: &str,
    computer_id: ComputerId,
    base: &[Account],
    left: &[Account],
    right: &[Account],
    ctx: &mut MergeCtx,
) -> Vec<Account> {
    merge_children(
        base,
        left,
        right,
        |item| item.id,
        |network_name, object, id, field, left_value, right_value, kind, keep_both| {
            ctx.push(conflict(
                network_name,
                computer,
                object,
                id,
                field,
                left_value,
                right_value,
                kind,
                keep_both,
            ));
        },
        network,
        &computer_id.to_string(),
        "account",
        true,
        |base_item, left_item, right_item, ctx_push| {
            let mut merged = base_item.cloned().unwrap_or_else(|| left_item.clone());
            merged.label = pick_owned(
                ctx_push,
                computer,
                &left_item.id.to_string(),
                "label",
                base_item.map(|item| item.label.clone()),
                left_item.label.clone(),
                right_item.label.clone(),
                false,
            );
            merged.username = pick_owned(
                ctx_push,
                computer,
                &left_item.id.to_string(),
                "username",
                base_item.map(|item| item.username.clone()),
                left_item.username.clone(),
                right_item.username.clone(),
                false,
            );
            merged.domain = pick_owned(
                ctx_push,
                computer,
                &left_item.id.to_string(),
                "domain",
                base_item.map(|item| item.domain.clone()),
                left_item.domain.clone(),
                right_item.domain.clone(),
                false,
            );
            merged.source = pick_owned(
                ctx_push,
                computer,
                &left_item.id.to_string(),
                "source",
                base_item.map(|item| item.source),
                left_item.source,
                right_item.source,
                false,
            );
            merged
        },
        |item| item.label.clone(),
    )
}

fn merge_wake_methods(
    network: &str,
    network_id: NetworkId,
    base: &[WakeMethod],
    left: &[WakeMethod],
    right: &[WakeMethod],
    ctx: &mut MergeCtx,
) -> Vec<WakeMethod> {
    merge_children(
        base,
        left,
        right,
        |item| item.id,
        |network_name, object, id, field, left_value, right_value, kind, keep_both| {
            ctx.push(conflict(
                network_name,
                "",
                object,
                id,
                field,
                left_value,
                right_value,
                kind,
                keep_both,
            ));
        },
        network,
        &network_id.to_string(),
        "wake_method",
        true,
        |base_item, left_item, right_item, ctx_push| {
            let mut merged = base_item.cloned().unwrap_or_else(|| left_item.clone());
            merged.name = pick_owned(
                ctx_push,
                network,
                &left_item.id.to_string(),
                "name",
                base_item.map(|item| item.name.clone()),
                left_item.name.clone(),
                right_item.name.clone(),
                false,
            );
            merged.enabled = pick_owned(
                ctx_push,
                network,
                &left_item.id.to_string(),
                "enabled",
                base_item.map(|item| item.enabled),
                left_item.enabled,
                right_item.enabled,
                false,
            );
            merged.timeout_seconds = pick_owned(
                ctx_push,
                network,
                &left_item.id.to_string(),
                "timeout_seconds",
                base_item.map(|item| item.timeout_seconds),
                left_item.timeout_seconds,
                right_item.timeout_seconds,
                false,
            );
            merged.login = pick_owned(
                ctx_push,
                network,
                &left_item.id.to_string(),
                "login",
                base_item.map(|item| item.login.clone()),
                left_item.login.clone(),
                right_item.login.clone(),
                false,
            );
            merged.kind = pick_owned(
                ctx_push,
                network,
                &left_item.id.to_string(),
                "kind",
                base_item.map(|item| item.kind.clone()),
                left_item.kind.clone(),
                right_item.kind.clone(),
                false,
            );
            merged.credentials = pick_owned(
                ctx_push,
                network,
                &left_item.id.to_string(),
                "credentials",
                base_item.map(|item| item.credentials),
                left_item.credentials,
                right_item.credentials,
                false,
            );
            merged
        },
        |item| item.name.clone(),
    )
}

#[allow(clippy::too_many_arguments)]
fn merge_children<T, I, IdFn, Push, Merge, Label>(
    base: &[T],
    left: &[T],
    right: &[T],
    id_of: IdFn,
    mut push: Push,
    network: &str,
    _owner: &str,
    object_kind: &str,
    keep_both: bool,
    mut merge_item: Merge,
    label: Label,
) -> Vec<T>
where
    T: Clone + PartialEq,
    I: Copy + Eq + std::fmt::Display,
    IdFn: Fn(&T) -> I,
    Push: FnMut(&str, &str, &str, &str, &str, &str, ConflictKind, bool),
    Merge: FnMut(Option<&T>, &T, &T, &mut dyn FnMut(&str, &str, &str)) -> T,
    Label: Fn(&T) -> String,
{
    let mut ids = Vec::new();
    for item in base.iter().chain(left).chain(right) {
        let id = id_of(item);
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    let mut out = Vec::new();
    for id in ids {
        let b = base.iter().find(|item| id_of(item) == id);
        let l = left.iter().find(|item| id_of(item) == id);
        let r = right.iter().find(|item| id_of(item) == id);
        match (b, l, r) {
            (_, Some(item), None) if b.is_none() => out.push(item.clone()),
            (_, None, Some(item)) if b.is_none() => out.push(item.clone()),
            (Some(base_item), Some(left_item), None) => {
                if left_item != base_item {
                    push(
                        network,
                        &label(left_item),
                        &id.to_string(),
                        "deleted/changed",
                        "changed",
                        "deleted",
                        ConflictKind::Delete,
                        false,
                    );
                    out.push(left_item.clone());
                }
            }
            (Some(base_item), None, Some(right_item)) => {
                if right_item != base_item {
                    push(
                        network,
                        &label(right_item),
                        &id.to_string(),
                        "deleted/changed",
                        "deleted",
                        "changed",
                        ConflictKind::Delete,
                        false,
                    );
                    out.push(right_item.clone());
                }
            }
            (_, Some(left_item), Some(right_item)) => {
                if left_item == right_item {
                    out.push(left_item.clone());
                    continue;
                }
                if b.is_some_and(|item| item == left_item) {
                    out.push(right_item.clone());
                    continue;
                }
                if b.is_some_and(|item| item == right_item) {
                    out.push(left_item.clone());
                    continue;
                }
                let mut field_conflict = |field: &str, left_value: &str, right_value: &str| {
                    push(
                        network,
                        object_kind,
                        &id.to_string(),
                        field,
                        left_value,
                        right_value,
                        ConflictKind::Field,
                        keep_both,
                    );
                };
                out.push(merge_item(b, left_item, right_item, &mut field_conflict));
            }
            _ => {}
        }
    }
    out
}

fn merge_target(
    computer: &str,
    profile: &str,
    id: ProfileId,
    base: &ProfileTarget,
    left: &ProfileTarget,
    right: &ProfileTarget,
    ctx: &mut MergeCtx,
) -> ProfileTarget {
    if left == right {
        return left.clone();
    }
    if left == base {
        return right.clone();
    }
    if right == base {
        return left.clone();
    }
    match (base, left, right) {
        (
            ProfileTarget::Rdp {
                address: base_address,
                port: base_port,
                settings: base_settings,
            },
            ProfileTarget::Rdp {
                address: left_address,
                port: left_port,
                settings: left_settings,
            },
            ProfileTarget::Rdp {
                address: right_address,
                port: right_port,
                settings: right_settings,
            },
        ) => ProfileTarget::Rdp {
            address: pick_debug(
                ctx,
                "",
                computer,
                &id.to_string(),
                "profile",
                "address",
                base_address,
                left_address,
                right_address,
            ),
            port: pick_debug(
                ctx,
                "",
                computer,
                &id.to_string(),
                "profile",
                "port",
                base_port,
                left_port,
                right_port,
            ),
            settings: RdpSettings {
                display: pick_debug(
                    ctx,
                    "",
                    computer,
                    &id.to_string(),
                    "profile",
                    "display",
                    &base_settings.display,
                    &left_settings.display,
                    &right_settings.display,
                ),
                smart_sizing: pick_debug(
                    ctx,
                    "",
                    computer,
                    &id.to_string(),
                    "profile",
                    "smart_sizing",
                    &base_settings.smart_sizing,
                    &left_settings.smart_sizing,
                    &right_settings.smart_sizing,
                ),
                slow_link: pick_debug(
                    ctx,
                    "",
                    computer,
                    &id.to_string(),
                    "profile",
                    "slow_link",
                    &base_settings.slow_link,
                    &left_settings.slow_link,
                    &right_settings.slow_link,
                ),
                audio: pick_debug(
                    ctx,
                    "",
                    computer,
                    &id.to_string(),
                    "profile",
                    "audio",
                    &base_settings.audio,
                    &left_settings.audio,
                    &right_settings.audio,
                ),
                clipboard: pick_debug(
                    ctx,
                    "",
                    computer,
                    &id.to_string(),
                    "profile",
                    "clipboard",
                    &base_settings.clipboard,
                    &left_settings.clipboard,
                    &right_settings.clipboard,
                ),
                printers: pick_debug(
                    ctx,
                    "",
                    computer,
                    &id.to_string(),
                    "profile",
                    "printers",
                    &base_settings.printers,
                    &left_settings.printers,
                    &right_settings.printers,
                ),
                drives: pick_debug(
                    ctx,
                    "",
                    computer,
                    &id.to_string(),
                    "profile",
                    "drives",
                    &base_settings.drives,
                    &left_settings.drives,
                    &right_settings.drives,
                ),
                smart_cards: pick_debug(
                    ctx,
                    "",
                    computer,
                    &id.to_string(),
                    "profile",
                    "smart_cards",
                    &base_settings.smart_cards,
                    &left_settings.smart_cards,
                    &right_settings.smart_cards,
                ),
                auth: pick_debug(
                    ctx,
                    "",
                    computer,
                    &id.to_string(),
                    "profile",
                    "auth",
                    &base_settings.auth,
                    &left_settings.auth,
                    &right_settings.auth,
                ),
            },
        },
        _ => pick_debug(
            ctx,
            "",
            computer,
            &id.to_string(),
            "profile",
            "target",
            base,
            left,
            right,
        ),
    }
    .tap_profile(profile)
}

trait TapProfile {
    fn tap_profile(self, _profile: &str) -> Self;
}
impl TapProfile for ProfileTarget {
    fn tap_profile(self, _profile: &str) -> Self {
        self
    }
}

pub fn apply_resolutions(
    catalog: Catalog,
    left: &Catalog,
    right: &Catalog,
    conflicts: &[MergeConflict],
    choices: &[(String, ConflictChoice)],
) -> Catalog {
    apply_resolutions_checked(catalog.clone(), left, right, conflicts, choices).unwrap_or(catalog)
}

pub fn apply_resolutions_checked(
    mut catalog: Catalog,
    left: &Catalog,
    right: &Catalog,
    conflicts: &[MergeConflict],
    choices: &[(String, ConflictChoice)],
) -> std::result::Result<Catalog, String> {
    for conflict in conflicts {
        let Some((_, choice)) = choices.iter().find(|(id, _)| id == &conflict.id) else {
            continue;
        };
        apply_one(&mut catalog, left, right, conflict, *choice)?;
    }
    Ok(catalog)
}

fn apply_one(
    catalog: &mut Catalog,
    left: &Catalog,
    right: &Catalog,
    conflict: &MergeConflict,
    choice: ConflictChoice,
) -> std::result::Result<(), String> {
    match conflict.kind {
        ConflictKind::Secret => Ok(()),
        ConflictKind::Delete => match choice {
            ConflictChoice::AcceptDelete => delete_object(catalog, conflict),
            ConflictChoice::KeepObject | ConflictChoice::Left | ConflictChoice::Right => {
                restore_object(catalog, left, right, conflict, choice)
            }
            ConflictChoice::KeepBoth => restore_object(catalog, left, right, conflict, choice),
        },
        ConflictKind::Field => {
            if conflict.object == "catalog" && conflict.field == "integrity" {
                return match choice {
                    ConflictChoice::Right => {
                        *catalog = right.clone();
                        Ok(())
                    }
                    ConflictChoice::Left => {
                        *catalog = left.clone();
                        Ok(())
                    }
                    _ => Err(
                        "An integrity conflict can be resolved only by accepting one complete revision. Original revisions were kept."
                            .into(),
                    ),
                };
            }
            if choice == ConflictChoice::KeepBoth {
                keep_both(catalog, left, right, conflict);
                return Ok(());
            }
            let source = if choice == ConflictChoice::Right {
                right
            } else {
                left
            };
            copy_field(catalog, source, conflict)
        }
    }
}

fn copy_field(
    catalog: &mut Catalog,
    source: &Catalog,
    conflict: &MergeConflict,
) -> std::result::Result<(), String> {
    match conflict.object.as_str() {
        "network" => {
            let id = conflict
                .object_id
                .parse::<NetworkId>()
                .map_err(|_| "invalid network id".to_string())?;
            let current = catalog.network(id).map_err(|error| error.to_string())?;
            let from = source.network(id).map_err(|error| error.to_string())?;
            let mut data = current.data().clone();
            match conflict.field.as_str() {
                "name" => data.name = from.data().name.clone(),
                "description" => data.description = from.data().description.clone(),
                "subnets" => data.subnets = from.data().subnets.clone(),
                "locality" => data.locality = from.data().locality.clone(),
                "routes" => data.routes = from.data().routes.clone(),
                other => return Err(format!("unsupported network field {other}")),
            }
            catalog
                .update_network(id, data)
                .map_err(|error| error.to_string())?;
            Ok(())
        }
        "computer" => {
            let id = conflict
                .object_id
                .parse::<ComputerId>()
                .map_err(|_| "invalid computer id".to_string())?;
            let current = catalog.computer(id).map_err(|error| error.to_string())?;
            let from = source.computer(id).map_err(|error| error.to_string())?;
            let mut data = current.data().clone();
            match conflict.field.as_str() {
                "name" => data.name = from.data().name.clone(),
                "notes" => data.notes = from.data().notes.clone(),
                "favorite" => data.favorite = from.data().favorite,
                "wake_enabled" => data.wake_enabled = from.data().wake_enabled,
                "mac" => data.mac = from.data().mac,
                "os" => data.os = from.data().os.clone(),
                "network" => data.network = from.data().network,
                "default_profile" => data.default_profile = from.data().default_profile,
                other => return Err(format!("unsupported computer field {other}")),
            }
            catalog
                .update_computer(id, data)
                .map_err(|error| error.to_string())?;
            Ok(())
        }
        "profile" => {
            let id = conflict
                .object_id
                .parse::<ProfileId>()
                .map_err(|_| "invalid profile id".to_string())?;
            let current = catalog.profile(id).map_err(|error| error.to_string())?;
            let from = source.profile(id).map_err(|error| error.to_string())?;
            let mut data = current.data().clone();
            match conflict.field.as_str() {
                "name" => data.name = from.data().name.clone(),
                "account" => data.account = from.data().account,
                "computer" => data.computer = from.data().computer,
                "target" => data.target = from.data().target.clone(),
                "address" | "port" | "display" | "auth" | "smart_sizing" | "slow_link"
                | "audio" | "clipboard" | "printers" | "drives" | "smart_cards" => {
                    copy_rdp_field(&mut data.target, &from.data().target, &conflict.field)?;
                }
                other => return Err(format!("unsupported profile field {other}")),
            }
            catalog
                .update_profile(id, data)
                .map_err(|error| error.to_string())?;
            Ok(())
        }
        "address" => copy_address_field(catalog, source, conflict),
        "account" => copy_account_field(catalog, source, conflict),
        "wake_method" => copy_wake_field(catalog, source, conflict),
        other => Err(format!("unsupported conflict object {other}")),
    }
}

fn copy_rdp_field(
    current: &mut ProfileTarget,
    from: &ProfileTarget,
    field: &str,
) -> std::result::Result<(), String> {
    match (current, from) {
        (
            ProfileTarget::Rdp {
                address,
                port,
                settings,
            },
            ProfileTarget::Rdp {
                address: from_address,
                port: from_port,
                settings: from_settings,
            },
        ) => {
            match field {
                "address" => *address = *from_address,
                "port" => *port = *from_port,
                "display" => settings.display = from_settings.display.clone(),
                "auth" => settings.auth = from_settings.auth,
                "smart_sizing" => settings.smart_sizing = from_settings.smart_sizing,
                "slow_link" => settings.slow_link = from_settings.slow_link,
                "audio" => settings.audio = from_settings.audio,
                "clipboard" => settings.clipboard = from_settings.clipboard,
                "printers" => settings.printers = from_settings.printers,
                "drives" => settings.drives = from_settings.drives,
                "smart_cards" => settings.smart_cards = from_settings.smart_cards,
                other => return Err(format!("unsupported rdp field {other}")),
            }
            Ok(())
        }
        _ => Err("rdp field resolution requires matching RDP targets".into()),
    }
}

fn copy_address_field(
    catalog: &mut Catalog,
    source: &Catalog,
    conflict: &MergeConflict,
) -> std::result::Result<(), String> {
    let address_id = conflict
        .object_id
        .parse::<AddressId>()
        .map_err(|_| "invalid address id".to_string())?;
    for computer in source.computers() {
        let Some(from) = computer
            .data()
            .addresses
            .iter()
            .find(|item| item.id == address_id)
        else {
            continue;
        };
        if let Ok(current) = catalog.computer(computer.id()) {
            let mut data = current.data().clone();
            if let Some(address) = data.addresses.iter_mut().find(|item| item.id == address_id) {
                match conflict.field.as_str() {
                    "host" => address.host = from.host.clone(),
                    "title" => address.title = from.title.clone(),
                    "purpose" => address.purpose = from.purpose.clone(),
                    other => return Err(format!("unsupported address field {other}")),
                }
                catalog
                    .update_computer(computer.id(), data)
                    .map_err(|error| error.to_string())?;
            }
            return Ok(());
        }
    }
    Err("address to resolve was not found".into())
}

fn copy_account_field(
    catalog: &mut Catalog,
    source: &Catalog,
    conflict: &MergeConflict,
) -> std::result::Result<(), String> {
    let account_id = conflict
        .object_id
        .parse::<AccountId>()
        .map_err(|_| "invalid account id".to_string())?;
    for computer in source.computers() {
        let Some(from) = computer
            .data()
            .accounts
            .iter()
            .find(|item| item.id == account_id)
        else {
            continue;
        };
        if let Ok(current) = catalog.computer(computer.id()) {
            let mut data = current.data().clone();
            if let Some(account) = data.accounts.iter_mut().find(|item| item.id == account_id) {
                match conflict.field.as_str() {
                    "label" => account.label = from.label.clone(),
                    "username" => account.username = from.username.clone(),
                    "domain" => account.domain = from.domain.clone(),
                    "source" => account.source = from.source,
                    other => return Err(format!("unsupported account field {other}")),
                }
                catalog
                    .update_computer(computer.id(), data)
                    .map_err(|error| error.to_string())?;
            }
            return Ok(());
        }
    }
    Err("account to resolve was not found".into())
}

fn copy_wake_field(
    catalog: &mut Catalog,
    source: &Catalog,
    conflict: &MergeConflict,
) -> std::result::Result<(), String> {
    let method_id = conflict
        .object_id
        .parse::<WakeMethodId>()
        .map_err(|_| "invalid wake method id".to_string())?;
    for network in source.networks() {
        let Some(from) = network
            .data()
            .wake_methods
            .iter()
            .find(|item| item.id == method_id)
        else {
            continue;
        };
        if let Ok(current) = catalog.network(network.id()) {
            let mut data = current.data().clone();
            if let Some(method) = data
                .wake_methods
                .iter_mut()
                .find(|item| item.id == method_id)
            {
                match conflict.field.as_str() {
                    "name" => method.name = from.name.clone(),
                    "enabled" => method.enabled = from.enabled,
                    "timeout_seconds" => method.timeout_seconds = from.timeout_seconds,
                    "login" => method.login = from.login.clone(),
                    "kind" => method.kind = from.kind.clone(),
                    "credentials" => method.credentials = from.credentials,
                    other => return Err(format!("unsupported wake field {other}")),
                }
                catalog
                    .update_network(network.id(), data)
                    .map_err(|error| error.to_string())?;
            }
            return Ok(());
        }
    }
    Err("wake method to resolve was not found".into())
}

fn keep_both(catalog: &mut Catalog, _left: &Catalog, right: &Catalog, conflict: &MergeConflict) {
    if conflict.object == "address"
        && let Ok(address_id) = conflict.object_id.parse::<AddressId>()
    {
        for computer in right.computers() {
            if let Some(address) = computer
                .data()
                .addresses
                .iter()
                .find(|item| item.id == address_id)
                && let Ok(current) = catalog.computer(computer.id())
            {
                let mut data = current.data().clone();
                let mut copy = address.clone();
                copy.id = AddressId::random();
                if !copy.title.is_empty() {
                    copy.title = format!("{} copy", copy.title);
                }
                data.addresses.push(copy);
                let _ = catalog.update_computer(computer.id(), data);
                return;
            }
        }
    }
}

fn typed_object(
    catalog: &Catalog,
    left: &Catalog,
    right: &Catalog,
    conflict: &MergeConflict,
) -> String {
    match conflict.object.as_str() {
        "network" | "computer" | "profile" | "address" | "account" | "wake_method" | "catalog" => {
            conflict.object.clone()
        }
        _ => {
            if conflict
                .object_id
                .parse::<NetworkId>()
                .ok()
                .is_some_and(|id| {
                    catalog.network(id).is_ok()
                        || left.network(id).is_ok()
                        || right.network(id).is_ok()
                })
            {
                "network".into()
            } else if conflict
                .object_id
                .parse::<ComputerId>()
                .ok()
                .is_some_and(|id| {
                    catalog.computer(id).is_ok()
                        || left.computer(id).is_ok()
                        || right.computer(id).is_ok()
                })
            {
                "computer".into()
            } else if conflict
                .object_id
                .parse::<ProfileId>()
                .ok()
                .is_some_and(|id| {
                    catalog.profile(id).is_ok()
                        || left.profile(id).is_ok()
                        || right.profile(id).is_ok()
                })
            {
                "profile".into()
            } else if conflict.object_id.parse::<AddressId>().is_ok()
                && catalogs_have_address(catalog, left, right, &conflict.object_id)
            {
                "address".into()
            } else if conflict.object_id.parse::<AccountId>().is_ok()
                && catalogs_have_account(catalog, left, right, &conflict.object_id)
            {
                "account".into()
            } else if conflict.object_id.parse::<WakeMethodId>().is_ok() {
                "wake_method".into()
            } else {
                conflict.object.clone()
            }
        }
    }
}

fn catalogs_have_address(catalog: &Catalog, left: &Catalog, right: &Catalog, id: &str) -> bool {
    [catalog, left, right].into_iter().any(|item| {
        item.computers().any(|computer| {
            computer
                .data()
                .addresses
                .iter()
                .any(|address| address.id.to_string() == id)
        })
    })
}

fn catalogs_have_account(catalog: &Catalog, left: &Catalog, right: &Catalog, id: &str) -> bool {
    [catalog, left, right].into_iter().any(|item| {
        item.computers().any(|computer| {
            computer
                .data()
                .accounts
                .iter()
                .any(|account| account.id.to_string() == id)
        })
    })
}

fn restore_object(
    catalog: &mut Catalog,
    left: &Catalog,
    right: &Catalog,
    conflict: &MergeConflict,
    choice: ConflictChoice,
) -> std::result::Result<(), String> {
    let preferred = if choice == ConflictChoice::Right {
        right
    } else {
        left
    };
    match typed_object(catalog, left, right, conflict).as_str() {
        "network" => {
            let id = conflict
                .object_id
                .parse::<NetworkId>()
                .map_err(|_| "invalid network id".to_string())?;
            if catalog.network(id).is_ok() {
                return Ok(());
            }
            let source = preferred
                .network(id)
                .ok()
                .or_else(|| left.network(id).ok())
                .or_else(|| right.network(id).ok())
                .ok_or_else(|| "network to keep was not found".to_string())?;
            catalog
                .restore_network(id, source.data().clone(), source.recipient_review())
                .map_err(|error| error.to_string())?;
            Ok(())
        }
        "computer" => {
            let id = conflict
                .object_id
                .parse::<ComputerId>()
                .map_err(|_| "invalid computer id".to_string())?;
            if catalog.computer(id).is_ok() {
                return Ok(());
            }
            let source = preferred
                .computer(id)
                .ok()
                .or_else(|| left.computer(id).ok())
                .or_else(|| right.computer(id).ok())
                .ok_or_else(|| "computer to keep was not found".to_string())?;
            if catalog.network(source.data().network).is_err() {
                restore_object(
                    catalog,
                    left,
                    right,
                    &MergeConflict {
                        object: "network".into(),
                        object_id: source.data().network.to_string(),
                        ..conflict.clone()
                    },
                    choice,
                )?;
            }
            let mut data = source.data().clone();
            if data
                .default_profile
                .is_some_and(|profile| catalog.profile(profile).is_err())
            {
                data.default_profile = None;
            }
            catalog
                .restore_computer(id, data, source.recipient_review())
                .map_err(|error| error.to_string())?;
            for profile in preferred
                .profiles()
                .chain(left.profiles())
                .chain(right.profiles())
            {
                if profile.data().computer == id && catalog.profile(profile.id()).is_err() {
                    catalog
                        .restore_profile(
                            profile.id(),
                            profile.data().clone(),
                            profile.recipient_review(),
                        )
                        .map_err(|error| error.to_string())?;
                }
            }
            Ok(())
        }
        "profile" => {
            let id = conflict
                .object_id
                .parse::<ProfileId>()
                .map_err(|_| "invalid profile id".to_string())?;
            if catalog.profile(id).is_ok() {
                return Ok(());
            }
            let source = preferred
                .profile(id)
                .ok()
                .or_else(|| left.profile(id).ok())
                .or_else(|| right.profile(id).ok())
                .ok_or_else(|| "profile to keep was not found".to_string())?;
            if catalog.computer(source.data().computer).is_err() {
                restore_object(
                    catalog,
                    left,
                    right,
                    &MergeConflict {
                        object: "computer".into(),
                        object_id: source.data().computer.to_string(),
                        ..conflict.clone()
                    },
                    choice,
                )?;
            }
            catalog
                .restore_profile(id, source.data().clone(), source.recipient_review())
                .map_err(|error| error.to_string())?;
            Ok(())
        }
        "address" => restore_child_address(catalog, left, right, conflict, choice),
        "account" => restore_child_account(catalog, left, right, conflict, choice),
        "wake_method" => restore_child_wake(catalog, left, right, conflict, choice),
        other => Err(format!("unsupported keep object {other}")),
    }
}

fn delete_object(
    catalog: &mut Catalog,
    conflict: &MergeConflict,
) -> std::result::Result<(), String> {
    let empty = Catalog::default();
    match typed_object(catalog, catalog, &empty, conflict).as_str() {
        "profile" => {
            let id = conflict
                .object_id
                .parse::<ProfileId>()
                .map_err(|_| "invalid profile id".to_string())?;
            if catalog.profile(id).is_err() {
                return Ok(());
            }
            let computer = catalog
                .profile(id)
                .map_err(|error| error.to_string())?
                .data()
                .computer;
            let is_default = catalog
                .computer(computer)
                .ok()
                .and_then(|item| item.data().default_profile)
                == Some(id);
            let replacement = if is_default {
                catalog
                    .profiles()
                    .find(|profile| profile.id() != id && profile.data().computer == computer)
                    .map(|profile| profile.id())
            } else {
                None
            };
            catalog
                .delete_profile(id, replacement)
                .map_err(|error| error.to_string())?;
            Ok(())
        }
        "computer" => {
            let id = conflict
                .object_id
                .parse::<ComputerId>()
                .map_err(|_| "invalid computer id".to_string())?;
            if catalog.computer(id).is_err() {
                return Ok(());
            }
            catalog
                .delete_computer(id)
                .map_err(|error| error.to_string())?;
            Ok(())
        }
        "network" => {
            let id = conflict
                .object_id
                .parse::<NetworkId>()
                .map_err(|_| "invalid network id".to_string())?;
            if catalog.network(id).is_err() {
                return Ok(());
            }
            catalog
                .delete_network(id, DeleteNetwork::Cascade)
                .map_err(|error| error.to_string())?;
            Ok(())
        }
        "address" => delete_child_address(catalog, conflict),
        "account" => delete_child_account(catalog, conflict),
        "wake_method" => delete_child_wake(catalog, conflict),
        other => Err(format!("unsupported delete object {other}")),
    }
}

fn delete_child_address(
    catalog: &mut Catalog,
    conflict: &MergeConflict,
) -> std::result::Result<(), String> {
    let address_id = conflict
        .object_id
        .parse::<AddressId>()
        .map_err(|_| "invalid address id".to_string())?;
    let owner = catalog.computers().find_map(|computer| {
        computer
            .data()
            .addresses
            .iter()
            .any(|item| item.id == address_id)
            .then_some(computer.id())
    });
    let Some(owner) = owner else {
        return Ok(());
    };
    let mut data = catalog
        .computer(owner)
        .map_err(|error| error.to_string())?
        .data()
        .clone();
    if catalog.profiles().any(|profile| {
        profile.data().computer == owner && profile.data().target.address() == Some(address_id)
    }) {
        return Err("address is still used by a profile".into());
    }
    data.addresses.retain(|item| item.id != address_id);
    catalog
        .update_computer(owner, data)
        .map_err(|error| error.to_string())?;
    Ok(())
}

fn restore_child_address(
    catalog: &mut Catalog,
    left: &Catalog,
    right: &Catalog,
    conflict: &MergeConflict,
    choice: ConflictChoice,
) -> std::result::Result<(), String> {
    let address_id = conflict
        .object_id
        .parse::<AddressId>()
        .map_err(|_| "invalid address id".to_string())?;
    if catalog.computers().any(|computer| {
        computer
            .data()
            .addresses
            .iter()
            .any(|item| item.id == address_id)
    }) {
        return Ok(());
    }
    let preferred = if choice == ConflictChoice::Right {
        right
    } else {
        left
    };
    let (owner, address) = find_address(preferred, address_id)
        .or_else(|| find_address(left, address_id))
        .or_else(|| find_address(right, address_id))
        .ok_or_else(|| "address to keep was not found".to_string())?;
    if catalog.computer(owner).is_err() {
        restore_object(
            catalog,
            left,
            right,
            &MergeConflict {
                object: "computer".into(),
                object_id: owner.to_string(),
                ..conflict.clone()
            },
            choice,
        )?;
    }
    let mut data = catalog
        .computer(owner)
        .map_err(|error| error.to_string())?
        .data()
        .clone();
    data.addresses.push(address);
    catalog
        .update_computer(owner, data)
        .map_err(|error| error.to_string())?;
    Ok(())
}

fn restore_child_account(
    catalog: &mut Catalog,
    left: &Catalog,
    right: &Catalog,
    conflict: &MergeConflict,
    choice: ConflictChoice,
) -> std::result::Result<(), String> {
    let account_id = conflict
        .object_id
        .parse::<AccountId>()
        .map_err(|_| "invalid account id".to_string())?;
    if catalog.computers().any(|computer| {
        computer
            .data()
            .accounts
            .iter()
            .any(|item| item.id == account_id)
    }) {
        return Ok(());
    }
    let preferred = if choice == ConflictChoice::Right {
        right
    } else {
        left
    };
    let (owner, account) = find_account(preferred, account_id)
        .or_else(|| find_account(left, account_id))
        .or_else(|| find_account(right, account_id))
        .ok_or_else(|| "account to keep was not found".to_string())?;
    if catalog.computer(owner).is_err() {
        restore_object(
            catalog,
            left,
            right,
            &MergeConflict {
                object: "computer".into(),
                object_id: owner.to_string(),
                ..conflict.clone()
            },
            choice,
        )?;
    }
    let mut data = catalog
        .computer(owner)
        .map_err(|error| error.to_string())?
        .data()
        .clone();
    data.accounts.push(account);
    catalog
        .update_computer(owner, data)
        .map_err(|error| error.to_string())?;
    Ok(())
}

fn restore_child_wake(
    catalog: &mut Catalog,
    left: &Catalog,
    right: &Catalog,
    conflict: &MergeConflict,
    choice: ConflictChoice,
) -> std::result::Result<(), String> {
    let method_id = conflict
        .object_id
        .parse::<WakeMethodId>()
        .map_err(|_| "invalid wake method id".to_string())?;
    if catalog.networks().any(|network| {
        network
            .data()
            .wake_methods
            .iter()
            .any(|item| item.id == method_id)
    }) {
        return Ok(());
    }
    let preferred = if choice == ConflictChoice::Right {
        right
    } else {
        left
    };
    let (owner, method) = find_wake(preferred, method_id)
        .or_else(|| find_wake(left, method_id))
        .or_else(|| find_wake(right, method_id))
        .ok_or_else(|| "wake method to keep was not found".to_string())?;
    if catalog.network(owner).is_err() {
        restore_object(
            catalog,
            left,
            right,
            &MergeConflict {
                object: "network".into(),
                object_id: owner.to_string(),
                ..conflict.clone()
            },
            choice,
        )?;
    }
    let mut data = catalog
        .network(owner)
        .map_err(|error| error.to_string())?
        .data()
        .clone();
    data.wake_methods.push(method);
    catalog
        .update_network(owner, data)
        .map_err(|error| error.to_string())?;
    Ok(())
}

fn find_address(catalog: &Catalog, id: AddressId) -> Option<(ComputerId, Address)> {
    catalog.computers().find_map(|computer| {
        computer
            .data()
            .addresses
            .iter()
            .find(|item| item.id == id)
            .cloned()
            .map(|address| (computer.id(), address))
    })
}

fn find_account(catalog: &Catalog, id: AccountId) -> Option<(ComputerId, Account)> {
    catalog.computers().find_map(|computer| {
        computer
            .data()
            .accounts
            .iter()
            .find(|item| item.id == id)
            .cloned()
            .map(|account| (computer.id(), account))
    })
}

fn find_wake(catalog: &Catalog, id: WakeMethodId) -> Option<(NetworkId, WakeMethod)> {
    catalog.networks().find_map(|network| {
        network
            .data()
            .wake_methods
            .iter()
            .find(|item| item.id == id)
            .cloned()
            .map(|method| (network.id(), method))
    })
}

fn delete_child_account(
    catalog: &mut Catalog,
    conflict: &MergeConflict,
) -> std::result::Result<(), String> {
    let account_id = conflict
        .object_id
        .parse::<AccountId>()
        .map_err(|_| "invalid account id".to_string())?;
    let owner = catalog.computers().find_map(|computer| {
        computer
            .data()
            .accounts
            .iter()
            .any(|item| item.id == account_id)
            .then_some(computer.id())
    });
    let Some(owner) = owner else {
        return Ok(());
    };
    let mut data = catalog
        .computer(owner)
        .map_err(|error| error.to_string())?
        .data()
        .clone();
    data.accounts.retain(|item| item.id != account_id);
    for profile_id in catalog
        .profiles()
        .filter(|profile| profile.data().account == Some(account_id))
        .map(|profile| profile.id())
        .collect::<Vec<_>>()
    {
        let mut profile = catalog
            .profile(profile_id)
            .map_err(|error| error.to_string())?
            .data()
            .clone();
        profile.account = None;
        catalog
            .update_profile(profile_id, profile)
            .map_err(|error| error.to_string())?;
    }
    catalog
        .update_computer(owner, data)
        .map_err(|error| error.to_string())?;
    Ok(())
}

fn delete_child_wake(
    catalog: &mut Catalog,
    conflict: &MergeConflict,
) -> std::result::Result<(), String> {
    let method_id = conflict
        .object_id
        .parse::<WakeMethodId>()
        .map_err(|_| "invalid wake method id".to_string())?;
    let owner = catalog.networks().find_map(|network| {
        network
            .data()
            .wake_methods
            .iter()
            .any(|item| item.id == method_id)
            .then_some(network.id())
    });
    let Some(owner) = owner else {
        return Ok(());
    };
    let mut data = catalog
        .network(owner)
        .map_err(|error| error.to_string())?
        .data()
        .clone();
    data.wake_methods.retain(|item| item.id != method_id);
    catalog
        .update_network(owner, data)
        .map_err(|error| error.to_string())?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn pick_field(
    ctx: &mut MergeCtx,
    network: &str,
    computer: &str,
    object_id: &str,
    object: &str,
    field: &str,
    base: &str,
    left: &str,
    right: &str,
) -> String {
    pick_owned(
        &mut |field, left, right| {
            ctx.push(conflict(
                network,
                computer,
                object,
                object_id,
                field,
                left,
                right,
                ConflictKind::Field,
                false,
            ));
        },
        computer,
        object_id,
        field,
        Some(base.to_owned()),
        left.to_owned(),
        right.to_owned(),
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn pick_debug<T: Clone + PartialEq + std::fmt::Debug>(
    ctx: &mut MergeCtx,
    network: &str,
    computer: &str,
    object_id: &str,
    object: &str,
    field: &str,
    base: &T,
    left: &T,
    right: &T,
) -> T {
    pick_owned(
        &mut |field, left, right| {
            ctx.push(conflict(
                network,
                computer,
                object,
                object_id,
                field,
                left,
                right,
                ConflictKind::Field,
                false,
            ));
        },
        computer,
        object_id,
        field,
        Some(base.clone()),
        left.clone(),
        right.clone(),
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn pick_owned<T: Clone + PartialEq + std::fmt::Debug>(
    push: &mut dyn FnMut(&str, &str, &str),
    _computer: &str,
    _object_id: &str,
    field: &str,
    base: Option<T>,
    left: T,
    right: T,
    _keep_both: bool,
) -> T {
    if left == right {
        return left;
    }
    if base.as_ref() == Some(&left) {
        return right;
    }
    if base.as_ref() == Some(&right) {
        return left;
    }
    push(field, &format!("{left:?}"), &format!("{right:?}"));
    left
}

fn union_ids<I: Ord + Copy>(
    a: impl Iterator<Item = I>,
    b: impl Iterator<Item = I>,
    c: impl Iterator<Item = I>,
) -> BTreeSet<I> {
    a.chain(b).chain(c).collect()
}

#[allow(clippy::too_many_arguments)]
fn conflict(
    network: &str,
    computer: &str,
    object: &str,
    object_id: &str,
    field: &str,
    left: &str,
    right: &str,
    kind: ConflictKind,
    keep_both: bool,
) -> MergeConflict {
    MergeConflict {
        id: format!("{object_id}:{field}:{kind:?}"),
        network: network.into(),
        computer: computer.into(),
        object: object.into(),
        object_id: object_id.into(),
        field: field.into(),
        left: left.into(),
        right: right.into(),
        left_origin: String::new(),
        right_origin: String::new(),
        kind,
        keep_both,
    }
}

impl MergeCtx {
    fn push(&mut self, mut conflict: MergeConflict) {
        conflict.left_origin = self.left_origin.clone();
        conflict.right_origin = self.right_origin.clone();
        self.conflicts.push(conflict);
    }
}

fn network_name(catalog: &Catalog, id: NetworkId) -> String {
    catalog
        .network(id)
        .map(|item| item.data().name.clone())
        .unwrap_or_default()
}

fn computer_name(catalog: &Catalog, id: ComputerId) -> String {
    catalog
        .computer(id)
        .map(|item| item.data().name.clone())
        .unwrap_or_default()
}

pub fn merge_secrets(
    base: &[SecretRecord],
    left: &[SecretRecord],
    right: &[SecretRecord],
) -> (Vec<SecretRecord>, Vec<MergeConflict>) {
    let mut conflicts = Vec::new();
    let mut ids = BTreeSet::new();
    for item in base.iter().chain(left).chain(right) {
        ids.insert(item.id.clone());
    }
    let mut out = Vec::new();
    for id in ids {
        let b = base.iter().find(|item| item.id == id);
        let l = left.iter().find(|item| item.id == id);
        let r = right.iter().find(|item| item.id == id);
        match (b, l, r) {
            (None, Some(item), None) | (None, None, Some(item)) => out.push(item.clone()),
            (Some(base_item), Some(item), None) | (Some(base_item), None, Some(item)) => {
                if item.secret == base_item.secret
                    && item.username == base_item.username
                    && item.domain == base_item.domain
                    && item.kind == base_item.kind
                {
                    // Unchanged on the remaining side, deleted on the other: honour delete.
                } else {
                    conflicts.push(MergeConflict {
                        id: format!("{id}:secret:Secret"),
                        network: String::new(),
                        computer: String::new(),
                        object: id.clone(),
                        object_id: id,
                        field: "secret".into(),
                        left: if l.is_some() { "changed" } else { "deleted" }.into(),
                        right: if r.is_some() { "changed" } else { "deleted" }.into(),
                        left_origin: String::new(),
                        right_origin: String::new(),
                        kind: ConflictKind::Secret,
                        keep_both: false,
                    });
                    out.push(item.clone());
                }
            }
            (_, Some(left_item), Some(right_item)) => {
                if left_item.secret == right_item.secret {
                    out.push(left_item.clone());
                } else if b.is_some_and(|item| item.secret == left_item.secret) {
                    out.push(right_item.clone());
                } else if b.is_some_and(|item| item.secret == right_item.secret) {
                    out.push(left_item.clone());
                } else {
                    conflicts.push(MergeConflict {
                        id: format!("{id}:secret:Secret"),
                        network: String::new(),
                        computer: String::new(),
                        object: id.clone(),
                        object_id: id,
                        field: "secret".into(),
                        left: "changed".into(),
                        right: "changed".into(),
                        left_origin: String::new(),
                        right_origin: String::new(),
                        kind: ConflictKind::Secret,
                        keep_both: false,
                    });
                    out.push(left_item.clone());
                }
            }
            (Some(_), None, None) => {}
            _ => {}
        }
    }
    (out, conflicts)
}

pub fn apply_secret_resolutions(
    merged: Vec<SecretRecord>,
    left: &[SecretRecord],
    right: &[SecretRecord],
    conflicts: &[MergeConflict],
    choices: &[(String, ConflictChoice)],
) -> Vec<SecretRecord> {
    let mut out = merged;
    for conflict in conflicts
        .iter()
        .filter(|item| item.kind == ConflictKind::Secret)
    {
        let Some((_, choice)) = choices.iter().find(|(id, _)| id == &conflict.id) else {
            continue;
        };
        let source = if *choice == ConflictChoice::Right {
            right
        } else {
            left
        };
        if let Some(record) = source.iter().find(|item| item.id == conflict.object_id) {
            if let Some(existing) = out.iter_mut().find(|item| item.id == record.id) {
                *existing = record.clone();
            } else {
                out.push(record.clone());
            }
        } else {
            out.retain(|item| item.id != conflict.object_id);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn catalog_with(name: &str) -> Catalog {
        let mut catalog = Catalog::default();
        catalog
            .create_network(NetworkDraft {
                name: name.into(),
                ..Default::default()
            })
            .unwrap();
        catalog
    }

    #[test]
    fn independent_additions_merge_without_conflict() {
        let base = Catalog::default();
        let left = catalog_with("Office");
        let right = catalog_with("Lab");
        let merged = three_way(&base, &left, &right);
        assert!(merged.conflicts.is_empty());
        assert_eq!(merged.catalog.networks().count(), 2);
    }

    #[test]
    fn same_field_changed_differently_is_a_conflict() {
        let mut base = Catalog::default();
        let id = base
            .create_network(NetworkDraft {
                name: "Office".into(),
                ..Default::default()
            })
            .unwrap();
        let mut left = base.clone();
        let mut right = base.clone();
        let mut left_data = left.network(id).unwrap().data().clone();
        left_data.name = "Left".into();
        left.update_network(id, left_data).unwrap();
        let mut right_data = right.network(id).unwrap().data().clone();
        right_data.name = "Right".into();
        right.update_network(id, right_data).unwrap();
        let merged = three_way(&base, &left, &right);
        assert_eq!(merged.conflicts.len(), 1);
        assert_eq!(merged.conflicts[0].field, "name");
        let resolved = apply_resolutions_checked(
            merged.catalog,
            &left,
            &right,
            &merged.conflicts,
            &[(merged.conflicts[0].id.clone(), ConflictChoice::Right)],
        )
        .unwrap();
        assert_eq!(resolved.network(id).unwrap().data().name, "Right");
    }

    #[test]
    fn independent_fields_of_one_object_merge() {
        let mut base = Catalog::default();
        let id = base
            .create_network(NetworkDraft {
                name: "Office".into(),
                ..Default::default()
            })
            .unwrap();
        let mut left = base.clone();
        let mut right = base.clone();
        let mut left_data = left.network(id).unwrap().data().clone();
        left_data.description = "Left note".into();
        left.update_network(id, left_data).unwrap();
        let mut right_data = right.network(id).unwrap().data().clone();
        right_data.subnets = vec![Cidr::parse("192.0.2.0/24").unwrap()];
        right.update_network(id, right_data).unwrap();
        let merged = three_way(&base, &left, &right);
        assert!(merged.conflicts.is_empty());
        let data = merged.catalog.network(id).unwrap().data();
        assert_eq!(data.description, "Left note");
        assert_eq!(data.subnets.len(), 1);
    }

    #[test]
    fn independent_address_additions_merge_by_uuid() {
        let mut base = Catalog::default();
        let network = base
            .create_network(NetworkDraft {
                name: "Office".into(),
                ..Default::default()
            })
            .unwrap();
        let computer = base
            .create_computer(ComputerDraft::new("Room", network))
            .unwrap();
        let mut left = base.clone();
        let mut right = base.clone();
        let mut left_data = left.computer(computer).unwrap().data().clone();
        left_data.addresses.push(Address::new(
            Host::parse("192.0.2.10").unwrap(),
            AddressPurpose::Preferred,
        ));
        left.update_computer(computer, left_data).unwrap();
        let mut right_data = right.computer(computer).unwrap().data().clone();
        right_data.addresses.push(Address::new(
            Host::parse("192.0.2.11").unwrap(),
            AddressPurpose::Local,
        ));
        right.update_computer(computer, right_data).unwrap();
        let merged = three_way(&base, &left, &right);
        assert!(merged.conflicts.is_empty());
        assert_eq!(
            merged
                .catalog
                .computer(computer)
                .unwrap()
                .data()
                .addresses
                .len(),
            2
        );
    }

    #[test]
    fn delete_change_keeps_the_changed_computer() {
        let mut base = Catalog::default();
        let network = base
            .create_network(NetworkDraft {
                name: "Office".into(),
                ..Default::default()
            })
            .unwrap();
        let computer = base
            .create_computer(ComputerDraft::new("Room", network))
            .unwrap();
        let mut left = base.clone();
        let mut data = left.computer(computer).unwrap().data().clone();
        data.notes = "changed".into();
        left.update_computer(computer, data).unwrap();
        let mut right = base.clone();
        right.delete_computer(computer).unwrap();
        let merged = three_way(&base, &left, &right);
        assert_eq!(merged.conflicts.len(), 1);
        assert_eq!(merged.conflicts[0].kind, ConflictKind::Delete);
        assert!(merged.catalog.computer(computer).is_ok());
    }

    #[test]
    fn secret_conflict_does_not_include_password_text() {
        let left = vec![SecretRecord {
            id: "a".into(),
            kind: "account".into(),
            username: "alex".into(),
            domain: String::new(),
            secret: "one".into(),
        }];
        let right = vec![SecretRecord {
            id: "a".into(),
            kind: "account".into(),
            username: "alex".into(),
            domain: String::new(),
            secret: "two".into(),
        }];
        let (_, conflicts) = merge_secrets(&[], &left, &right);
        assert_eq!(conflicts.len(), 1);
        assert!(!conflicts[0].left.contains("one"));
        assert!(!conflicts[0].right.contains("two"));
        let resolved = apply_secret_resolutions(
            left.clone(),
            &left,
            &right,
            &conflicts,
            &[(conflicts[0].id.clone(), ConflictChoice::Right)],
        );
        assert_eq!(resolved[0].secret, "two");
        assert_eq!(resolved[0].id, "a");
    }

    #[test]
    fn several_field_conflicts_are_reported_together() {
        let mut base = Catalog::default();
        let id = base
            .create_network(NetworkDraft {
                name: "Office".into(),
                ..Default::default()
            })
            .unwrap();
        let mut left = base.clone();
        let mut right = base.clone();
        let mut left_data = left.network(id).unwrap().data().clone();
        left_data.name = "Left".into();
        left_data.description = "Left note".into();
        left.update_network(id, left_data).unwrap();
        let mut right_data = right.network(id).unwrap().data().clone();
        right_data.name = "Right".into();
        right_data.description = "Right note".into();
        right.update_network(id, right_data).unwrap();
        let merged = three_way(&base, &left, &right);
        assert_eq!(merged.conflicts.len(), 2);
        assert!(merged.conflicts.iter().any(|item| item.field == "name"));
        assert!(
            merged
                .conflicts
                .iter()
                .any(|item| item.field == "description")
        );
    }

    #[test]
    fn missing_common_ancestor_is_detected() {
        let left = RevisionRef {
            revision_id: Uuid::from_u128(1),
            parent_ids: vec![],
            origin_id: Uuid::from_u128(10),
        };
        let right = RevisionRef {
            revision_id: Uuid::from_u128(2),
            parent_ids: vec![],
            origin_id: Uuid::from_u128(11),
        };
        assert!(common_ancestor(&left, &right, &[left.clone(), right.clone()]).is_none());
    }

    fn rev(id: u128, parents: &[u128]) -> RevisionRef {
        RevisionRef {
            revision_id: Uuid::from_u128(id),
            parent_ids: parents.iter().copied().map(Uuid::from_u128).collect(),
            origin_id: Uuid::from_u128(id + 100),
        }
    }

    #[test]
    fn closest_common_ancestor_beats_redundant_older_parent() {
        let old = rev(1, &[]);
        let near = rev(2, &[1]);
        let left = rev(3, &[2, 1]);
        let right = rev(4, &[2]);
        let ancestor = common_ancestor(&left, &right, &[old, near, left.clone(), right.clone()]);
        assert_eq!(ancestor, Some(Uuid::from_u128(2)));
        let swapped = common_ancestor(
            &right,
            &left,
            &[left.clone(), right.clone(), rev(2, &[1]), rev(1, &[])],
        );
        assert_eq!(swapped, Some(Uuid::from_u128(2)));
    }

    #[test]
    fn delete_network_vs_edited_child_keeps_child_and_parent() {
        let mut base = Catalog::default();
        let network = base
            .create_network(NetworkDraft {
                name: "Office".into(),
                ..Default::default()
            })
            .unwrap();
        let computer = base
            .create_computer(ComputerDraft::new("Room", network))
            .unwrap();
        let mut left = base.clone();
        left.delete_network(network, DeleteNetwork::Cascade)
            .unwrap();
        let mut right = base.clone();
        let mut data = right.computer(computer).unwrap().data().clone();
        data.notes = "changed-child".into();
        right.update_computer(computer, data).unwrap();
        let merged = three_way(&base, &left, &right);
        assert!(
            merged
                .conflicts
                .iter()
                .any(|item| item.kind == ConflictKind::Delete)
        );
        assert!(merged.catalog.computer(computer).is_ok());
        assert!(merged.catalog.network(network).is_ok());
        assert_eq!(
            merged.catalog.computer(computer).unwrap().data().notes,
            "changed-child"
        );
    }

    #[test]
    fn accept_delete_removes_network_not_unrelated_uuid_parse() {
        let mut base = Catalog::default();
        let network = base
            .create_network(NetworkDraft {
                name: "Office".into(),
                ..Default::default()
            })
            .unwrap();
        let mut left = base.clone();
        left.delete_network(network, DeleteNetwork::Restrict)
            .unwrap();
        let mut right = base.clone();
        let mut data = right.network(network).unwrap().data().clone();
        data.description = "kept".into();
        right.update_network(network, data).unwrap();
        let merged = three_way(&base, &left, &right);
        let conflict = merged
            .conflicts
            .iter()
            .find(|item| item.kind == ConflictKind::Delete)
            .unwrap();
        assert_eq!(conflict.kind, ConflictKind::Delete);
        assert_eq!(conflict.object_id, network.to_string());
        let resolved = apply_resolutions_checked(
            merged.catalog,
            &left,
            &right,
            &merged.conflicts,
            &[(conflict.id.clone(), ConflictChoice::AcceptDelete)],
        )
        .unwrap();
        assert!(resolved.network(network).is_err());
    }

    #[test]
    fn rdp_field_choices_are_independent_of_order() {
        let mut base = Catalog::default();
        let network = base
            .create_network(NetworkDraft {
                name: "Office".into(),
                ..Default::default()
            })
            .unwrap();
        let computer = base
            .create_computer(ComputerDraft::new("Room", network))
            .unwrap();
        let first_address = Address::new(
            Host::parse("192.0.2.10").unwrap(),
            AddressPurpose::Preferred,
        );
        let second_address =
            Address::new(Host::parse("192.0.2.11").unwrap(), AddressPurpose::Local);
        let third_address = Address::new(Host::parse("192.0.2.12").unwrap(), AddressPurpose::Local);
        let first_id = first_address.id;
        let second_id = second_address.id;
        let third_id = third_address.id;
        let mut computer_data = base.computer(computer).unwrap().data().clone();
        computer_data.addresses.push(first_address);
        computer_data.addresses.push(second_address);
        computer_data.addresses.push(third_address);
        base.update_computer(computer, computer_data).unwrap();
        let profile = base
            .create_profile(ProfileDraft {
                name: "RDP".into(),
                computer,
                account: None,
                target: ProfileTarget::Rdp {
                    address: first_id,
                    port: Port::new(3389).unwrap(),
                    settings: RdpSettings::default(),
                },
            })
            .unwrap();
        let mut left = base.clone();
        let mut right = base.clone();
        let mut left_profile = left.profile(profile).unwrap().data().clone();
        let mut right_profile = right.profile(profile).unwrap().data().clone();
        if let ProfileTarget::Rdp {
            address,
            port,
            settings,
        } = &mut left_profile.target
        {
            *address = second_id;
            *port = Port::new(3390).unwrap();
            settings.clipboard = true;
            settings.smart_sizing = true;
            settings.display = DisplayMode::WindowedAuto {
                dynamic_resolution: false,
            };
        }
        if let ProfileTarget::Rdp {
            address,
            port,
            settings,
        } = &mut right_profile.target
        {
            *address = third_id;
            *port = Port::new(3391).unwrap();
            settings.clipboard = false;
            settings.printers = true;
            settings.audio = true;
            settings.display = DisplayMode::AllMonitors;
        }
        left.update_profile(profile, left_profile).unwrap();
        right.update_profile(profile, right_profile).unwrap();
        let merged = three_way(&base, &left, &right);
        assert!(merged.conflicts.iter().any(|item| item.field == "port"));
        assert!(merged.conflicts.iter().any(|item| item.field == "address"));
        assert!(merged.conflicts.iter().any(|item| item.field == "display"));
        let mut audio_conflict = merged.conflicts[0].clone();
        audio_conflict.id = format!("{}:audio:Field", profile);
        audio_conflict.object = "profile".into();
        audio_conflict.object_id = profile.to_string();
        audio_conflict.field = "audio".into();
        audio_conflict.kind = ConflictKind::Field;
        let mut choices: Vec<_> = merged
            .conflicts
            .iter()
            .map(|item| {
                let choice = if item.field == "address" || item.field == "display" {
                    ConflictChoice::Right
                } else {
                    ConflictChoice::Left
                };
                (item.id.clone(), choice)
            })
            .collect();
        choices.push((audio_conflict.id.clone(), ConflictChoice::Right));
        let mut conflicts = merged.conflicts.clone();
        conflicts.push(audio_conflict);
        let first =
            apply_resolutions_checked(merged.catalog.clone(), &left, &right, &conflicts, &choices)
                .unwrap();
        choices.reverse();
        let second =
            apply_resolutions_checked(merged.catalog, &left, &right, &conflicts, &choices).unwrap();
        assert_eq!(first, second);
        match &first.profile(profile).unwrap().data().target {
            ProfileTarget::Rdp {
                address,
                port,
                settings,
            } => {
                assert_eq!(*address, third_id);
                assert_eq!(port.get(), 3390);
                assert!(settings.audio);
                assert!(settings.smart_sizing);
                assert_eq!(settings.display, DisplayMode::AllMonitors);
            }
            _ => panic!("expected rdp"),
        }
    }

    #[test]
    fn secret_delete_choice_removes_record() {
        let record = |secret: &str| SecretRecord {
            id: Uuid::from_u128(99).to_string(),
            kind: "account".into(),
            username: "synthetic".into(),
            domain: String::new(),
            secret: secret.into(),
        };
        let base = vec![record("synthetic-base")];
        let right = vec![record("synthetic-change")];
        let (merged, conflicts) = merge_secrets(&base, &[], &right);
        assert_eq!(conflicts.len(), 1);
        let out = apply_secret_resolutions(
            merged,
            &[],
            &right,
            &conflicts,
            &[(conflicts[0].id.clone(), ConflictChoice::Left)],
        );
        assert!(
            out.is_empty(),
            "choosing the deleted side must remove the secret record"
        );
    }
}
