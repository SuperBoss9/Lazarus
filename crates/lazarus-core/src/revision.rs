//! Causal revision selection for independently written origin files.
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevisionRef {
    pub revision_id: Uuid,
    pub parent_ids: Vec<Uuid>,
    pub origin_id: Uuid,
}

/// Revisions that are not ancestors of another known revision.
/// Selection uses parent links, not timestamps or file modification times.
pub fn undominated_revisions(revisions: &[RevisionRef]) -> Vec<Uuid> {
    undominated_among(revisions, revisions)
}

/// Heads among `candidates`, using `universe` (including history) for ancestry.
pub fn undominated_among(candidates: &[RevisionRef], universe: &[RevisionRef]) -> Vec<Uuid> {
    let mut heads = Vec::new();
    for candidate in candidates {
        let dominated = candidates.iter().any(|other| {
            other.revision_id != candidate.revision_id
                && is_ancestor(candidate.revision_id, other, universe)
        });
        if !dominated && !heads.contains(&candidate.revision_id) {
            heads.push(candidate.revision_id);
        }
    }
    heads
}

pub fn is_ancestor(ancestor: Uuid, descendant: &RevisionRef, revisions: &[RevisionRef]) -> bool {
    let mut stack = descendant.parent_ids.clone();
    let mut seen = Vec::new();
    while let Some(current) = stack.pop() {
        if current == ancestor {
            return true;
        }
        if seen.contains(&current) {
            continue;
        }
        seen.push(current);
        if let Some(parent) = revisions.iter().find(|item| item.revision_id == current) {
            stack.extend(parent.parent_ids.iter().copied());
        }
    }
    false
}

pub fn ignored_sync_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".tmp")
        || lower.ends_with(".bak")
        || lower.ends_with(".corrupt")
        || lower.ends_with(".migrated")
        || lower.contains(".sync-conflict-")
        || lower.contains(".conflict")
        || lower.starts_with("local")
        || lower == "local.json"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rev(id: u128, parents: &[u128], origin: u128) -> RevisionRef {
        RevisionRef {
            revision_id: Uuid::from_u128(id),
            parent_ids: parents.iter().copied().map(Uuid::from_u128).collect(),
            origin_id: Uuid::from_u128(origin),
        }
    }

    #[test]
    fn linear_history_selects_descendant_not_backup_or_clock() {
        let revisions = [rev(1, &[], 10), rev(2, &[1], 11), rev(3, &[2], 10)];
        assert_eq!(undominated_revisions(&revisions), vec![Uuid::from_u128(3)]);
    }

    #[test]
    fn independent_origins_are_a_conflict() {
        let revisions = [rev(1, &[], 10), rev(2, &[], 11)];
        let heads = undominated_revisions(&revisions);
        assert_eq!(heads.len(), 2);
        assert!(heads.contains(&Uuid::from_u128(1)));
        assert!(heads.contains(&Uuid::from_u128(2)));
    }

    #[test]
    fn history_links_prevent_false_heads_after_two_saves() {
        let origin_b = rev(2, &[1], 11);
        let merge = rev(3, &[2], 10);
        let save1 = rev(4, &[3], 10);
        let save2 = rev(5, &[4], 10);
        let files = [origin_b.clone(), save2.clone()];
        assert_eq!(undominated_revisions(&files).len(), 2);
        let universe = [rev(1, &[], 10), origin_b, merge, save1, save2];
        let heads = undominated_among(&files, &universe);
        assert_eq!(heads, vec![Uuid::from_u128(5)]);
    }

    #[test]
    fn ignored_names_cover_temp_backup_corrupt_and_syncthing_conflict() {
        assert!(ignored_sync_name("Lazarus-HP.json.tmp"));
        assert!(ignored_sync_name("Lazarus-HP.json.bak"));
        assert!(ignored_sync_name("Lazarus-HP.json.corrupt"));
        assert!(ignored_sync_name(
            "Lazarus-HP.sync-conflict-20261223-120000-ABCDEFG.json"
        ));
        assert!(ignored_sync_name("local.json"));
        assert!(!ignored_sync_name("Lazarus-HP-New-a1b2c3d4.json"));
        assert!(!ignored_sync_name("config.json"));
    }
}
