//! Live Self-Consistent World Model: Source-Change Ripple Engine & World Health Telemetry.
//!
//! When reality changes (a commit lands at `repo:path@new_commit` superseding `repo:path@old_commit`,
//! an ADR policy updates, or a benchmark eval shifts), `supersede_source_and_ripple`:
//! 1. Registers the new immutable `SourceArtifact` + updates transactional BM25 + records `idx/src_repl/`.
//! 2. Locates EVERY assertion grounded in `old_ref` via the reverse source index `idx/src/<src>\0<aid>`.
//! 3. Re-verifies each assertion's verbatim quote byte-for-byte against `new_body`:
//!    - Intact quotes are reported as `still_backed`.
//!    - Broken quotes are marked `premise_tainted`, causally rippled across ALL downstream
//!      `idx/dep/*` conclusions with hop depth, and checked against standing `WatchSpec` triggers!

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::engine::causal::evaluate_watches;
use crate::engine::commit::{load_source, CommitError};
use crate::engine::crystallize::index_document_tokens;
use crate::engine::merge::put_assertion_with_indexes;
use crate::engine::resolver::{load_all_assertions, load_assertion, load_key_specs, QueryContext};
use crate::hash::ContentHash;
use crate::json::Json;
use crate::model::{
    add_days_ymd, Confidentiality, GapEvent, Role, SourceArtifact, SourceRef, SourceType, Status,
    WatchEvent,
};
use crate::storage::{CasStore, ProllyTree};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CascadedStaleNode {
    pub assertion_id: String,
    pub entity: String,
    pub attribute: String,
    pub hop: usize,
    pub root_cause_id: String,
    pub reason: String,
}

impl CascadedStaleNode {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("assertion_id", Json::str(&self.assertion_id)),
            ("attribute", Json::str(&self.attribute)),
            ("entity", Json::str(&self.entity)),
            ("hop", Json::Int(self.hop as i64)),
            ("reason", Json::str(&self.reason)),
            ("root_cause_id", Json::str(&self.root_cause_id)),
        ])
    }
}

#[derive(Clone, Debug)]
pub struct WorldRippleReport {
    pub old_source_id: String,
    pub new_source_id: String,
    pub new_content_hash: ContentHash,
    pub still_backed: Vec<String>,
    pub directly_invalidated: Vec<String>,
    pub cascaded_stale: Vec<CascadedStaleNode>,
    pub watch_events: Vec<WatchEvent>,
}

impl WorldRippleReport {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            (
                "cascaded_stale",
                Json::Array(self.cascaded_stale.iter().map(|c| c.to_json()).collect()),
            ),
            (
                "directly_invalidated",
                Json::Array(self.directly_invalidated.iter().map(Json::str).collect()),
            ),
            ("new_content_hash", Json::str(self.new_content_hash.to_hex())),
            ("new_source_id", Json::str(&self.new_source_id)),
            ("old_source_id", Json::str(&self.old_source_id)),
            (
                "still_backed",
                Json::Array(self.still_backed.iter().map(Json::str).collect()),
            ),
            (
                "watch_events",
                Json::Array(self.watch_events.iter().map(|w| w.to_json()).collect()),
            ),
        ])
    }
}

#[derive(Clone, Debug)]
pub struct WorldHealthReport {
    pub active_in_effect: usize,
    pub pending_proposals: usize,
    pub disputed_assertions: Vec<String>,
    pub premise_tainted_assertions: Vec<String>,
    pub stale_recheck_assertions: Vec<String>,
    pub replaced_assertions: usize,
    pub rejected_assertions: usize,
    pub open_gaps: usize,
}

impl WorldHealthReport {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("active_in_effect", Json::Int(self.active_in_effect as i64)),
            (
                "disputed_assertions",
                Json::Array(self.disputed_assertions.iter().map(Json::str).collect()),
            ),
            ("open_gaps", Json::Int(self.open_gaps as i64)),
            ("pending_proposals", Json::Int(self.pending_proposals as i64)),
            (
                "premise_tainted_assertions",
                Json::Array(
                    self.premise_tainted_assertions
                        .iter()
                        .map(Json::str)
                        .collect(),
                ),
            ),
            ("rejected_assertions", Json::Int(self.rejected_assertions as i64)),
            ("replaced_assertions", Json::Int(self.replaced_assertions as i64)),
            (
                "stale_recheck_assertions",
                Json::Array(
                    self.stale_recheck_assertions
                        .iter()
                        .map(Json::str)
                        .collect(),
                ),
            ),
        ])
    }
}

/// Compute all Prolly edits needed to supersede `old_source_id` with `new_ref` + `new_body`
/// and ripple quote breakage + causal taint transitively across the world model!
pub fn plan_source_supersede_ripple(
    tree: &ProllyTree,
    cas: &CasStore,
    old_source_id: &str,
    new_ref: &SourceRef,
    new_name: &str,
    new_url: Option<&str>,
    new_source_type: Option<SourceType>,
    new_body: &[u8],
    confidentiality: Confidentiality,
    role: Role,
    author: &str,
) -> Result<(BTreeMap<Vec<u8>, Option<Vec<u8>>>, SourceArtifact, WorldRippleReport), CommitError> {
    if !matches!(role, Role::Reviewer | Role::Maintainer | Role::Owner | Role::System) {
        return Err(CommitError::RoleViolation {
            role,
            action: "supersede source".to_string(),
            detail: "Contributor cannot supersede canonical sources".to_string(),
        });
    }
    let _old_src = load_source(tree, old_source_id)
        .map_err(CommitError::Storage)?
        .ok_or_else(|| CommitError::NotFound(old_source_id.to_string()))?;

    let new_id = new_ref.as_canonical_id();
    let new_hash = if new_body.is_empty() {
        ContentHash::ZERO
    } else {
        cas.put(new_body).map_err(CommitError::Storage)?
    };
    if let Some(existing) = load_source(tree, &new_id).map_err(CommitError::Storage)? {
        if existing.content_hash != new_hash {
            return Err(CommitError::InvariantViolation(format!(
                "canonical SourceRef '{}' already bound to content {} (cannot overwrite with {})",
                new_id,
                existing.content_hash.short(),
                new_hash.short()
            )));
        }
    }

    let resolved_url = new_url
        .map(|u| u.to_string())
        .unwrap_or_else(|| new_ref.default_url());
    let new_src = SourceArtifact {
        id: new_id.clone(),
        name: new_name.to_string(),
        url: resolved_url.clone(),
        source_type: new_source_type.unwrap_or_else(|| new_ref.default_source_type()),
        creator: Some(author.to_string()),
        source_date: None,
        content_hash: new_hash,
        confidentiality,
        notes: Some(format!("supersedes {}", old_source_id)),
    };

    let mut edits: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
    edits.insert(
        format!("src/{}", new_id).into_bytes(),
        Some(new_src.to_json().to_compact_string().into_bytes()),
    );
    edits.insert(
        format!("idx/src_repl/{}\0{}", old_source_id, new_id).into_bytes(),
        Some(Vec::new()),
    );

    let new_text = std::str::from_utf8(new_body).unwrap_or("");
    let index_text = format!("{} {} {} {}", new_id, new_name, resolved_url, new_text);
    index_document_tokens(&mut edits, &format!("src:{}", new_id), &index_text);

    // 1. Find every assertion backed by `old_source_id` via `idx/src/` (+ fallback scan for legacy rows)
    let mut grounded_ids: BTreeSet<String> = BTreeSet::new();
    let src_idx_prefix = format!("idx/src/{}\0", old_source_id);
    for (k, _) in tree
        .scan_prefix(src_idx_prefix.as_bytes())
        .map_err(CommitError::Storage)?
    {
        if let Some(aid) = k.strip_prefix(src_idx_prefix.as_bytes()) {
            grounded_ids.insert(String::from_utf8_lossy(aid).to_string());
        }
    }
    if grounded_ids.is_empty() {
        for a in load_all_assertions(tree).map_err(CommitError::Storage)? {
            if a.source_ids.iter().any(|s| s == old_source_id) {
                grounded_ids.insert(a.id);
            }
        }
    }

    let key_specs = load_key_specs(tree).map_err(CommitError::Storage)?;
    let mut still_backed = Vec::new();
    let mut directly_invalidated = Vec::new();
    let mut touched_subjects: BTreeSet<(String, String)> = BTreeSet::new();

    for aid in grounded_ids {
        let Some(mut a) = load_assertion(tree, &aid).map_err(CommitError::Storage)? else {
            continue;
        };
        if !matches!(a.status, Status::InEffect | Status::Proposed) {
            continue;
        }
        let quote_still_valid = match a.grounding.quote_text() {
            Some(q) if !q.is_empty() => {
                !new_text.is_empty()
                    && (new_text.contains(q)
                        || collapse_ws(new_text).contains(&collapse_ws(q)))
            }
            _ => false, // Unquoted/axiomatic claim referencing superseded source is treated as needing re-verification
        };
        if quote_still_valid {
            // Re-anchor intact assertion onto `new_id` in the live snapshot so subsequent
            // multi-commit supersessions (c1 -> c2 -> c3) continue tracking its quote!
            // Historical commits retain the original `old_source_id` untouched for audits.
            let mut updated = false;
            for sid in &mut a.source_ids {
                if sid == old_source_id {
                    *sid = new_id.clone();
                    updated = true;
                }
            }
            if updated {
                a.source_ids.sort();
                a.source_ids.dedup();
                edits.insert(format!("idx/src/{}\0{}", old_source_id, a.id).into_bytes(), None);
                put_assertion_with_indexes(&mut edits, &a, &key_specs);
            }
            still_backed.push(a.id.clone());
        } else {
            let reason = format!(
                "source {} superseded by {}: backing quote no longer verbatim",
                old_source_id, new_id
            );
            a.premise_tainted = Some(reason);
            touched_subjects.insert((a.entity.clone(), a.attribute.clone()));
            put_assertion_with_indexes(&mut edits, &a, &key_specs);
            directly_invalidated.push(a.id);
        }
    }

    // 2. Transitive causal ripple across `idx/dep/*` from every directly invalidated assertion!
    let mut cascaded_stale: Vec<CascadedStaleNode> = Vec::new();
    let mut seen_tainted: BTreeSet<String> = directly_invalidated.iter().cloned().collect();
    let mut q: VecDeque<(String, usize, String)> = VecDeque::new();
    for root_id in &directly_invalidated {
        q.push_back((root_id.clone(), 0, root_id.clone()));
    }

    while let Some((cur_id, hop, root_cause)) = q.pop_front() {
        let dep_prefix = format!("idx/dep/{}\0", cur_id);
        for (k, _) in tree
            .scan_prefix(dep_prefix.as_bytes())
            .map_err(CommitError::Storage)?
        {
            if let Some(child_b) = k.strip_prefix(dep_prefix.as_bytes()) {
                let child_id = String::from_utf8_lossy(child_b).to_string();
                if seen_tainted.insert(child_id.clone()) {
                    if let Some(mut child) =
                        load_assertion(tree, &child_id).map_err(CommitError::Storage)?
                    {
                        let reason = format!(
                            "upstream {} invalidated by {} -> {}",
                            root_cause, old_source_id, new_id
                        );
                        child.premise_tainted = Some(reason.clone());
                        touched_subjects.insert((child.entity.clone(), child.attribute.clone()));
                        put_assertion_with_indexes(&mut edits, &child, &key_specs);
                        cascaded_stale.push(CascadedStaleNode {
                            assertion_id: child.id.clone(),
                            entity: child.entity,
                            attribute: child.attribute,
                            hop: hop + 1,
                            root_cause_id: root_cause.clone(),
                            reason,
                        });
                        q.push_back((child_id, hop + 1, root_cause.clone()));
                    }
                }
            }
        }
    }

    // 3. Evaluate standing reactive WatchSpecs on affected (entity, attribute) pairs!
    let intermediate_tree = tree.apply_batch(&edits).map_err(CommitError::Storage)?;
    let mut watch_events = Vec::new();
    for (ent, attr) in touched_subjects {
        let mut w_edits = BTreeMap::new();
        let evs = evaluate_watches(
            &intermediate_tree,
            &ent,
            &attr,
            &new_id,
            &QueryContext::default(),
            &mut w_edits,
        )
        .map_err(CommitError::Storage)?;
        watch_events.extend(evs);
        edits.extend(w_edits);
    }

    Ok((
        edits,
        new_src,
        WorldRippleReport {
            old_source_id: old_source_id.to_string(),
            new_source_id: new_id,
            new_content_hash: new_hash,
            still_backed,
            directly_invalidated,
            cascaded_stale,
            watch_events,
        },
    ))
}

/// Compute an instant World Health summary across all assertions & open gaps on a branch snapshot.
pub fn compute_world_health(tree: &ProllyTree, today: &str) -> Result<WorldHealthReport, String> {
    let assertions = load_all_assertions(tree)?;
    let mut active_in_effect = 0usize;
    let mut pending_proposals = 0usize;
    let mut disputed_assertions = Vec::new();
    let mut premise_tainted_assertions = Vec::new();
    let mut stale_recheck_assertions = Vec::new();
    let mut replaced_assertions = 0usize;
    let mut rejected_assertions = 0usize;

    for a in assertions {
        match a.status {
            Status::InEffect => {
                active_in_effect += 1;
                if !a.conflicts_with.is_empty() {
                    disputed_assertions.push(a.id.clone());
                }
                if a.premise_tainted.is_some() {
                    premise_tainted_assertions.push(a.id.clone());
                }
                if let Some(ref ver_date) = a.clocks.verified_date {
                    // Default staleness window: 90 days since last verified_date
                    if let Some(due) = add_days_ymd(ver_date, 90) {
                        if today > due.as_str() {
                            stale_recheck_assertions.push(a.id.clone());
                        }
                    }
                }
            }
            Status::Proposed => pending_proposals += 1,
            Status::Replaced => replaced_assertions += 1,
            Status::Rejected => rejected_assertions += 1,
        }
    }

    let mut open_gaps = 0usize;
    for (_, raw) in tree.scan_prefix(b"gap/")? {
        if let Ok(s) = std::str::from_utf8(&raw) {
            if let Ok(j) = Json::parse(s) {
                if GapEvent::from_json(&j).is_ok() {
                    open_gaps += 1;
                }
            }
        }
    }

    Ok(WorldHealthReport {
        active_in_effect,
        pending_proposals,
        disputed_assertions,
        premise_tainted_assertions,
        stale_recheck_assertions,
        replaced_assertions,
        rejected_assertions,
        open_gaps,
    })
}

fn collapse_ws(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_ws = false;
    for ch in s.chars() {
        if ch.is_whitespace() {
            if !prev_ws && !out.is_empty() {
                out.push(' ');
            }
            prev_ws = true;
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}
