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
use crate::engine::commit::{load_source, quote_matches_source, CommitError};
use crate::engine::crystallize::index_document_tokens;
use crate::engine::merge::put_assertion_with_indexes;
use crate::engine::resolver::{load_all_assertions, load_assertion, load_key_specs, QueryContext};
use crate::hash::ContentHash;
use crate::json::Json;
use crate::model::{
    add_days_ymd, AgreementState, ClauseAnchor, Confidentiality, EvidenceLevel, EvidenceType,
    FreshnessState, GapEvent, LifecycleState, RecheckPending, RecheckVerdict, Role,
    SourceArtifact, SourceRef, SourceType, Status, TriState, WatchEvent,
};
use crate::storage::repo::now_ms;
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NeedsRecheckItem {
    pub assertion_id: String,
    pub entity: String,
    pub attribute: String,
    pub old_clause: String,
    pub new_clause: String,
    pub minimal_diff: String,
    pub reason: String,
}

impl NeedsRecheckItem {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("assertion_id", Json::str(&self.assertion_id)),
            ("attribute", Json::str(&self.attribute)),
            ("entity", Json::str(&self.entity)),
            ("minimal_diff", Json::str(&self.minimal_diff)),
            ("new_clause", Json::str(&self.new_clause)),
            ("old_clause", Json::str(&self.old_clause)),
            ("reason", Json::str(&self.reason)),
        ])
    }
}

#[derive(Clone, Debug)]
pub struct RecheckResolutionReport {
    pub assertion_id: String,
    pub verdict: RecheckVerdict,
    pub status: Status,
    pub reason: String,
    pub cleared_downstream: Vec<String>,
    pub updated_downstream: Vec<String>,
}

impl RecheckResolutionReport {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("assertion_id", Json::str(&self.assertion_id)),
            (
                "cleared_downstream",
                Json::Array(self.cleared_downstream.iter().map(Json::str).collect()),
            ),
            ("reason", Json::str(&self.reason)),
            ("status", Json::str(self.status.as_str())),
            (
                "updated_downstream",
                Json::Array(self.updated_downstream.iter().map(Json::str).collect()),
            ),
            ("verdict", Json::str(self.verdict.as_str())),
        ])
    }
}

#[derive(Clone, Debug)]
pub struct WorldRippleReport {
    pub old_source_id: String,
    pub new_source_id: String,
    pub new_content_hash: ContentHash,
    pub still_backed: Vec<String>,
    pub needs_recheck: Vec<NeedsRecheckItem>,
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
            (
                "needs_recheck",
                Json::Array(self.needs_recheck.iter().map(|n| n.to_json()).collect()),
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
    pub needs_recheck_assertions: Vec<String>,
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
            (
                "needs_recheck_assertions",
                Json::Array(
                    self.needs_recheck_assertions
                        .iter()
                        .map(Json::str)
                        .collect(),
                ),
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
    let old_src = load_source(tree, old_source_id)
        .map_err(CommitError::Storage)?
        .ok_or_else(|| CommitError::NotFound(old_source_id.to_string()))?;

    // Optional fallback text from old CAS blob for legacy assertions committed without `clause_anchor`.
    let old_text_owned: Option<String> = if !old_src.content_hash.is_zero() && cas.has(&old_src.content_hash) {
        cas.get(&old_src.content_hash)
            .ok()
            .filter(|b| !b.starts_with(b"WDB_ENV1:"))
            .and_then(|b| String::from_utf8(b).ok())
    } else {
        None
    };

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
        source_trust: old_src.source_trust,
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
    let mut needs_recheck = Vec::new();
    let mut directly_invalidated = Vec::new();
    let mut touched_subjects: BTreeSet<(String, String)> = BTreeSet::new();
    let mut ripple_seeds: Vec<(String, String)> = Vec::new(); // (root_id, cause_summary)

    for aid in grounded_ids {
        let Some(mut a) = load_assertion(tree, &aid).map_err(CommitError::Storage)? else {
            continue;
        };
        if !matches!(a.status, Status::InEffect | Status::Proposed) {
            continue;
        }
        // `declared` human invariants are immune to automated source supersession drift.
        if a.effective_evidence_type() == EvidenceType::Declared
            || a.evidence_level == Some(EvidenceLevel::Declared)
        {
            still_backed.push(a.id.clone());
            continue;
        }
        let quote_opt = a.grounding.quote_text().filter(|q| !q.is_empty());
        let quote_present = match quote_opt {
            Some(q) => {
                !new_text.is_empty()
                    && (new_text.contains(q)
                        || collapse_ws(new_text).contains(&collapse_ws(q))
                        || normalize_clause_for_hash(new_text)
                            .contains(&normalize_clause_for_hash(q))
                        || (q.contains("...") && quote_matches_source(q, new_text)))
            }
            None => false, // Unquoted/axiomatic claim referencing superseded source is treated as needing re-verification
        };
        if quote_present {
            let quote = quote_opt.unwrap();
            let old_clause_pair: Option<(String, ContentHash)> = a
                .clause_anchor
                .as_ref()
                .map(|ca| (ca.clause_text.clone(), ca.clause_hash))
                .or_else(|| {
                    old_text_owned
                        .as_deref()
                        .and_then(|ot| extract_governing_clause(ot, quote, None))
                });
            let new_clause_pair = extract_governing_clause(
                new_text,
                quote,
                old_clause_pair.as_ref().map(|(c, _)| c.as_str()),
            );

            let clause_changed = match (&old_clause_pair, &new_clause_pair) {
                (Some((old_c, _)), Some((new_c, _))) => {
                    normalize_clause_for_hash(old_c) != normalize_clause_for_hash(new_c)
                }
                _ => false,
            };

            // Re-anchor active source link onto `new_id` in the live snapshot so subsequent
            // multi-commit supersessions (c1 -> c2 -> c3) keep tracking this assertion!
            let mut updated_src = false;
            for sid in &mut a.source_ids {
                if sid == old_source_id {
                    *sid = new_id.clone();
                    updated_src = true;
                }
            }
            if updated_src {
                a.source_ids.sort();
                a.source_ids.dedup();
                edits.insert(format!("idx/src/{}\0{}", old_source_id, a.id).into_bytes(), None);
            }

            if clause_changed {
                let (old_c, _) = old_clause_pair.unwrap();
                let (new_c, _) = new_clause_pair.unwrap();
                let minimal_diff = compute_minimal_clause_diff(&old_c, &new_c);
                let reason = format!(
                    "governing clause changed in {} -> {} (diff: {})",
                    old_source_id, new_id, minimal_diff
                );
                a.needs_recheck = Some(RecheckPending {
                    old_source_id: old_source_id.to_string(),
                    new_source_id: new_id.clone(),
                    old_clause: old_c.clone(),
                    new_clause: new_c.clone(),
                    minimal_diff: minimal_diff.clone(),
                    reason: reason.clone(),
                });
                a.freshness = Some(FreshnessState::Stale);
                touched_subjects.insert((a.entity.clone(), a.attribute.clone()));
                put_assertion_with_indexes(&mut edits, &a, &key_specs);
                ripple_seeds.push((
                    a.id.clone(),
                    format!(
                        "upstream {} needs_recheck after {} -> {} (diff: {})",
                        a.id, old_source_id, new_id, minimal_diff
                    ),
                ));
                needs_recheck.push(NeedsRecheckItem {
                    assertion_id: a.id,
                    entity: a.entity,
                    attribute: a.attribute,
                    old_clause: old_c,
                    new_clause: new_c,
                    minimal_diff,
                    reason,
                });
            } else {
                if let Some((new_c, new_h)) = new_clause_pair {
                    a.clause_anchor = Some(ClauseAnchor {
                        source_id: new_id.clone(),
                        clause_text: new_c,
                        clause_hash: new_h,
                    });
                }
                if a.needs_recheck.take().is_some() {
                    edits.insert(format!("idx/recheck/{}", a.id).into_bytes(), None);
                }
                if a.status == Status::InEffect {
                    a.freshness = Some(FreshnessState::Current);
                    a.evidence_level.get_or_insert(EvidenceLevel::Verified);
                    a.last_verified_ms = Some(now_ms());
                }
                if updated_src || a.clause_anchor.is_some() {
                    put_assertion_with_indexes(&mut edits, &a, &key_specs);
                }
                still_backed.push(a.id.clone());
            }
        } else {
            let reason = format!(
                "source {} superseded by {}: backing quote no longer verbatim",
                old_source_id, new_id
            );
            a.premise_tainted = Some(reason);
            a.freshness = Some(FreshnessState::Stale);
            if a.needs_recheck.take().is_some() {
                edits.insert(format!("idx/recheck/{}", a.id).into_bytes(), None);
            }
            touched_subjects.insert((a.entity.clone(), a.attribute.clone()));
            put_assertion_with_indexes(&mut edits, &a, &key_specs);
            ripple_seeds.push((
                a.id.clone(),
                format!("upstream {} invalidated by {} -> {}", a.id, old_source_id, new_id),
            ));
            directly_invalidated.push(a.id);
        }
    }

    // 2. Transitive causal ripple across `idx/dep/*` from every directly invalidated OR needs_recheck assertion!
    let mut cascaded_stale: Vec<CascadedStaleNode> = Vec::new();
    let mut seen_tainted: BTreeSet<String> = ripple_seeds.iter().map(|(id, _)| id.clone()).collect();
    let mut q: VecDeque<(String, usize, String, String)> = VecDeque::new();
    for (root_id, cause) in ripple_seeds {
        q.push_back((root_id.clone(), 0, root_id, cause));
    }

    while let Some((cur_id, hop, root_cause, cause_msg)) = q.pop_front() {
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
                        // Declared human invariants are never auto-invalidated by upstream drift.
                        if child.effective_evidence_type() == EvidenceType::Declared
                            || child.evidence_level == Some(EvidenceLevel::Declared)
                        {
                            continue;
                        }
                        child.premise_tainted = Some(cause_msg.clone());
                        child.freshness = Some(FreshnessState::Stale);
                        touched_subjects.insert((child.entity.clone(), child.attribute.clone()));
                        put_assertion_with_indexes(&mut edits, &child, &key_specs);
                        cascaded_stale.push(CascadedStaleNode {
                            assertion_id: child.id.clone(),
                            entity: child.entity,
                            attribute: child.attribute,
                            hop: hop + 1,
                            root_cause_id: root_cause.clone(),
                            reason: cause_msg.clone(),
                        });
                        q.push_back((child_id, hop + 1, root_cause.clone(), cause_msg.clone()));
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
            needs_recheck,
            directly_invalidated,
            cascaded_stale,
            watch_events,
        },
    ))
}

/// Resolve a `needs_recheck` assertion (`still_backed`, `refuted`, or `disputed`) with an
/// audit explanation, updating its clause anchor / status and cascading resolution cleanly to
/// downstream `idx/dep/*` dependents.
pub fn plan_resolve_recheck(
    tree: &ProllyTree,
    assertion_id: &str,
    verdict: RecheckVerdict,
    reason: &str,
    role: Role,
    reviewer: &str,
) -> Result<(BTreeMap<Vec<u8>, Option<Vec<u8>>>, RecheckResolutionReport), CommitError> {
    if !matches!(role, Role::Reviewer | Role::Maintainer | Role::Owner | Role::System) {
        return Err(CommitError::RoleViolation {
            role,
            action: "resolve recheck".to_string(),
            detail: "Contributor cannot resolve semantic rechecks (requires Reviewer/Maintainer/Owner)"
                .to_string(),
        });
    }
    let mut a = load_assertion(tree, assertion_id)
        .map_err(CommitError::Storage)?
        .ok_or_else(|| CommitError::NotFound(assertion_id.to_string()))?;
    let pending = a.needs_recheck.take().ok_or_else(|| {
        CommitError::InvariantViolation(format!(
            "assertion '{}' is not currently flagged needs_recheck",
            assertion_id
        ))
    })?;

    let key_specs = load_key_specs(tree).map_err(CommitError::Storage)?;
    let mut edits: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
    edits.insert(format!("idx/recheck/{}", a.id).into_bytes(), None);

    let res_note = format!("{} by {}: {}", verdict.as_str(), reviewer, reason);
    a.recheck_resolution = Some(res_note);

    let verified_now = now_ms();
    match verdict {
        RecheckVerdict::StillBacked => {
            a.premise_tainted = None;
            a.freshness = Some(FreshnessState::Current);
            if a.evidence_level != Some(EvidenceLevel::Declared) {
                a.evidence_level = Some(EvidenceLevel::Verified);
            }
            if a.agreement == Some(AgreementState::Disputed) {
                a.agreement = Some(AgreementState::Resolved);
            }
            a.last_verified_ms = Some(verified_now);
            if !pending.old_source_id.starts_with("glob:") {
                let new_hash = ContentHash::of(collapse_ws(&pending.new_clause).as_bytes());
                a.clause_anchor = Some(ClauseAnchor {
                    source_id: pending.new_source_id.clone(),
                    clause_text: pending.new_clause.clone(),
                    clause_hash: new_hash,
                });
                for sid in &mut a.source_ids {
                    if sid == &pending.old_source_id {
                        *sid = pending.new_source_id.clone();
                    }
                }
                a.source_ids.sort();
                a.source_ids.dedup();
                edits.insert(
                    format!("idx/src/{}\0{}", pending.old_source_id, a.id).into_bytes(),
                    None,
                );
            }
        }
        RecheckVerdict::Refuted => {
            a.status = Status::Rejected;
            a.lifecycle = Some(LifecycleState::Superseded);
            a.reject_reason = Some(reason.to_string());
            a.premise_tainted = Some(format!("refuted on recheck: {}", reason));
        }
        RecheckVerdict::Disputed => {
            a.agreement = Some(AgreementState::Disputed);
            a.hedged = TriState::AttestedTrue {
                by: reviewer.to_string(),
                at: "recheck".to_string(),
            };
            a.premise_tainted = Some(format!("disputed on recheck: {}", reason));
        }
    }
    put_assertion_with_indexes(&mut edits, &a, &key_specs);

    // Propagate resolution across downstream `idx/dep/*` dependents.
    let mut cleared_downstream = Vec::new();
    let mut updated_downstream = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    seen.insert(a.id.clone());
    let mut q: VecDeque<String> = VecDeque::new();
    q.push_back(a.id.clone());

    let recheck_prefix = format!("upstream {} needs_recheck", a.id);
    while let Some(cur_id) = q.pop_front() {
        let dep_prefix = format!("idx/dep/{}\0", cur_id);
        for (k, _) in tree
            .scan_prefix(dep_prefix.as_bytes())
            .map_err(CommitError::Storage)?
        {
            if let Some(child_b) = k.strip_prefix(dep_prefix.as_bytes()) {
                let child_id = String::from_utf8_lossy(child_b).to_string();
                if seen.insert(child_id.clone()) {
                    if let Some(mut child) =
                        load_assertion(tree, &child_id).map_err(CommitError::Storage)?
                    {
                        match verdict {
                            RecheckVerdict::StillBacked => {
                                if child
                                    .premise_tainted
                                    .as_deref()
                                    .map(|s| s.starts_with(&recheck_prefix))
                                    .unwrap_or(false)
                                {
                                    child.premise_tainted = None;
                                    child.freshness = Some(FreshnessState::Current);
                                    child.last_verified_ms = Some(verified_now);
                                    put_assertion_with_indexes(&mut edits, &child, &key_specs);
                                    cleared_downstream.push(child.id.clone());
                                }
                            }
                            RecheckVerdict::Refuted => {
                                if child.effective_evidence_type() != EvidenceType::Declared {
                                    child.premise_tainted = Some(format!(
                                        "upstream {} refuted on recheck: {}",
                                        a.id, reason
                                    ));
                                    child.freshness = Some(FreshnessState::Stale);
                                    put_assertion_with_indexes(&mut edits, &child, &key_specs);
                                    updated_downstream.push(child.id.clone());
                                }
                            }
                            RecheckVerdict::Disputed => {
                                if child.effective_evidence_type() != EvidenceType::Declared {
                                    child.premise_tainted = Some(format!(
                                        "upstream {} disputed on recheck: {}",
                                        a.id, reason
                                    ));
                                    child.freshness = Some(FreshnessState::Stale);
                                    put_assertion_with_indexes(&mut edits, &child, &key_specs);
                                    updated_downstream.push(child.id.clone());
                                }
                            }
                        }
                        q.push_back(child_id);
                    }
                }
            }
        }
    }

    Ok((
        edits,
        RecheckResolutionReport {
            assertion_id: a.id,
            verdict,
            status: a.status,
            reason: reason.to_string(),
            cleared_downstream,
            updated_downstream,
        },
    ))
}

/// Compute an instant World Health summary across all assertions & open gaps on a branch snapshot.
pub fn compute_world_health(tree: &ProllyTree, today: &str) -> Result<WorldHealthReport, String> {
    let assertions = load_all_assertions(tree)?;
    let mut active_in_effect = 0usize;
    let mut pending_proposals = 0usize;
    let mut disputed_assertions = Vec::new();
    let mut needs_recheck_assertions = Vec::new();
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
                if a.needs_recheck.is_some() {
                    needs_recheck_assertions.push(a.id.clone());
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
            Status::Proposed => {
                pending_proposals += 1;
                if a.needs_recheck.is_some() {
                    needs_recheck_assertions.push(a.id.clone());
                }
            }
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
        needs_recheck_assertions,
        premise_tainted_assertions,
        stale_recheck_assertions,
        replaced_assertions,
        rejected_assertions,
        open_gaps,
    })
}

/// Extract the bounded governing sentence/clause containing `quote` inside `source_text`,
/// returning `(clause_text, sha256(collapse_ws(clause_text)))`.
///
/// Boundaries respect newlines (`\n`) and sentence terminators (`.`, `!`, `?` followed by
/// whitespace or EOF, so decimals like `99.95` and filenames like `limits.toml` stay intact),
/// bounded to at most 256 bytes before/after the quote so huge source files never bloat assertions.
pub fn extract_governing_clause(
    source_text: &str,
    quote: &str,
    preferred_old_clause: Option<&str>,
) -> Option<(String, ContentHash)> {
    let q = quote.trim();
    if source_text.is_empty() || q.is_empty() {
        return None;
    }

    // Collect all byte spans where `quote` occurs in `source_text` (exact first, then whitespace-collapsed).
    let mut matches: Vec<(usize, usize)> = Vec::new();
    let mut search_from = 0usize;
    while let Some(rel) = source_text[search_from..].find(q) {
        let start = search_from + rel;
        let end = start + q.len();
        matches.push((start, end));
        search_from = end;
        if matches.len() >= 16 {
            break;
        }
    }
    if matches.is_empty() {
        if let Some(span) = find_ws_collapsed_span(source_text, q) {
            matches.push(span);
        }
    }
    if matches.is_empty() {
        if let Some(span) = find_norm_formatted_span(source_text, q) {
            matches.push(span);
        }
    }
    if matches.is_empty() {
        return None;
    }

    let mut candidates: Vec<(String, ContentHash)> = matches
        .into_iter()
        .map(|(s, e)| {
            let clause = expand_clause_span(source_text, s, e);
            let hash = ContentHash::of(normalize_clause_for_hash(&clause).as_bytes());
            (clause, hash)
        })
        .collect();

    if candidates.len() == 1 {
        return candidates.pop();
    }

    if let Some(old_c) = preferred_old_clause {
        let old_hash = ContentHash::of(normalize_clause_for_hash(old_c).as_bytes());
        if let Some(exact) = candidates.iter().find(|(_, h)| *h == old_hash) {
            return Some(exact.clone());
        }
        let old_tokens: BTreeSet<&str> = old_c.split_whitespace().collect();
        candidates.sort_by_key(|(c, _)| {
            let overlap = c.split_whitespace().filter(|t| old_tokens.contains(t)).count();
            std::cmp::Reverse(overlap)
        });
    }
    candidates.into_iter().next()
}

/// Compute a minimal, human- and LLM-readable word-level diff between two governing clauses
/// (e.g., `"All customers..."` vs `"Enterprise customers..."` -> `"\"All\" -> \"Enterprise\""`).
pub fn compute_minimal_clause_diff(old_clause: &str, new_clause: &str) -> String {
    let old_w: Vec<&str> = old_clause.split_whitespace().collect();
    let new_w: Vec<&str> = new_clause.split_whitespace().collect();
    let min_len = old_w.len().min(new_w.len());

    let mut prefix = 0usize;
    while prefix < min_len && old_w[prefix] == new_w[prefix] {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while prefix + suffix < min_len
        && old_w[old_w.len() - 1 - suffix] == new_w[new_w.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let old_mid = old_w[prefix..old_w.len() - suffix].join(" ");
    let new_mid = new_w[prefix..new_w.len() - suffix].join(" ");
    match (old_mid.is_empty(), new_mid.is_empty()) {
        (false, false) => format!("\"{}\" -> \"{}\"", old_mid, new_mid),
        (false, true) => format!("removed \"{}\"", old_mid),
        (true, false) => format!("added \"{}\"", new_mid),
        (true, true) => "whitespace/formatting changed".to_string(),
    }
}

fn expand_clause_span(text: &str, match_start: usize, match_end: usize) -> String {
    const MAX_PAD: usize = 256;
    let bytes = text.as_bytes();

    // Scan left for real semantic boundaries (paragraph blank line `\n\n`, sentence terminator
    // `.`/`!`/`?` + whitespace, code block/statement boundary `;`/`{`/`}`, config/list/heading
    // line boundaries), treating soft line-wraps (`cargo fmt` / `prettier` / prose reflow) as whitespace!
    let left_limit = match_start.saturating_sub(MAX_PAD);
    let mut start = match_start;
    let mut i = match_start;
    while i > left_limit {
        i -= 1;
        let b = bytes[i];
        if b == b'\n' && is_hard_newline_boundary(text, i) {
            start = i + 1;
            break;
        }
        if matches!(b, b';' | b'{' | b'}') {
            start = i + 1;
            break;
        }
        if matches!(b, b'.' | b'!' | b'?')
            && i + 1 < bytes.len()
            && bytes[i + 1].is_ascii_whitespace()
        {
            start = i + 1;
            break;
        }
        start = i;
    }
    while start < match_start && !text.is_char_boundary(start) {
        start += 1;
    }

    // Scan right for real semantic boundaries (ignoring soft line-wraps).
    let right_limit = (match_end + MAX_PAD).min(bytes.len());
    let mut end = match_end;
    let mut j = match_end;
    while j < right_limit {
        let b = bytes[j];
        if b == b'\n' && is_hard_newline_boundary(text, j) {
            end = j;
            break;
        }
        if matches!(b, b';' | b'{' | b'}') {
            end = j + 1;
            break;
        }
        if matches!(b, b'.' | b'!' | b'?')
            && (j + 1 == bytes.len() || bytes[j + 1].is_ascii_whitespace())
        {
            end = j + 1;
            break;
        }
        j += 1;
        end = j;
    }
    while end > match_end && !text.is_char_boundary(end) {
        end -= 1;
    }

    text[start..end].trim().to_string()
}

/// Distinguish hard semantic line boundaries (blank lines, headings, bullets, numbered items,
/// markdown tables, `Key: Value` / `key = val` lines, sentence-ended lines, new code declarations)
/// from soft formatter wraps (`cargo fmt` multi-line signatures, trailing commas, lowercase prose reflow).
fn is_hard_newline_boundary(text: &str, nl_idx: usize) -> bool {
    let bytes = text.as_bytes();
    let mut prev_start = nl_idx;
    while prev_start > 0 && bytes[prev_start - 1] != b'\n' {
        prev_start -= 1;
    }
    let prev_line = text[prev_start..nl_idx].trim();

    let next_start = (nl_idx + 1).min(text.len());
    let mut next_end = next_start;
    while next_end < bytes.len() && bytes[next_end] != b'\n' {
        next_end += 1;
    }
    let next_line = text[next_start..next_end].trim();

    // Blank line is always a paragraph boundary.
    if prev_line.is_empty() || next_line.is_empty() {
        return true;
    }
    // Markdown headings and table rows never merge across newlines.
    if prev_line.starts_with('#')
        || next_line.starts_with('#')
        || prev_line.starts_with('|')
        || next_line.starts_with('|')
    {
        return true;
    }
    // Soft formatter wrap indicators: open delimiters / comma continuation / closing delimiter.
    if prev_line.ends_with('(')
        || prev_line.ends_with('[')
        || prev_line.ends_with(',')
        || next_line.starts_with(')')
        || next_line.starts_with(']')
        || next_line.starts_with("->")
    {
        return false;
    }
    // Previous line ended a sentence, clause, or label cleanly.
    if prev_line.ends_with('.')
        || prev_line.ends_with('!')
        || prev_line.ends_with('?')
        || prev_line.ends_with(':')
        || prev_line.ends_with(';')
    {
        return true;
    }
    // Markdown bullets, task items, numbered list items, or new top-level code declarations.
    if is_list_line(next_line)
        || [
            "pub ", "fn ", "let ", "const ", "struct ", "enum ", "impl ", "type ", "use ",
            "class ", "def ", "export ", "import ", "return ",
        ]
        .iter()
        .any(|kw| next_line.starts_with(kw))
    {
        return true;
    }
    // Standalone `key = val` or `Key: Value` config/note entries are separate clauses so editing
    // one line in a multi-fact document never bleeds into an adjacent unchanged fact!
    if prev_line.contains('=')
        || next_line.contains('=')
        || looks_like_colon_kv_line(prev_line)
        || looks_like_colon_kv_line(next_line)
    {
        return true;
    }
    // A new line beginning with an uppercase ASCII letter (when the previous line did NOT end
    // with a soft formatter delimiter) starts a new standalone note/fact line rather than a
    // soft-wrapped prose continuation (e.g. `Port is 3000\nDeploy runs on Fridays`).
    if next_line
        .chars()
        .next()
        .map(|c| c.is_ascii_uppercase())
        .unwrap_or(false)
    {
        return true;
    }
    false
}

fn is_list_line(line: &str) -> bool {
    if line.starts_with("- ")
        || line.starts_with("* ")
        || line.starts_with("+ ")
        || line.starts_with("[ ] ")
        || line.starts_with("[x] ")
        || line.starts_with("[X] ")
    {
        return true;
    }
    // Numbered list item: e.g. `1. Foo` or `12) Foo`
    let b = line.as_bytes();
    let mut i = 0usize;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    i > 0
        && i + 1 < b.len()
        && matches!(b[i], b'.' | b')')
        && b[i + 1].is_ascii_whitespace()
}

fn looks_like_colon_kv_line(line: &str) -> bool {
    // Strip optional leading bullet/bold markers before checking `Label: value`.
    let clean = line
        .trim_start_matches(|c: char| matches!(c, '-' | '*' | '+' | ' '))
        .trim_start_matches("**");
    let Some(colon) = clean.find(':') else {
        return false;
    };
    if colon == 0 || colon > 40 {
        return false;
    }
    // Ignore URLs (`https://...`), Rust paths (`foo::bar`), or time literals (`10:30`).
    let after = &clean[colon + 1..];
    if after.starts_with("//") || after.starts_with(':') {
        return false;
    }
    let prefix = clean[..colon].trim_end_matches("**").trim();
    if prefix.is_empty() || prefix.contains('.') || prefix.contains('?') || prefix.contains('!') {
        return false;
    }
    let word_count = prefix.split_whitespace().count();
    word_count >= 1 && word_count <= 4 && (after.is_empty() || after.starts_with(' '))
}

/// Normalize whitespace, soft line-wrapping, bracket spacing, and formatter trailing commas
/// so `cargo fmt`, `prettier`, and markdown line reflow produce identical clause hashes
/// (zero false-stale storms) while real word/qualifier/type changes always flip the hash!
pub fn normalize_clause_for_hash(s: &str) -> String {
    let collapsed = collapse_ws(s);
    let chars: Vec<char> = collapsed.chars().collect();
    let mut out = String::with_capacity(collapsed.len());
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        // Drop space immediately after opening delimiter `(`, `[` or before closing `)`, `]`, `,`, `;`
        if ch == ' ' {
            let prev = out.chars().last();
            let next = chars.get(i + 1).copied();
            if matches!(prev, Some('(' | '['))
                || matches!(next, Some(')' | ']' | ',' | ';'))
            {
                i += 1;
                continue;
            }
        }
        // Drop trailing comma immediately before `)` / `]` / `}` (ignoring intermediate spaces)
        if ch == ',' {
            let mut k = i + 1;
            while k < chars.len() && chars[k] == ' ' {
                k += 1;
            }
            if matches!(chars.get(k), Some(')' | ']' | '}')) {
                i += 1;
                continue;
            }
        }
        out.push(ch);
        i += 1;
    }
    out.trim().to_string()
}

fn find_norm_formatted_span(text: &str, quote: &str) -> Option<(usize, usize)> {
    let norm_q = normalize_clause_for_hash(quote);
    if norm_q.is_empty() {
        return None;
    }
    // Build parallel normalized string + original byte-position map.
    let mut raw_norm = String::with_capacity(text.len());
    let mut raw_idx: Vec<usize> = Vec::with_capacity(text.len());
    let mut prev_ws = false;
    for (byte_pos, ch) in text.char_indices() {
        if ch.is_whitespace() {
            if !prev_ws && !raw_norm.is_empty() {
                raw_norm.push(' ');
                raw_idx.push(byte_pos);
            }
            prev_ws = true;
        } else {
            let mut buf = [0u8; 4];
            let s = ch.encode_utf8(&mut buf);
            raw_norm.push_str(s);
            for off in 0..s.len() {
                raw_idx.push(byte_pos + off);
            }
            prev_ws = false;
        }
    }
    let chars: Vec<(char, usize)> = raw_norm
        .char_indices()
        .map(|(bi, ch)| (ch, raw_idx[bi]))
        .collect();
    let mut norm = String::with_capacity(raw_norm.len());
    let mut orig: Vec<usize> = Vec::with_capacity(raw_norm.len());
    let mut i = 0usize;
    while i < chars.len() {
        let (ch, bpos) = chars[i];
        if ch == ' ' {
            let prev = norm.chars().last();
            let next = chars.get(i + 1).map(|x| x.0);
            if matches!(prev, Some('(' | '[')) || matches!(next, Some(')' | ']' | ',' | ';')) {
                i += 1;
                continue;
            }
        }
        if ch == ',' {
            let mut k = i + 1;
            while k < chars.len() && chars[k].0 == ' ' {
                k += 1;
            }
            if matches!(chars.get(k).map(|x| x.0), Some(')' | ']' | '}')) {
                i += 1;
                continue;
            }
        }
        let mut buf = [0u8; 4];
        let s = ch.encode_utf8(&mut buf);
        norm.push_str(s);
        for _ in 0..s.len() {
            orig.push(bpos);
        }
        i += 1;
    }

    let pos = norm.find(&norm_q)?;
    let start_byte = *orig.get(pos)?;
    let last_byte = *orig.get(pos + norm_q.len() - 1)?;
    let mut end_byte = last_byte + 1;
    while end_byte < text.len() && !text.is_char_boundary(end_byte) {
        end_byte += 1;
    }
    Some((start_byte, end_byte))
}

fn find_ws_collapsed_span(text: &str, quote: &str) -> Option<(usize, usize)> {
    let norm_q = collapse_ws(quote);
    if norm_q.is_empty() {
        return None;
    }
    let mut norm = String::with_capacity(text.len());
    let mut orig_idx: Vec<usize> = Vec::with_capacity(text.len());
    let mut prev_ws = false;
    for (byte_pos, ch) in text.char_indices() {
        if ch.is_whitespace() {
            if !prev_ws && !norm.is_empty() {
                norm.push(' ');
                orig_idx.push(byte_pos);
            }
            prev_ws = true;
        } else {
            let mut buf = [0u8; 4];
            let s = ch.encode_utf8(&mut buf);
            norm.push_str(s);
            for off in 0..s.len() {
                orig_idx.push(byte_pos + off);
            }
            prev_ws = false;
        }
    }
    let pos = norm.find(&norm_q)?;
    let start_byte = *orig_idx.get(pos)?;
    let last_byte = *orig_idx.get(pos + norm_q.len() - 1)?;
    let mut end_byte = last_byte + 1;
    while end_byte < text.len() && !text.is_char_boundary(end_byte) {
        end_byte += 1;
    }
    Some((start_byte, end_byte))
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
