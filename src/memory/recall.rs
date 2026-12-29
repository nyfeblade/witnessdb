//! Token-Budgeted Recall (`recall` / `FIT <N> TOKENS`) with Layered Scope Override Resolution,
//! Exponential Time Decay, Pinned-Rule Priority, 1-Hop Relationship Packing, and Stale Warnings.
//!
//! Designed for sub-millisecond execution on local Prolly-tree stores using transactional BM25
//! postings (`tok/*`), pinned indexes (`idx/pin/*`), recheck indexes (`idx/recheck/*`), and
//! point `(entity, attribute)` lookups (`idx/ea/*`) rather than full-table scans.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::Instant;

use crate::engine::commit::load_source;
use crate::engine::graph::{edges_for_node, EdgeKind};
use crate::engine::resolver::{load_all_assertions, load_assertion};
use crate::memory::tokens::{estimate_tokens, truncate_to_token_budget};
use crate::memory::types::{
    EdgeRelation, MemoryError, MountInfo, OverriddenClaimRef, RecallRequest, RecallResult,
    RecalledClaim, RecalledEdge, RecalledWarning,
};
use crate::model::{Assertion, ClaimState, MemoryTier, ScopeKind};
use crate::storage::repo::now_ms;
use crate::storage::{CasStore, ProllyTree};

/// Borrowed read-only snapshot of one mounted DB participating in a `recall` query.
pub struct MountSnapshot<'a> {
    pub info: MountInfo,
    pub tree: &'a ProllyTree,
    pub cas: &'a CasStore,
}

#[derive(Clone)]
struct ResolvedCandidate {
    assertion: Assertion,
    mount_idx: usize,
    effective_scope: ScopeKind,
    claim_state: ClaimState,
    tier: MemoryTier,
    decay: f64,
    bm25_score: f64,
    lexical_score: f64,
    overrides_parent: bool,
    overridden_claims: Vec<OverriddenClaimRef>,
    composite_score: f64,
}

/// Run token-budgeted recall over a single Prolly Tree (also resolves in-DB `memory_scope` tags
/// across `global < project < subproject < agent < session`!).
pub fn recall_single_tree(
    tree: &ProllyTree,
    cas: &CasStore,
    mount_info: MountInfo,
    req: &RecallRequest,
) -> Result<RecallResult, MemoryError> {
    let snap = MountSnapshot {
        info: mount_info,
        tree,
        cas,
    };
    recall_snapshots(&[snap], req)
}

/// Run token-budgeted recall across an ordered slice of mounted DB snapshots.
/// Higher-priority scopes (`session > agent > subproject > project > global`) override lower ones
/// on `(entity, attribute)` without mutating lower-priority DBs.
pub fn recall_snapshots(
    snapshots: &[MountSnapshot<'_>],
    req: &RecallRequest,
) -> Result<RecallResult, MemoryError> {
    let started = Instant::now();
    let eval_now_ms = req.as_of_ms.unwrap_or_else(now_ms);
    let budget = req.token_budget.max(1);

    // Build priority-ordered mount indices (highest priority first: session -> ... -> global).
    let mut order_desc: Vec<usize> = (0..snapshots.len()).collect();
    order_desc.sort_by(|&a, &b| {
        snapshots[b]
            .info
            .priority
            .cmp(&snapshots[a].info.priority)
            .then_with(|| b.cmp(&a))
    });

    let query_trimmed = req.query.trim();
    let query_terms: Vec<String> = query_trimmed
        .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-' && c != ':' && c != '.')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect();

    // Step 1: Fast indexed candidate harvest per mount (BM25 postings + idx/pin + idx/recheck).
    // Avoids full scans on non-matching mounts so multi-mount local recall stays sub-millisecond!
    let mut harvested: Vec<(usize, Assertion, f64)> = Vec::new();
    let mut seen_mount_aid: HashSet<(usize, String)> = HashSet::new();
    let mut total_bm25_hits = 0usize;

    for &m_idx in &order_desc {
        let snap = &snapshots[m_idx];
        let mut bm25_map: HashMap<String, f64> = HashMap::new();

        if !query_trimmed.is_empty() {
            let hits = fast_bm25_postings(snap.tree, &query_terms)?;
            for (doc_id, score) in hits {
                if let Some(aid) = doc_id.strip_prefix("a:") {
                    bm25_map.insert(aid.to_string(), score.max(0.1));
                } else if let Some(sid) = doc_id.strip_prefix("src:") {
                    // Pull claims backed by a BM25-matching source via `idx/src/<sid>\0<aid>`!
                    let prefix = format!("idx/src/{}\0", sid);
                    for (k, _) in snap
                        .tree
                        .scan_prefix(prefix.as_bytes())
                        .map_err(MemoryError::Storage)?
                    {
                        if let Some(aid_b) = k.strip_prefix(prefix.as_bytes()) {
                            let aid = String::from_utf8_lossy(aid_b).to_string();
                            let entry = bm25_map.entry(aid).or_insert(0.0);
                            *entry = (*entry).max(score * 0.85);
                        }
                    }
                }
            }
            // Also support direct O(log N) lookup when query names a claim ID like `A-0001`.
            for t in &query_terms {
                let up = t.to_ascii_uppercase();
                if up.starts_with("A-") && up.len() <= 16 {
                    if load_assertion(snap.tree, &up)
                        .map_err(MemoryError::Storage)?
                        .is_some()
                    {
                        bm25_map.entry(up).or_insert(2.0);
                    }
                }
            }
            total_bm25_hits += bm25_map.len();
        }

        // Collect pinned rules (`idx/pin/*`) and pending rechecks (`idx/recheck/*`) in O(P + R).
        let mut seed_ids: BTreeSet<String> = bm25_map.keys().cloned().collect();
        for (k, _) in snap
            .tree
            .scan_prefix(b"idx/pin/")
            .map_err(MemoryError::Storage)?
        {
            if let Some(aid_b) = k.strip_prefix(b"idx/pin/") {
                seed_ids.insert(String::from_utf8_lossy(aid_b).to_string());
            }
        }
        for (k, _) in snap
            .tree
            .scan_prefix(b"idx/recheck/")
            .map_err(MemoryError::Storage)?
        {
            if let Some(aid_b) = k.strip_prefix(b"idx/recheck/") {
                seed_ids.insert(String::from_utf8_lossy(aid_b).to_string());
            }
        }

        for aid in &seed_ids {
            if let Some(a) = load_assertion(snap.tree, aid).map_err(MemoryError::Storage)? {
                if !req.clearance.can_read(&a.confidentiality) {
                    continue;
                }
                if seen_mount_aid.insert((m_idx, a.id.clone())) {
                    let score = bm25_map.get(&a.id).copied().unwrap_or(0.0);
                    harvested.push((m_idx, a, score));
                }
            }
        }
    }

    // Fallback bounded scan ONLY when query is empty OR zero BM25 hits occurred across the ENTIRE stack
    // (e.g., partial substring query). Normal BM25 recalls never touch non-matching mounts!
    if query_trimmed.is_empty() || total_bm25_hits == 0 {
        for &m_idx in &order_desc {
            let snap = &snapshots[m_idx];
            let all = load_all_assertions(snap.tree).map_err(MemoryError::Storage)?;
            for a in all.into_iter().take(512) {
                if !req.clearance.can_read(&a.confidentiality) {
                    continue;
                }
                if seen_mount_aid.insert((m_idx, a.id.clone())) {
                    let lex = lexical_match_score(&a, &query_terms);
                    if query_trimmed.is_empty()
                        || lex > 0.0
                        || a.effective_tier() == MemoryTier::Pinned
                        || a.needs_recheck.is_some()
                        || a.premise_tainted.is_some()
                        || !a.conflicts_with.is_empty()
                    {
                        harvested.push((m_idx, a, 0.0));
                    }
                }
            }
        }
    }

    // Step 2: For every candidate `(entity, attribute)`, probe `idx/ea/<entity>\0<attr>\0` across
    // ALL mounts so cross-scope priority overrides (`overrides_parent` + `overridden_claims`) are
    // 100% exact even when the shadowed parent claim didn't match BM25 by itself!
    let mut ea_keys: BTreeSet<(String, String)> = BTreeSet::new();
    for (_, a, _) in &harvested {
        ea_keys.insert((a.entity.clone(), a.attribute.clone()));
    }
    for (ent, attr) in &ea_keys {
        let prefix = format!("idx/ea/{}\0{}\0", ent, attr);
        for &m_idx in &order_desc {
            let snap = &snapshots[m_idx];
            for (k, _) in snap
                .tree
                .scan_prefix(prefix.as_bytes())
                .map_err(MemoryError::Storage)?
            {
                if let Some(aid_b) = k.strip_prefix(prefix.as_bytes()) {
                    let aid = String::from_utf8_lossy(aid_b).to_string();
                    if seen_mount_aid.insert((m_idx, aid.clone())) {
                        if let Some(a) =
                            load_assertion(snap.tree, &aid).map_err(MemoryError::Storage)?
                        {
                            if req.clearance.can_read(&a.confidentiality) {
                                harvested.push((m_idx, a, 0.0));
                            }
                        }
                    }
                }
            }
        }
    }

    // Step 3: Filter by requested scopes & resolve layered priority overrides without mutating DBs.
    struct RawEntry {
        mount_idx: usize,
        assertion: Assertion,
        effective_scope: ScopeKind,
        priority_tuple: (u8, usize, u64),
        claim_state: ClaimState,
        tier: MemoryTier,
        bm25_score: f64,
    }

    let mut entries: Vec<RawEntry> = Vec::with_capacity(harvested.len());
    for (m_idx, a, bm25) in harvested {
        let eff_scope = resolve_effective_scope(&a, snapshots[m_idx].info.scope, snapshots.len());
        if !req.filter_scopes.is_empty() && !req.filter_scopes.contains(&eff_scope) {
            continue;
        }
        let state = a.effective_claim_state(eval_now_ms);
        if state == ClaimState::Superseded {
            continue;
        }
        let tier = a.effective_tier();
        let mount_pri = snapshots[m_idx].info.priority;
        // Effective priority combines scope hierarchy (`eff_scope.priority()`) + mount priority + recency.
        let combined_pri = eff_scope.priority().max(mount_pri);
        entries.push(RawEntry {
            mount_idx: m_idx,
            effective_scope: eff_scope,
            priority_tuple: (combined_pri, m_idx, a.clocks.tx_time_ms),
            claim_state: state,
            tier,
            bm25_score: bm25,
            assertion: a,
        });
    }

    // Group active entries by logical key `(entity_lower, attribute_lower)` to compute parent overrides.
    let mut by_key: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
    for (i, e) in entries.iter().enumerate() {
        by_key
            .entry(e.assertion.logical_claim_key())
            .or_default()
            .push(i);
    }

    let mut candidates: Vec<ResolvedCandidate> = Vec::new();
    for (_key, mut idxs) in by_key {
        // Highest priority first (`session > agent > subproject > project > global`).
        idxs.sort_by(|&a, &b| entries[b].priority_tuple.cmp(&entries[a].priority_tuple));
        let winner_i = idxs[0];
        let winner_scope_pri = entries[winner_i].priority_tuple.0;
        let winner_mount = entries[winner_i].mount_idx;

        // Collect lower-priority overridden claims from broader scopes / lower mounts.
        let mut overridden: Vec<OverriddenClaimRef> = Vec::new();
        for &other_i in &idxs[1..] {
            let other = &entries[other_i];
            let lower_scope = other.priority_tuple.0 < winner_scope_pri
                || other.mount_idx != winner_mount;
            if lower_scope {
                let info = &snapshots[other.mount_idx].info;
                overridden.push(OverriddenClaimRef {
                    mount_id: info.id.clone(),
                    scope: other.effective_scope,
                    owning_db: info.db_path.clone(),
                    claim_id: other.assertion.id.clone(),
                    claim_state: other.claim_state,
                    claim: display_claim(&other.assertion),
                });
            }
        }

        // Keep ALL entries that share the winning scope/mount (e.g. two conflicting disputed claims
        // at the same scope!), plus shadowed lower-scope claims only if `include_shadowed` is true.
        for (pos, &i) in idxs.iter().enumerate() {
            let e = &entries[i];
            let is_top_scope = e.priority_tuple.0 == winner_scope_pri && e.mount_idx == winner_mount;
            let same_scope_dispute = is_top_scope
                && (pos == 0 || !e.assertion.conflicts_with.is_empty() || e.claim_state == ClaimState::Disputed);
            if !same_scope_dispute && !req.include_shadowed {
                continue;
            }
            let overrides_parent = pos == 0 && !overridden.is_empty();
            let decay = e.assertion.decay_factor(eval_now_ms);
            let lex = lexical_match_score(&e.assertion, &query_terms);
            let relevance = (e.bm25_score + lex).max(if query_terms.is_empty() { 1.0 } else { 0.0 });
            let scope_boost = match e.effective_scope {
                ScopeKind::Global => 0.0,
                ScopeKind::Project => 0.12,
                ScopeKind::Subproject => 0.18,
                ScopeKind::Agent => 0.24,
                ScopeKind::Session => 0.30,
            } + if overrides_parent { 0.08 } else { 0.0 };
            let state_mult = match e.claim_state {
                ClaimState::Verified => 1.25,
                ClaimState::Inferred => 0.95,
                ClaimState::Disputed => 0.85,
                ClaimState::Stale => 0.55,
                ClaimState::Superseded => 0.0,
            };
            let tier_mult = match e.tier {
                MemoryTier::Pinned => 1.50,
                MemoryTier::Durable => 1.00,
                MemoryTier::SessionScratch => 0.90,
            };
            let composite = (relevance + scope_boost) * state_mult * tier_mult * decay;

            candidates.push(ResolvedCandidate {
                assertion: e.assertion.clone(),
                mount_idx: e.mount_idx,
                effective_scope: e.effective_scope,
                claim_state: e.claim_state,
                tier: e.tier,
                decay,
                bm25_score: e.bm25_score,
                lexical_score: lex,
                overrides_parent,
                overridden_claims: if overrides_parent {
                    overridden.clone()
                } else {
                    Vec::new()
                },
                composite_score: composite,
            });
        }
    }

    // Partition candidates into:
    //  1) Pinned rules (`MemoryTier::Pinned`, non-superseded)
    //  2) Active matching claims (`Verified`, `Inferred`, `Disputed`, plus query-matching `Stale`)
    //  3) Warnings (`Stale` needs_recheck / premise_tainted / ttl_expired, and `Disputed`)
    let mut pinned_pool: Vec<ResolvedCandidate> = Vec::new();
    let mut claim_pool: Vec<ResolvedCandidate> = Vec::new();
    let mut warning_pool: Vec<(f64, RecalledWarning)> = Vec::new();

    for c in candidates {
        let matched_query = query_terms.is_empty() || c.bm25_score > 0.0 || c.lexical_score > 0.0;
        let info = &snapshots[c.mount_idx].info;

        // Harvest stale/disputed warnings whenever relevant (or when query is empty).
        if let Some(warn) = build_warning(&c, info, eval_now_ms) {
            if matched_query || c.tier == MemoryTier::Pinned || c.assertion.needs_recheck.is_some() {
                warning_pool.push((c.composite_score + if matched_query { 2.0 } else { 0.0 }, warn));
            }
        }

        if c.tier == MemoryTier::Pinned {
            pinned_pool.push(c);
        } else if matched_query {
            claim_pool.push(c);
        }
    }

    // Deterministic descending sort (score desc, scope priority desc, tx_time_ms desc, id asc).
    let cmp_cand = |a: &ResolvedCandidate, b: &ResolvedCandidate| {
        b.composite_score
            .total_cmp(&a.composite_score)
            .then_with(|| b.effective_scope.priority().cmp(&a.effective_scope.priority()))
            .then_with(|| b.assertion.clocks.tx_time_ms.cmp(&a.assertion.clocks.tx_time_ms))
            .then_with(|| a.assertion.id.cmp(&b.assertion.id))
    };
    pinned_pool.sort_by(cmp_cand);
    claim_pool.sort_by(cmp_cand);
    warning_pool.sort_by(|a, b| {
        b.0.total_cmp(&a.0)
            .then_with(|| a.1.claim_id.cmp(&b.1.claim_id))
    });

    // Step 4: Budget-aware greedy packing strictly enforcing `estimate_tokens(packed_context) <= budget`.
    let mut packed_lines: Vec<String> = Vec::new();
    let mut current_text = String::new();
    let mut current_tokens = 0usize;
    let mut dropped_count = 0usize;
    let mut truncated = false;

    let try_push_line = |line: &str,
                         lines: &mut Vec<String>,
                         cur: &mut String,
                         cur_tok: &mut usize,
                         cap: usize|
     -> Option<usize> {
        let mut candidate = String::with_capacity(cur.len() + line.len() + 1);
        if !cur.is_empty() {
            candidate.push_str(cur);
            candidate.push('\n');
        }
        candidate.push_str(line);
        let next_tok = estimate_tokens(&candidate);
        if next_tok <= cap {
            let delta = next_tok.saturating_sub(*cur_tok);
            *cur = candidate;
            *cur_tok = next_tok;
            lines.push(line.to_string());
            Some(delta)
        } else {
            None
        }
    };

    // Reserve budget slices cleanly so pinned rules, claims, warnings, and edges all get fair space
    // while never wasting unused budget!
    let has_claims = !claim_pool.is_empty();
    let has_warnings = !warning_pool.is_empty();
    let pinned_cap = if has_claims {
        ((budget * 45) / 100).max(24).min(budget)
    } else {
        budget
    };
    let warnings_reserve = if has_warnings && budget >= 48 {
        ((budget * 18) / 100).max(16)
    } else {
        0
    };
    let edges_reserve = if req.hop_depth > 0 && budget >= 64 {
        ((budget * 16) / 100).max(14)
    } else {
        0
    };
    let claims_soft_cap = budget
        .saturating_sub(warnings_reserve)
        .saturating_sub(edges_reserve)
        .max(budget / 2);

    // Phase A: Pinned rules
    let mut packed_pinned: Vec<RecalledClaim> = Vec::new();
    let mut packed_claim_keys: Vec<(usize, String)> = Vec::new();

    if !pinned_pool.is_empty() {
        for c in pinned_pool {
            let info = &snapshots[c.mount_idx].info;
            let raw_line = format_claim_line(&c, info, true);
            let chosen_line = if let Some(delta) = try_push_line(
                &raw_line,
                &mut packed_lines,
                &mut current_text,
                &mut current_tokens,
                pinned_cap,
            ) {
                Some((raw_line, delta))
            } else {
                // Attempt clean token-bounded truncation if at least 10 tokens remain in pinned_cap.
                let rem = pinned_cap.saturating_sub(current_tokens);
                if rem >= 10 {
                    let cut = truncate_to_token_budget(&raw_line, rem.saturating_sub(1));
                    try_push_line(
                        &cut,
                        &mut packed_lines,
                        &mut current_text,
                        &mut current_tokens,
                        pinned_cap,
                    )
                    .map(|d| {
                        truncated = true;
                        (cut, d)
                    })
                } else {
                    None
                }
            };

            if let Some((_line, delta)) = chosen_line {
                packed_claim_keys.push((c.mount_idx, c.assertion.id.clone()));
                packed_pinned.push(to_recalled_claim(c, info, delta));
            } else {
                dropped_count += 1;
                truncated = true;
            }
        }
    }

    // Phase B: Active matching claims
    let mut packed_claims: Vec<RecalledClaim> = Vec::new();
    for c in claim_pool {
        let info = &snapshots[c.mount_idx].info;
        let raw_line = format_claim_line(&c, info, false);
        let chosen = if let Some(delta) = try_push_line(
            &raw_line,
            &mut packed_lines,
            &mut current_text,
            &mut current_tokens,
            claims_soft_cap,
        ) {
            Some((raw_line, delta))
        } else {
            let rem = claims_soft_cap.saturating_sub(current_tokens);
            if rem >= 10 {
                let cut = truncate_to_token_budget(&raw_line, rem.saturating_sub(1));
                try_push_line(
                    &cut,
                    &mut packed_lines,
                    &mut current_text,
                    &mut current_tokens,
                    claims_soft_cap,
                )
                .map(|d| {
                    truncated = true;
                    (cut, d)
                })
            } else {
                None
            }
        };

        if let Some((_line, delta)) = chosen {
            packed_claim_keys.push((c.mount_idx, c.assertion.id.clone()));
            packed_claims.push(to_recalled_claim(c, info, delta));
        } else {
            dropped_count += 1;
            truncated = true;
        }
    }

    // Phase C: Stale & Disputed warnings (strictly within full `budget`)
    let mut packed_warnings: Vec<RecalledWarning> = Vec::new();
    for (_score, mut w) in warning_pool {
        let raw_line = format_warning_line(&w);
        let chosen = if let Some(delta) = try_push_line(
            &raw_line,
            &mut packed_lines,
            &mut current_text,
            &mut current_tokens,
            budget,
        ) {
            Some(delta)
        } else {
            let rem = budget.saturating_sub(current_tokens);
            if rem >= 10 {
                let cut = truncate_to_token_budget(&raw_line, rem.saturating_sub(1));
                try_push_line(
                    &cut,
                    &mut packed_lines,
                    &mut current_text,
                    &mut current_tokens,
                    budget,
                )
                .map(|d| {
                    truncated = true;
                    d
                })
            } else {
                None
            }
        };

        if let Some(delta) = chosen {
            w.tokens = delta;
            packed_warnings.push(w);
        } else {
            dropped_count += 1;
            truncated = true;
        }
    }

    // Phase D: 1-hop (or `hop_depth`) relationship edges incident on packed claims!
    let mut packed_edges: Vec<RecalledEdge> = Vec::new();
    if req.hop_depth > 0 && current_tokens < budget {
        let candidate_edges = harvest_edges(snapshots, &packed_claim_keys, req.hop_depth)?;
        for mut e in candidate_edges {
            let raw_line = format_edge_line(&e);
            if let Some(delta) = try_push_line(
                &raw_line,
                &mut packed_lines,
                &mut current_text,
                &mut current_tokens,
                budget,
            ) {
                e.tokens = delta;
                packed_edges.push(e);
            } else {
                let rem = budget.saturating_sub(current_tokens);
                if rem >= 10 {
                    let cut = truncate_to_token_budget(&raw_line, rem.saturating_sub(1));
                    if let Some(delta) = try_push_line(
                        &cut,
                        &mut packed_lines,
                        &mut current_text,
                        &mut current_tokens,
                        budget,
                    ) {
                        e.tokens = delta;
                        packed_edges.push(e);
                        truncated = true;
                        continue;
                    }
                }
                dropped_count += 1;
                truncated = true;
            }
        }
    }

    // Sanity invariant: exact token count of `packed_context` NEVER exceeds `budget`.
    debug_assert!(estimate_tokens(&current_text) <= budget);

    let mounts: Vec<MountInfo> = snapshots.iter().map(|s| s.info.clone()).collect();
    let elapsed_us = started.elapsed().as_micros() as u64;

    Ok(RecallResult {
        query: req.query.clone(),
        token_budget: budget,
        tokens_used: current_tokens,
        truncated,
        dropped_count,
        elapsed_us,
        mounts,
        pinned_rules: packed_pinned,
        claims: packed_claims,
        edges: packed_edges,
        warnings: packed_warnings,
        packed_context: current_text,
    })
}

fn harvest_edges(
    snapshots: &[MountSnapshot<'_>],
    packed_seeds: &[(usize, String)],
    hop_depth: usize,
) -> Result<Vec<RecalledEdge>, MemoryError> {
    let mut out: Vec<RecalledEdge> = Vec::new();
    let mut seen_edge: HashSet<(usize, String, String, EdgeRelation)> = HashSet::new();

    for &(m_idx, ref seed_id) in packed_seeds {
        let snap = &snapshots[m_idx];
        let mut frontier: Vec<(String, usize)> = vec![(seed_id.clone(), 0)];
        let mut visited: HashSet<String> = HashSet::new();
        visited.insert(seed_id.clone());

        while let Some((cur_id, depth)) = frontier.pop() {
            if depth >= hop_depth {
                continue;
            }
            // 1. Source grounding edges (`sourced_from`) directly from the claim's `source_ids` + `clause_anchor`.
            if let Some(a) = load_assertion(snap.tree, &cur_id).map_err(MemoryError::Storage)? {
                for sid in &a.source_ids {
                    if seen_edge.insert((m_idx, cur_id.clone(), sid.clone(), EdgeRelation::SourcedFrom)) {
                        let clause_hint = a
                            .clause_anchor
                            .as_ref()
                            .map(|ca| ca.clause_text.clone())
                            .or_else(|| a.grounding.quote_text().map(|q| q.to_string()))
                            .unwrap_or_else(|| {
                                load_source(snap.tree, sid)
                                    .ok()
                                    .flatten()
                                    .map(|s| s.name)
                                    .unwrap_or_else(|| sid.clone())
                            });
                        out.push(RecalledEdge {
                            from_id: cur_id.clone(),
                            to_id: sid.clone(),
                            relation: EdgeRelation::SourcedFrom,
                            owning_mount: snap.info.id.clone(),
                            owning_scope: snap.info.scope,
                            summary: clause_hint,
                            tokens: 0,
                        });
                    }
                }
            }

            // 2. Causal, conflict, and supersession edges from native Prolly indexes!
            let raw_edges = edges_for_node(snap.tree, &cur_id, &[]).map_err(MemoryError::Storage)?;
            for ge in raw_edges {
                let (from_id, to_id, rel) = match ge.kind {
                    EdgeKind::DependsOn => (ge.from, ge.to, EdgeRelation::DependsOn),
                    EdgeKind::DerivedBy => (ge.to, ge.from, EdgeRelation::DependsOn),
                    EdgeKind::Replaces => (ge.from, ge.to, EdgeRelation::Supersedes),
                    EdgeKind::ReplacedBy => (ge.to, ge.from, EdgeRelation::Supersedes),
                    EdgeKind::ConflictsWith => {
                        let (a, b) = if ge.from <= ge.to {
                            (ge.from, ge.to)
                        } else {
                            (ge.to, ge.from)
                        };
                        (a, b, EdgeRelation::Contradicts)
                    }
                };
                if !seen_edge.insert((m_idx, from_id.clone(), to_id.clone(), rel)) {
                    continue;
                }
                let neighbor_id = if from_id == cur_id {
                    to_id.clone()
                } else {
                    from_id.clone()
                };
                let summary = load_assertion(snap.tree, &neighbor_id)
                    .ok()
                    .flatten()
                    .map(|n| display_claim(&n))
                    .unwrap_or_else(|| neighbor_id.clone());

                out.push(RecalledEdge {
                    from_id,
                    to_id,
                    relation: rel,
                    owning_mount: snap.info.id.clone(),
                    owning_scope: snap.info.scope,
                    summary,
                    tokens: 0,
                });

                if depth + 1 < hop_depth && visited.insert(neighbor_id.clone()) {
                    frontier.push((neighbor_id, depth + 1));
                }
            }
        }
    }

    // Prioritize high-signal edges: contradicts -> depends_on -> supersedes -> sourced_from
    out.sort_by_key(|e| match e.relation {
        EdgeRelation::Contradicts => 0u8,
        EdgeRelation::DependsOn => 1u8,
        EdgeRelation::Supersedes => 2u8,
        EdgeRelation::SourcedFrom => 3u8,
    });
    Ok(out)
}

/// Zero-full-scan BM25 postings scorer: probes ONLY `tok/<term>\0` for query terms and does point
/// `doclen/<doc_id>` lookups ONLY for matched docs — keeping recall sub-millisecond even when
/// non-matching mounts hold thousands of claims!
fn fast_bm25_postings(
    tree: &ProllyTree,
    query_terms: &[String],
) -> Result<Vec<(String, f64)>, MemoryError> {
    let mut toks: BTreeSet<String> = BTreeSet::new();
    for raw in query_terms {
        for sub in raw.split(|c: char| !c.is_alphanumeric()) {
            let s = sub.to_ascii_lowercase();
            if s.len() >= 2 {
                toks.insert(s);
            }
        }
    }
    if toks.is_empty() {
        return Ok(Vec::new());
    }

    let mut term_postings: Vec<(f64, Vec<(String, u32)>)> = Vec::new();
    let mut matched_docs: BTreeSet<String> = BTreeSet::new();

    for tok in &toks {
        let prefix = format!("tok/{}\0", tok);
        let rows = tree
            .scan_prefix(prefix.as_bytes())
            .map_err(MemoryError::Storage)?;
        if rows.is_empty() {
            continue;
        }
        let mut list = Vec::with_capacity(rows.len());
        for (k, v) in rows {
            if v.len() != 4 {
                continue;
            }
            let doc_id = String::from_utf8_lossy(&k[prefix.len()..]).to_string();
            let tf = u32::from_be_bytes([v[0], v[1], v[2], v[3]]);
            matched_docs.insert(doc_id.clone());
            list.push((doc_id, tf));
        }
        let df = list.len() as f64;
        term_postings.push((df, list));
    }

    if term_postings.is_empty() {
        return Ok(Vec::new());
    }

    // Point-lookup doclen ONLY for matched docs (never scans all `doclen/*`!).
    let mut doc_lens: HashMap<String, f64> = HashMap::with_capacity(matched_docs.len());
    let mut sum_dl = 0.0_f64;
    for doc_id in &matched_docs {
        let dl = match tree
            .get(format!("doclen/{}", doc_id).as_bytes())
            .map_err(MemoryError::Storage)?
        {
            Some(v) if v.len() == 4 => u32::from_be_bytes([v[0], v[1], v[2], v[3]]) as f64,
            _ => 12.0,
        };
        sum_dl += dl;
        doc_lens.insert(doc_id.clone(), dl);
    }
    let avg_dl = (sum_dl / doc_lens.len().max(1) as f64).max(1.0);
    let n_docs_est = (matched_docs.len() * 4).max(32) as f64;

    let k1 = 1.5_f64;
    let b = 0.75_f64;
    let mut scores: HashMap<String, f64> = HashMap::new();
    for (df, list) in term_postings {
        let idf = ((n_docs_est - df + 0.5).max(0.5) / (df + 0.5) + 1.0).ln();
        for (doc_id, tf_u32) in list {
            let tf = tf_u32 as f64;
            let dl = *doc_lens.get(&doc_id).unwrap_or(&avg_dl);
            let score = idf * (tf * (k1 + 1.0)) / (tf + k1 * (1.0 - b + b * (dl / avg_dl)));
            *scores.entry(doc_id).or_insert(0.0) += score;
        }
    }

    let mut ranked: Vec<(String, f64)> = scores.into_iter().collect();
    ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    ranked.truncate(48);
    Ok(ranked)
}

fn resolve_effective_scope(a: &Assertion, mount_scope: ScopeKind, mount_count: usize) -> ScopeKind {
    // When running over a single DB, honor per-claim `memory_scope` tags (`global`, `project`,
    // `subproject`, `agent`, `session`) so layered priority works inside a single DB too!
    // When running over a multi-DB mount stack, the owning mount's scope governs priority.
    if mount_count == 1 {
        if let Some(ref s) = a.memory_scope {
            if let Ok(parsed) = ScopeKind::parse(s) {
                return parsed;
            }
        }
    }
    mount_scope
}

fn lexical_match_score(a: &Assertion, terms: &[String]) -> f64 {
    if terms.is_empty() {
        return 0.0;
    }
    let hay = format!(
        "{} {} {} {} {} {}",
        a.id,
        a.entity,
        a.attribute,
        a.claim,
        a.grounding.quote_text().unwrap_or(""),
        a.source_ids.join(" ")
    )
    .to_ascii_lowercase();

    let mut matched = 0usize;
    let mut exact_key_bonus = 0.0;
    let ent_low = a.entity.to_ascii_lowercase();
    let attr_low = a.attribute.to_ascii_lowercase();
    for t in terms {
        if hay.contains(t.as_str()) {
            matched += 1;
            if ent_low.contains(t.as_str()) || attr_low.contains(t.as_str()) {
                exact_key_bonus += 0.6;
            }
        }
    }
    if matched == 0 {
        0.0
    } else {
        (matched as f64 / terms.len() as f64) * 2.0 + exact_key_bonus
    }
}

fn display_claim(a: &Assertion) -> String {
    let trimmed = a.claim.trim();
    if !trimmed.is_empty() {
        trimmed.to_string()
    } else {
        format!("{}.{} = {}", a.entity, a.attribute, a.value)
    }
}

fn build_warning(
    c: &ResolvedCandidate,
    info: &MountInfo,
    now_ms: u64,
) -> Option<RecalledWarning> {
    if let Some(ref nr) = c.assertion.needs_recheck {
        return Some(RecalledWarning {
            claim_id: c.assertion.id.clone(),
            owning_mount: info.id.clone(),
            owning_scope: c.effective_scope,
            kind: "needs_recheck".to_string(),
            minimal_diff: Some(nr.minimal_diff.clone()),
            message: format!(
                "{} ({}) needs recheck: {} (source {} -> {})",
                c.assertion.id,
                display_claim(&c.assertion),
                nr.minimal_diff,
                nr.old_source_id,
                nr.new_source_id
            ),
            tokens: 0,
        });
    }
    if let Some(ref pt) = c.assertion.premise_tainted {
        return Some(RecalledWarning {
            claim_id: c.assertion.id.clone(),
            owning_mount: info.id.clone(),
            owning_scope: c.effective_scope,
            kind: "premise_tainted".to_string(),
            minimal_diff: None,
            message: format!("{} ({}) stale: {}", c.assertion.id, display_claim(&c.assertion), pt),
            tokens: 0,
        });
    }
    if c.assertion.is_ttl_expired(now_ms) {
        return Some(RecalledWarning {
            claim_id: c.assertion.id.clone(),
            owning_mount: info.id.clone(),
            owning_scope: c.effective_scope,
            kind: "ttl_expired".to_string(),
            minimal_diff: None,
            message: format!(
                "{} ({}) expired TTL ({}ms)",
                c.assertion.id,
                display_claim(&c.assertion),
                c.assertion.ttl_ms.unwrap_or(0)
            ),
            tokens: 0,
        });
    }
    if c.claim_state == ClaimState::Disputed {
        return Some(RecalledWarning {
            claim_id: c.assertion.id.clone(),
            owning_mount: info.id.clone(),
            owning_scope: c.effective_scope,
            kind: "disputed".to_string(),
            minimal_diff: None,
            message: format!(
                "{} ({}) disputed with {:?}",
                c.assertion.id,
                display_claim(&c.assertion),
                c.assertion.conflicts_with
            ),
            tokens: 0,
        });
    }
    None
}

fn format_claim_line(c: &ResolvedCandidate, info: &MountInfo, is_pinned: bool) -> String {
    let tag = if is_pinned { "PINNED" } else { "CLAIM" };
    let ov = if c.overrides_parent {
        let parents: Vec<&str> = c
            .overridden_claims
            .iter()
            .map(|o| o.scope.as_str())
            .collect();
        format!(" [overrides:{}]", parents.join(","))
    } else {
        String::new()
    };
    let src = c
        .assertion
        .source_ids
        .first()
        .map(|s| format!(" (src:{})", s))
        .unwrap_or_default();
    format!(
        "[{}][{}][{}:{}]{} {}: {}{}",
        tag,
        c.claim_state.as_str(),
        c.effective_scope.as_str(),
        info.label,
        ov,
        c.assertion.id,
        display_claim(&c.assertion),
        src
    )
}

fn format_warning_line(w: &RecalledWarning) -> String {
    format!("[WARN][{}][{}] {}", w.kind, w.owning_scope.as_str(), w.message)
}

fn format_edge_line(e: &RecalledEdge) -> String {
    format!(
        "[EDGE][{}] {} -> {} ({})",
        e.relation.as_str(),
        e.from_id,
        e.to_id,
        e.summary
    )
}

fn to_recalled_claim(c: ResolvedCandidate, info: &MountInfo, tokens: usize) -> RecalledClaim {
    RecalledClaim {
        id: c.assertion.id.clone(),
        entity: c.assertion.entity.clone(),
        attribute: c.assertion.attribute.clone(),
        value: c.assertion.value.clone(),
        claim: display_claim(&c.assertion),
        claim_state: c.claim_state,
        tier: c.tier,
        owning_mount: info.id.clone(),
        owning_scope: c.effective_scope,
        owning_db: info.db_path.clone(),
        owning_store_id: info.store_id.clone(),
        owning_branch: info.branch.clone(),
        owning_access: info.access,
        overrides_parent: c.overrides_parent,
        overridden_claims: c.overridden_claims,
        created_at_ms: c.assertion.clocks.tx_time_ms,
        last_verified_ms: c.assertion.effective_last_verified_ms(),
        ttl_ms: c.assertion.ttl_ms,
        half_life_ms: c.assertion.half_life_ms,
        decay_factor: c.decay,
        score: c.composite_score,
        tokens,
        quote: c.assertion.grounding.quote_text().map(|s| s.to_string()),
        source_ids: c.assertion.source_ids.clone(),
        clause_anchor: c.assertion.clause_anchor.clone(),
        needs_recheck: c.assertion.needs_recheck.clone(),
        premise_tainted: c.assertion.premise_tainted.clone(),
    }
}
