//! Conflict-Tolerant 3-Way Branch Merge using Commit DAG LCA + Prolly Merkle Diffs.
//!
//! Instead of forcing all concurrent branch collisions into `SERIALIZATION FAILURE` or silent
//! `LAST-WRITE-WINS`, WitnessDB resolves concurrent edits per-KeySpec `MergePolicy`:
//! - `StrictAbort`: aborts merge on any concurrent contradiction.
//! - `MaterializeDispute`: keeps BOTH assertions `InEffect` and atomically creates symmetric
//!   conflict links so zero information is lost and readers immediately see `DISPUTED`!
//! - `CrdtCounter`: computes additive numeric delta `base + (target - base) + (source - base)`.
//! - `CrdtAddSet`: merges union of list elements cleanly.
//! - `LatestAxiomatic`: newer `tx_time_ms` supersedes older cleanly.

use std::collections::{BTreeMap, HashMap};

use crate::engine::crystallize::index_document_tokens;
use crate::engine::resolver::{load_all_assertions, load_key_specs};
use crate::hash::ContentHash;
use crate::json::Json;
use crate::model::{Assertion, MergePolicy, SourceArtifact, Status, Value};
use crate::storage::{DiffEntry, ProllyTree};

#[derive(Clone, Debug)]
pub struct MergeConflict {
    pub entity: String,
    pub attribute: String,
    pub target_row: String,
    pub source_row: String,
    pub resolution: String,
}

impl MergeConflict {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("attribute", Json::str(&self.attribute)),
            ("entity", Json::str(&self.entity)),
            ("resolution", Json::str(&self.resolution)),
            ("source_row", Json::str(&self.source_row)),
            ("target_row", Json::str(&self.target_row)),
        ])
    }
}

#[derive(Clone, Debug)]
pub struct MergeReport {
    pub source_branch: String,
    pub target_branch: String,
    pub lca_commit: Option<ContentHash>,
    pub merge_commit: ContentHash,
    pub applied_keys: usize,
    pub conflicts: Vec<MergeConflict>,
}

impl MergeReport {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("applied_keys", Json::Int(self.applied_keys as i64)),
            (
                "conflicts",
                Json::Array(self.conflicts.iter().map(|c| c.to_json()).collect()),
            ),
            (
                "lca_commit",
                self.lca_commit
                    .map(|h| Json::str(h.to_hex()))
                    .unwrap_or(Json::Null),
            ),
            ("merge_commit", Json::str(self.merge_commit.to_hex())),
            ("source_branch", Json::str(&self.source_branch)),
            ("target_branch", Json::str(&self.target_branch)),
        ])
    }
}

/// Compute a 3-way merged ProllyTree from `(lca_tree, target_tree, source_tree)`.
pub fn three_way_merge(
    lca_tree: &ProllyTree,
    target_tree: &ProllyTree,
    source_tree: &ProllyTree,
) -> Result<(ProllyTree, usize, Vec<MergeConflict>), String> {
    let mut edits: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
    let (applied_keys, conflicts) =
        compute_epistemic_merge_edits(lca_tree, target_tree, source_tree, &mut edits)?;
    let merged_tree = target_tree.apply_batch(&edits)?;
    Ok((merged_tree, applied_keys, conflicts))
}

/// Compute 3-way epistemic, source-artifact, BM25, causal/conflict index, and `meta/seq` merge
/// edits into `edits` (ignoring `rel/*` relational keys so `RelationalDB::merge_branch` can
/// atomically merge BOTH relational and epistemic state in ONE single Prolly Tree commit!).
pub fn compute_epistemic_merge_edits(
    lca_tree: &ProllyTree,
    target_tree: &ProllyTree,
    source_tree: &ProllyTree,
    edits: &mut BTreeMap<Vec<u8>, Option<Vec<u8>>>,
) -> Result<(usize, Vec<MergeConflict>), String> {
    let before_len = edits.len();
    let source_diff = lca_tree.diff(source_tree)?;
    let target_diff = lca_tree.diff(target_tree)?;

    let target_changed_keys: HashMap<Vec<u8>, DiffEntry> = target_diff
        .into_iter()
        .map(|d| (diff_key(&d).to_vec(), d))
        .collect();

    // Load key specs from both target and source.
    let mut key_specs = load_key_specs(target_tree)?;
    for (k, v) in load_key_specs(source_tree)? {
        key_specs.entry(k).or_insert(v);
    }

    // Index active assertions on target by (entity, attribute) to detect semantic collisions
    // even when branches assigned different assertion IDs!
    let target_assertions = load_all_assertions(target_tree)?;
    let mut target_by_ea: HashMap<(String, String), Vec<Assertion>> = HashMap::new();
    for a in &target_assertions {
        if a.status == Status::InEffect {
            target_by_ea
                .entry((a.entity.clone(), a.attribute.clone()))
                .or_default()
                .push(a.clone());
        }
    }

    let lca_assertions = load_all_assertions(lca_tree)?;
    let mut lca_by_ea: HashMap<(String, String), Assertion> = HashMap::new();
    for a in lca_assertions {
        if a.status == Status::InEffect {
            lca_by_ea.insert((a.entity.clone(), a.attribute.clone()), a);
        }
    }

    let mut conflicts = Vec::new();
    let mut id_remap: HashMap<String, String> = HashMap::new();

    // Pre-scan for ID collisions on `a/` where both branches independently allocated the same ID
    // for different content: deterministically namespace the source branch's colliding ID!
    let mut next_suffix = 1usize;
    for entry in &source_diff {
        let key = diff_key(entry);
        if key.starts_with(b"a/") && target_changed_keys.contains_key(key) {
            if let (Some(sv), Some(tv)) = (diff_after(entry), diff_after(&target_changed_keys[key]))
            {
                if sv != tv {
                    let old_id = String::from_utf8_lossy(&key[2..]).to_string();
                    let new_id = format!("{}-m{}", old_id, next_suffix);
                    next_suffix += 1;
                    id_remap.insert(old_id, new_id);
                }
            }
        }
    }

    // Apply all non-assertion, non-relational keys from source_diff cleanly (sources, keyspecs,
    // witnesses, BM25 tokens, doclens, watches, gaps, procedures, precedence, etc.)
    for entry in &source_diff {
        let key = diff_key(entry);
        if key.starts_with(b"rel/") || key.starts_with(b"a/") || key.starts_with(b"meta/seq") {
            continue;
        }
        // Immutable canonical source content check: identical hash merges cleanly, divergent hash aborts!
        if key.starts_with(b"src/") {
            if let (Some(sv), Some(tv)) = (
                diff_after(entry),
                target_tree.get(key)?,
            ) {
                if sv != tv.as_slice() {
                    let src_s = SourceArtifact::from_json(&Json::parse(
                        std::str::from_utf8(sv).map_err(|e| e.to_string())?,
                    )?)?;
                    let tgt_s = SourceArtifact::from_json(&Json::parse(
                        std::str::from_utf8(&tv).map_err(|e| e.to_string())?,
                    )?)?;
                    if src_s.content_hash != tgt_s.content_hash {
                        return Err(format!(
                            "MERGE_ABORTED: source '{}' has conflicting immutable content hashes (target={}, source={})",
                            src_s.id,
                            tgt_s.content_hash.short(),
                            src_s.content_hash.short()
                        ));
                    }
                }
            }
        }
        match entry {
            DiffEntry::Added { key, value } | DiffEntry::Modified { key, after: value, .. } => {
                // Skip raw `tok/`/`doclen/` for remapped assertion IDs — re-indexed cleanly below!
                if is_remapped_assertion_bm25_key(key, &id_remap) {
                    continue;
                }
                if let Some(remapped_key) = remap_index_key(key, &id_remap) {
                    edits.insert(remapped_key, Some(value.clone()));
                } else {
                    edits.insert(key.clone(), Some(value.clone()));
                }
            }
            DiffEntry::Removed { key, .. } => {
                if !target_changed_keys.contains_key(key) {
                    edits.insert(key.clone(), None);
                }
            }
        }
    }

    // Apply assertion additions/modifications with policy-driven conflict resolution!
    for entry in &source_diff {
        let key = diff_key(entry);
        if !key.starts_with(b"a/") {
            continue;
        }
        let Some(after_bytes) = diff_after(entry) else {
            continue;
        };
        let s = std::str::from_utf8(after_bytes).map_err(|e| e.to_string())?;
        let mut src_a = Assertion::from_json(&Json::parse(s)?)?;
        let was_remapped = if let Some(new_id) = id_remap.get(&src_a.id) {
            src_a.id = new_id.clone();
            true
        } else {
            false
        };
        // Remap internal edge references if any referenced ID from source branch was remapped
        for r in &mut src_a.derived_from {
            if let Some(m) = id_remap.get(r) {
                *r = m.clone();
            }
        }
        for r in &mut src_a.conflicts_with {
            if let Some(m) = id_remap.get(r) {
                *r = m.clone();
            }
        }
        for r in &mut src_a.replaces {
            if let Some(m) = id_remap.get(r) {
                *r = m.clone();
            }
        }
        for r in &mut src_a.replaced_by {
            if let Some(m) = id_remap.get(r) {
                *r = m.clone();
            }
        }
        if was_remapped {
            index_document_tokens(
                edits,
                &format!("a:{}", src_a.id),
                &format!(
                    "{} {} {} {}",
                    src_a.entity,
                    src_a.attribute,
                    src_a.claim,
                    src_a.particulars.as_deref().unwrap_or("")
                ),
            );
        }

        // Check if target ALSO concurrently modified/added an InEffect assertion on the same (entity, attr)
        let ea = (src_a.entity.clone(), src_a.attribute.clone());
        let mut handled_collision = false;

        if src_a.status == Status::InEffect {
            if let Some(target_rows) = target_by_ea.get(&ea) {
                for t_row in target_rows {
                    if t_row.id == src_a.id {
                        continue;
                    }
                    // Did target change this (entity, attr) relative to LCA, or differ in value?
                    let target_changed_this = target_changed_keys
                        .contains_key(format!("a/{}", t_row.id).as_bytes());
                    let values_differ = !t_row.value.equals_loose(&src_a.value)
                        || t_row.polarity != src_a.polarity;

                    if target_changed_this && values_differ {
                        let policy = src_a
                            .key_spec
                            .as_ref()
                            .or(t_row.key_spec.as_ref())
                            .and_then(|ks| key_specs.get(ks))
                            .map(|ks| ks.merge_policy)
                            .unwrap_or(MergePolicy::MaterializeDispute);

                        match policy {
                            MergePolicy::StrictAbort => {
                                return Err(format!(
                                    "MERGE_ABORTED (StrictAbort): concurrent conflicting writes on {}.{} (target {} = {}, source {} = {})",
                                    ea.0, ea.1, t_row.id, t_row.value, src_a.id, src_a.value
                                ));
                            }
                            MergePolicy::MaterializeDispute => {
                                // Keep BOTH rows InEffect and link symmetric conflict edges!
                                let mut t_updated = t_row.clone();
                                if !t_updated.conflicts_with.contains(&src_a.id) {
                                    t_updated.conflicts_with.push(src_a.id.clone());
                                }
                                if !src_a.conflicts_with.contains(&t_updated.id) {
                                    src_a.conflicts_with.push(t_updated.id.clone());
                                }
                                put_assertion_with_indexes(edits, &t_updated, &key_specs);
                                put_assertion_with_indexes(edits, &src_a, &key_specs);
                                edits.insert(
                                    format!("idx/conf/{}\0{}", t_updated.id, src_a.id).into_bytes(),
                                    Some(Vec::new()),
                                );
                                edits.insert(
                                    format!("idx/conf/{}\0{}", src_a.id, t_updated.id).into_bytes(),
                                    Some(Vec::new()),
                                );
                                conflicts.push(MergeConflict {
                                    entity: ea.0.clone(),
                                    attribute: ea.1.clone(),
                                    target_row: t_updated.id,
                                    source_row: src_a.id.clone(),
                                    resolution: "materialized_dispute".to_string(),
                                });
                                handled_collision = true;
                                break;
                            }
                            MergePolicy::CrdtCounter => {
                                let base_v = lca_by_ea
                                    .get(&ea)
                                    .and_then(|b| b.value.as_f64())
                                    .unwrap_or(0.0);
                                let tv = t_row.value.as_f64().unwrap_or(0.0);
                                let sv = src_a.value.as_f64().unwrap_or(0.0);
                                let merged_num = base_v + (tv - base_v) + (sv - base_v);
                                let mut merged_row = t_row.clone();
                                merged_row.value = if merged_num.fract() == 0.0
                                    && matches!(t_row.value, Value::Int(_))
                                    && matches!(src_a.value, Value::Int(_))
                                {
                                    Value::Int(merged_num as i64)
                                } else {
                                    Value::Float(merged_num)
                                };
                                merged_row.claim = format!(
                                    "{} {} is {} (CRDT counter merge).",
                                    ea.0, ea.1, merged_row.value
                                );
                                put_assertion_with_indexes(edits, &merged_row, &key_specs);
                                conflicts.push(MergeConflict {
                                    entity: ea.0.clone(),
                                    attribute: ea.1.clone(),
                                    target_row: t_row.id.clone(),
                                    source_row: src_a.id.clone(),
                                    resolution: format!("crdt_counter={}", merged_row.value),
                                });
                                handled_collision = true;
                                break;
                            }
                            MergePolicy::CrdtAddSet => {
                                let mut union = match &t_row.value {
                                    Value::List(xs) => xs.clone(),
                                    other => vec![other.clone()],
                                };
                                let src_items = match &src_a.value {
                                    Value::List(xs) => xs.clone(),
                                    other => vec![other.clone()],
                                };
                                for item in src_items {
                                    if !union.iter().any(|u| u.equals_loose(&item)) {
                                        union.push(item);
                                    }
                                }
                                let mut merged_row = t_row.clone();
                                merged_row.value = Value::List(union);
                                merged_row.claim = format!(
                                    "{} {} is {} (CRDT add-set merge).",
                                    ea.0, ea.1, merged_row.value
                                );
                                put_assertion_with_indexes(edits, &merged_row, &key_specs);
                                conflicts.push(MergeConflict {
                                    entity: ea.0.clone(),
                                    attribute: ea.1.clone(),
                                    target_row: t_row.id.clone(),
                                    source_row: src_a.id.clone(),
                                    resolution: "crdt_add_set_union".to_string(),
                                });
                                handled_collision = true;
                                break;
                            }
                            MergePolicy::LatestAxiomatic => {
                                let (winner, mut loser) = if src_a.clocks.tx_time_ms
                                    >= t_row.clocks.tx_time_ms
                                {
                                    (src_a.clone(), t_row.clone())
                                } else {
                                    (t_row.clone(), src_a.clone())
                                };
                                let mut w = winner;
                                loser.status = Status::Replaced;
                                if !loser.replaced_by.contains(&w.id) {
                                    loser.replaced_by.push(w.id.clone());
                                }
                                if !w.replaces.contains(&loser.id) {
                                    w.replaces.push(loser.id.clone());
                                }
                                put_assertion_with_indexes(edits, &loser, &key_specs);
                                put_assertion_with_indexes(edits, &w, &key_specs);
                                edits.insert(
                                    format!("idx/repl_by/{}\0{}", loser.id, w.id).into_bytes(),
                                    Some(Vec::new()),
                                );
                                conflicts.push(MergeConflict {
                                    entity: ea.0.clone(),
                                    attribute: ea.1.clone(),
                                    target_row: t_row.id.clone(),
                                    source_row: src_a.id.clone(),
                                    resolution: format!("latest_axiomatic_winner={}", w.id),
                                });
                                handled_collision = true;
                                break;
                            }
                        }
                    }
                }
            }
        }

        if !handled_collision {
            put_assertion_with_indexes(edits, &src_a, &key_specs);
        }
    }

    // Monotonic max-merge of `meta/seq` counters so future ID allocations never collide!
    merge_seq_counters(target_tree, source_tree, edits)?;

    let applied_keys = edits.len().saturating_sub(before_len);
    Ok((applied_keys, conflicts))
}

pub fn put_assertion_with_indexes(
    edits: &mut BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    a: &Assertion,
    key_specs: &HashMap<String, crate::model::KeySpec>,
) {
    let key = format!("a/{}", a.id).into_bytes();
    let val = a.to_json().to_compact_string().into_bytes();
    edits.insert(key, Some(val));
    edits.insert(
        format!("idx/ea/{}\0{}\0{}", a.entity, a.attribute, a.id).into_bytes(),
        Some(Vec::new()),
    );
    for src_id in &a.source_ids {
        edits.insert(
            format!("idx/src/{}\0{}", src_id, a.id).into_bytes(),
            Some(Vec::new()),
        );
    }
    if let Some(ref ks_name) = a.key_spec {
        if let Some(ks) = key_specs.get(ks_name) {
            if let Some(tuple) = ks.compute_tuple(a) {
                edits.insert(
                    format!("idx/key/{}\0{}\0{}", ks.name, tuple, a.id).into_bytes(),
                    Some(Vec::new()),
                );
            }
        }
    }
    for parent in &a.derived_from {
        edits.insert(
            format!("idx/dep/{}\0{}", parent, a.id).into_bytes(),
            Some(Vec::new()),
        );
    }
    for rep in &a.replaced_by {
        edits.insert(
            format!("idx/repl_by/{}\0{}", a.id, rep).into_bytes(),
            Some(Vec::new()),
        );
    }
    for conf in &a.conflicts_with {
        edits.insert(
            format!("idx/conf/{}\0{}", a.id, conf).into_bytes(),
            Some(Vec::new()),
        );
        edits.insert(
            format!("idx/conf/{}\0{}", conf, a.id).into_bytes(),
            Some(Vec::new()),
        );
    }
    if a.needs_recheck.is_some() {
        edits.insert(
            format!("idx/recheck/{}", a.id).into_bytes(),
            Some(Vec::new()),
        );
    }
    let is_live = a.status == Status::InEffect
        && a.replaced_by.is_empty()
        && !matches!(
            a.lifecycle,
            Some(crate::model::LifecycleState::Superseded | crate::model::LifecycleState::Archived)
        );
    if a.memory_tier == Some(crate::model::MemoryTier::Pinned)
        || a.evidence_level == Some(crate::model::EvidenceLevel::Declared)
        || a.evidence_type == Some(crate::model::EvidenceType::Declared)
    {
        if is_live {
            edits.insert(format!("idx/pin/{}", a.id).into_bytes(), Some(Vec::new()));
        } else {
            edits.insert(format!("idx/pin/{}", a.id).into_bytes(), None);
        }
    }
    if !a.watch_globs.is_empty() {
        if is_live {
            edits.insert(
                format!("idx/watch_glob/{}", a.id).into_bytes(),
                Some(Vec::new()),
            );
        } else {
            edits.insert(format!("idx/watch_glob/{}", a.id).into_bytes(), None);
        }
    }
    if let Some(et) = a.evidence_type {
        edits.insert(
            format!("idx/evtype/{}\0{}", et.as_str(), a.id).into_bytes(),
            Some(Vec::new()),
        );
    }
    if let Some(ref scope) = a.memory_scope {
        edits.insert(
            format!("idx/scope/{}\0{}", scope, a.id).into_bytes(),
            Some(Vec::new()),
        );
    }
    if let Some(ref topic) = a.topic {
        if !topic.is_empty() {
            let k = format!("idx/topic/{}\0{}", topic, a.id).into_bytes();
            if is_live {
                edits.insert(k, Some(Vec::new()));
            } else {
                edits.insert(k, None);
            }
        }
    }
}

fn merge_seq_counters(
    target_tree: &ProllyTree,
    source_tree: &ProllyTree,
    edits: &mut BTreeMap<Vec<u8>, Option<Vec<u8>>>,
) -> Result<(), String> {
    let mut merged: BTreeMap<String, i64> = BTreeMap::new();
    let mut had_any = false;
    for tree in [target_tree, source_tree] {
        if let Some(bytes) = tree.get(b"meta/seq")? {
            had_any = true;
            if let Ok(s) = std::str::from_utf8(&bytes) {
                if let Ok(j) = Json::parse(s) {
                    if let Some(obj) = j.as_object() {
                        for (k, v) in obj {
                            let n = v.as_i64().unwrap_or(0);
                            let entry = merged.entry(k.clone()).or_insert(0);
                            if n > *entry {
                                *entry = n;
                            }
                        }
                    }
                }
            }
        }
    }
    if had_any {
        let mut obj = BTreeMap::new();
        for (k, v) in merged {
            obj.insert(k, Json::Int(v));
        }
        edits.insert(
            b"meta/seq".to_vec(),
            Some(Json::Object(obj).to_compact_string().into_bytes()),
        );
    }
    Ok(())
}

fn is_remapped_assertion_bm25_key(key: &[u8], remap: &HashMap<String, String>) -> bool {
    if remap.is_empty() {
        return false;
    }
    let Ok(s) = std::str::from_utf8(key) else {
        return false;
    };
    if let Some(doc_id) = s.strip_prefix("doclen/a:") {
        return remap.contains_key(doc_id);
    }
    if let Some(rest) = s.strip_prefix("tok/") {
        if let Some((_, doc)) = rest.split_once('\0') {
            if let Some(aid) = doc.strip_prefix("a:") {
                return remap.contains_key(aid);
            }
        }
    }
    false
}

fn diff_key(d: &DiffEntry) -> &[u8] {
    match d {
        DiffEntry::Added { key, .. }
        | DiffEntry::Removed { key, .. }
        | DiffEntry::Modified { key, .. } => key.as_slice(),
    }
}

fn diff_after(d: &DiffEntry) -> Option<&[u8]> {
    match d {
        DiffEntry::Added { value, .. } => Some(value.as_slice()),
        DiffEntry::Modified { after, .. } => Some(after.as_slice()),
        DiffEntry::Removed { .. } => None,
    }
}

fn remap_index_key(key: &[u8], remap: &HashMap<String, String>) -> Option<Vec<u8>> {
    if remap.is_empty() {
        return None;
    }
    let s = std::str::from_utf8(key).ok()?;
    for (old_id, new_id) in remap {
        let suffix = format!("\0{}", old_id);
        if s.ends_with(&suffix) {
            let replaced = format!("{}\0{}", &s[..s.len() - suffix.len()], new_id);
            return Some(replaced.into_bytes());
        }
    }
    None
}
