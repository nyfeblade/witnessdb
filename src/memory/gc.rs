//! Archiving & Bloat Control (`witness gc`).
//!
//! Moves superseded (`Replaced`), rejected, and TTL-expired (non-`Declared`) claims cleanly
//! out of active recall indexes (`idx/ea/*`, `idx/pin/*`, `idx/watch_glob/*`, `idx/scope/*`,
//! `idx/evtype/*`, `idx/recheck/*`, `tok/*`, `doclen/*`) by marking `lifecycle = Archived`,
//! while **preserving `a/<id>` and 100% of historical Merkle Commit DAG snapshots** so
//! `AS OF COMMIT` and `AUDIT BELIEF` remain completely intact.

use std::collections::BTreeMap;

use crate::engine::resolver::load_all_assertions;
use crate::engine::WitnessDB;
use crate::json::Json;
use crate::memory::capture::{
    prune_captured_events, EventPruneReport, DEFAULT_EVENT_MAX_BYTES, DEFAULT_EVENT_RETENTION_MS,
};
use crate::memory::topics::UNSORTED_TOPIC;
use crate::model::{EvidenceLevel, EvidenceType, FreshnessState, LifecycleState, Status};
use crate::storage::repo::now_ms;

/// Summary report returned by `witness gc`.
#[derive(Clone, Debug)]
pub struct MemoryGcReport {
    pub scanned_assertions: usize,
    pub archived_count: usize,
    pub archived_claim_ids: Vec<String>,
    pub index_keys_pruned: usize,
    pub unsorted_expired_archived_count: usize,
    pub unsorted_pending_count: usize,
    pub unsorted_pending_ids: Vec<String>,
    pub event_prune: EventPruneReport,
    pub dry_run: bool,
}

impl MemoryGcReport {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            (
                "archived_claim_ids",
                Json::Array(self.archived_claim_ids.iter().map(Json::str).collect()),
            ),
            ("archived_count", Json::Int(self.archived_count as i64)),
            ("dry_run", Json::Bool(self.dry_run)),
            ("event_prune", self.event_prune.to_json()),
            ("index_keys_pruned", Json::Int(self.index_keys_pruned as i64)),
            (
                "scanned_assertions",
                Json::Int(self.scanned_assertions as i64),
            ),
            (
                "unsorted_expired_archived_count",
                Json::Int(self.unsorted_expired_archived_count as i64),
            ),
            (
                "unsorted_pending_count",
                Json::Int(self.unsorted_pending_count as i64),
            ),
            (
                "unsorted_pending_ids",
                Json::Array(self.unsorted_pending_ids.iter().map(Json::str).collect()),
            ),
        ])
    }
}

/// Archive superseded, rejected, and TTL-expired claims out of active recall indexes while
/// keeping full immutable assertion records and commit history intact, AND enforce the Layer 1
/// rolling event retention cap (default: 14 days OR 100 MB per repo).
pub fn gc_archive_stale_claims(
    db: &mut WitnessDB,
    dry_run: bool,
    as_of_ms: Option<u64>,
) -> Result<MemoryGcReport, String> {
    gc_archive_stale_claims_with_limits(
        db,
        dry_run,
        as_of_ms,
        DEFAULT_EVENT_RETENTION_MS,
        DEFAULT_EVENT_MAX_BYTES,
    )
}

/// Same as [`gc_archive_stale_claims`], with configurable Layer 1 rolling retention limits.
pub fn gc_archive_stale_claims_with_limits(
    db: &mut WitnessDB,
    dry_run: bool,
    as_of_ms: Option<u64>,
    event_max_age_ms: u64,
    event_max_bytes: u64,
) -> Result<MemoryGcReport, String> {
    db.refresh_from_disk()?;
    let eval_now = as_of_ms.unwrap_or_else(now_ms);
    let event_prune = if let Some(dir) = db.repo().root_dir() {
        prune_captured_events(dir, event_max_age_ms, event_max_bytes, dry_run, Some(eval_now))?
    } else {
        EventPruneReport {
            max_age_ms: event_max_age_ms,
            max_bytes: event_max_bytes,
            dry_run,
            ..Default::default()
        }
    };
    let _wlock = db.repo_mut().acquire_write_lock()?;
    let tree = db.current_tree()?;
    let all = load_all_assertions(&tree)?;
    let scanned_assertions = all.len();

    let mut to_archive = Vec::new();
    let mut unsorted_expired_archived_count = 0usize;
    let mut unsorted_pending_ids: Vec<String> = Vec::new();

    for a in all {
        if a.lifecycle == Some(LifecycleState::Archived) {
            continue;
        }
        let st = a.effective_epistemic_state(eval_now);
        let is_declared = a.effective_evidence_type() == EvidenceType::Declared
            || a.evidence_level == Some(EvidenceLevel::Declared);
        let should_archive = !is_declared
            && (matches!(a.status, Status::Replaced | Status::Rejected)
                || st.lifecycle == LifecycleState::Superseded
                || st.freshness == FreshnessState::Expired);
        if should_archive {
            if a.effective_topic() == UNSORTED_TOPIC && st.freshness == FreshnessState::Expired {
                unsorted_expired_archived_count += 1;
            }
            to_archive.push(a);
        } else if st.lifecycle == LifecycleState::Active && a.effective_topic() == UNSORTED_TOPIC {
            unsorted_pending_ids.push(a.id.clone());
        }
    }
    unsorted_pending_ids.sort();
    let unsorted_pending_count = unsorted_pending_ids.len();

    let archived_claim_ids: Vec<String> = to_archive.iter().map(|a| a.id.clone()).collect();
    if to_archive.is_empty() {
        return Ok(MemoryGcReport {
            scanned_assertions,
            archived_count: 0,
            archived_claim_ids: Vec::new(),
            index_keys_pruned: 0,
            unsorted_expired_archived_count: 0,
            unsorted_pending_count,
            unsorted_pending_ids,
            event_prune,
            dry_run,
        });
    }

    let mut edits: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
    let mut index_keys_pruned = 0usize;

    // Build set of archived IDs so we can prune all active recall/BM25 index keys cleanly in one pass.
    let archived_set: std::collections::HashSet<&str> =
        archived_claim_ids.iter().map(|s| s.as_str()).collect();

    for mut a in to_archive {
        let id = a.id.clone();
        // Remove active recall index entries for this claim.
        let direct_keys = vec![
            format!("idx/ea/{}\0{}\0{}", a.entity, a.attribute, id).into_bytes(),
            format!("idx/pin/{}", id).into_bytes(),
            format!("idx/recheck/{}", id).into_bytes(),
            format!("idx/evtype/{}\0{}", a.effective_evidence_type().as_str(), id).into_bytes(),
            format!("doclen/a:{}", id).into_bytes(),
        ];
        for k in direct_keys {
            if tree.get(&k)?.is_some() {
                edits.insert(k, None);
                index_keys_pruned += 1;
            }
        }
        if let Some(ref sc) = a.memory_scope {
            let k = format!("idx/scope/{}\0{}", sc, id).into_bytes();
            if tree.get(&k)?.is_some() {
                edits.insert(k, None);
                index_keys_pruned += 1;
            }
        }
        if let Some(ref topic) = a.topic {
            let k = format!("idx/topic/{}\0{}", topic, id).into_bytes();
            if tree.get(&k)?.is_some() {
                edits.insert(k, None);
                index_keys_pruned += 1;
            }
        }
        for g in &a.watch_globs {
            let k = format!("idx/watch_glob/{}\0{}", g, id).into_bytes();
            if tree.get(&k)?.is_some() {
                edits.insert(k, None);
                index_keys_pruned += 1;
            }
        }
        // Preserve full assertion history under `a/<id>` marked `lifecycle = Archived`.
        a.lifecycle = Some(LifecycleState::Archived);
        edits.insert(
            format!("a/{}", id).into_bytes(),
            Some(a.to_json().to_compact_string().into_bytes()),
        );
    }

    // Prune BM25 postings (`tok/<term>\0a:<id>`) for archived assertions so active recall stays fast.
    for (k, _) in tree.scan_prefix(b"tok/")? {
        if let Some(nul) = k.iter().rposition(|&b| b == 0) {
            let doc_id = String::from_utf8_lossy(&k[nul + 1..]);
            if let Some(aid) = doc_id.strip_prefix("a:") {
                if archived_set.contains(aid) {
                    edits.insert(k, None);
                    index_keys_pruned += 1;
                }
            }
        }
    }

    let archived_count = archived_claim_ids.len();
    if !dry_run {
        let new_tree = tree.apply_batch(&edits)?;
        let branch = db.current_branch().to_string();
        db.repo_mut().commit_on(
            &branch,
            &new_tree,
            Vec::new(),
            "witness-gc",
            "System",
            &format!(
                "gc: archived {} superseded/expired claim(s) and pruned {} index keys",
                archived_count, index_keys_pruned
            ),
        )?;
    }

    Ok(MemoryGcReport {
        scanned_assertions,
        archived_count,
        archived_claim_ids,
        index_keys_pruned,
        unsorted_expired_archived_count,
        unsorted_pending_count,
        unsorted_pending_ids,
        event_prune,
        dry_run,
    })
}
