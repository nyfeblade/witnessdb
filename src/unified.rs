//! Unified v1/v3 Harness Seam (`WitnessHarness`).
//!
//! Exposes BOTH the v3 relational/SQL/vector/DBSP engine AND the v1 epistemic engine
//! (canonical `SourceRef` artifacts, transactional BM25 search, 5-stage Proof Witnesses with
//! resolved source hashes, causal/conflict/supersession edges `idx/dep/*`, `idx/conf/*`,
//! `idx/repl_by/*`, and bounded BFS graph walks) over **ONE shared `ConcurrentRelationalDB` /
//! `TieredStore` / Prolly Tree / Commit DAG** — so a caller never has to juggle WQL and SQL
//! or split state across two databases!

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::Ordering;

use crate::crypto::{DecryptedPayload, ShredReceipt};
use crate::engine::audit::{build_forensic_audit_certificate, ForensicAuditCertificate};
use crate::engine::causal::{evaluate_watches, propagate_taint, TaintReport};
use crate::engine::commit::{
    build_assertion, compute_clause_anchor_for_assertion, load_source,
    validate_maintainer_conflict, validate_maintainer_replacement,
    validate_new_assertion_with_keystore, validate_reviewer_accept, CommitError, ProposalInput,
};
use crate::engine::crystallize::{index_document_tokens, search_bm25, SearchHit};
use crate::engine::db::next_id;
use crate::engine::graph::{
    edges_for_node, walk_graph, EdgeKind, GraphEdge, GraphWalkOptions, GraphWalkResult,
};
use crate::engine::merge::put_assertion_with_indexes;
use crate::engine::resolver::{
    load_all_assertions, load_assertion, load_key_specs, resolve, QueryContext, ResolutionResult,
};
use crate::engine::world::{
    compute_world_health, plan_resolve_recheck, plan_source_supersede_ripple,
    RecheckResolutionReport, WorldHealthReport, WorldRippleReport,
};
use crate::enterprise::{AuditEntry, AuthPrincipal};
use crate::hash::ContentHash;
use crate::json::Json;
use crate::memory::{
    plan_recategorize_edits, promote_in_single_harness, recall_single_tree, resolve_topic_in_tree,
    store_id_from_seed, summarize_topics_in_tree, MemoryClaimInput, MemoryError, MemoryMeta,
    MountInfo, PromoteReport, RecategorizeReport, RecallRequest, RecallResult, TopicSummary,
};
use crate::model::{
    AgreementState, Assertion, Clearance, CommitLane, Confidentiality, EvidenceLevel, EvidenceType,
    FreshnessState, Label, LifecycleState, MountAccess, RecheckVerdict, ResolvedSourceRef, Role,
    ScopeKind, SourceArtifact, SourceRef, SourceType, Status, TriState, Value, WatchSpec,
};
use crate::relational::{
    ConcurrentRelationalDB, GroupCommitHandle, MetricsSnapshot, OccError, RelationalDB,
    RelationalMergeReport, SessionState, Transaction, VectorHit,
};
use crate::relational::ivm::IvmDeltaEvent;
use crate::sql::{execute_sql, SqlError, SqlResultSet};
use crate::storage::repo::now_ms;

/// A 5-stage epistemic `ResolutionResult` paired with its resolved canonical `SourceArtifact`
/// references (`repo:path@commit`, `adr:id`, `run:id`, `eval:id` + SHA-256 `content_hash`).
#[derive(Clone, Debug)]
pub struct ProofBundle {
    pub resolution: ResolutionResult,
    pub resolved_sources: Vec<ResolvedSourceRef>,
}

impl ProofBundle {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("resolution", self.resolution.to_json()),
            (
                "resolved_sources",
                Json::Array(self.resolved_sources.iter().map(|s| s.to_json()).collect()),
            ),
        ])
    }
}

/// Single-handle unified database seam for Rust harnesses:
/// - SQL + binary tables + schema lenses + DBSP views/invariants + transactional vectors (v3)
/// - Canonical `SourceRef` blobs + BM25 search + Proof Witnesses + bounded causal/conflict BFS (v1)
/// All stored atomically inside one shared Prolly Tree and branch DAG.
pub struct WitnessHarness {
    db: ConcurrentRelationalDB,
    session: SessionState,
}

impl WitnessHarness {
    pub fn in_memory() -> Result<Self, String> {
        Ok(Self {
            db: ConcurrentRelationalDB::in_memory()?,
            session: SessionState::default(),
        })
    }

    pub fn open_disk(dir: impl AsRef<Path>) -> Result<Self, String> {
        Ok(Self {
            db: ConcurrentRelationalDB::open_disk(dir)?,
            session: SessionState::default(),
        })
    }

    pub fn from_db(db: ConcurrentRelationalDB) -> Self {
        Self {
            db,
            session: SessionState::default(),
        }
    }

    pub fn db(&self) -> &ConcurrentRelationalDB {
        &self.db
    }

    pub fn session(&self) -> &SessionState {
        &self.session
    }

    pub fn session_mut(&mut self) -> &mut SessionState {
        &mut self.session
    }

    pub fn current_branch(&self) -> &str {
        &self.session.branch
    }

    /// Execute any v3 SQL statement (including `SEARCH BM25`, `WITNESS`, `GRAPH WALK`,
    /// `BRANCH`, `AS OF COMMIT`, `EVOLVE`, `CREATE INCREMENTAL VIEW`, `<->` vectors).
    pub fn sql(&mut self, query: &str) -> Result<Vec<SqlResultSet>, SqlError> {
        execute_sql(&self.db, &mut self.session, query)
    }

    /// O(1) copy-on-write branch fork covering BOTH SQL tables/vectors AND epistemic sources/graph!
    pub fn fork_branch(&mut self, new_branch: &str) -> Result<ContentHash, String> {
        let mut guard = self.db.write()?;
        let _wlock = guard.store_mut().repo_mut().acquire_write_lock()?;
        if guard.current_branch() != self.session.branch {
            guard.checkout(&self.session.branch)?;
        }
        guard.fork_branch(Some(&self.session.branch), new_branch)
    }

    pub fn use_branch(&mut self, branch: &str) -> Result<(), String> {
        let mut guard = self.db.write()?;
        let _wlock = guard.store_mut().repo_mut().acquire_write_lock()?;
        guard.checkout(branch)?;
        self.session.branch = branch.to_string();
        Ok(())
    }

    pub fn merge_branch(
        &mut self,
        source_branch: &str,
        target_branch: Option<&str>,
    ) -> Result<RelationalMergeReport, String> {
        let mut guard = self.db.write()?;
        let _wlock = guard.store_mut().repo_mut().acquire_write_lock()?;
        let dst = target_branch.unwrap_or(&self.session.branch).to_string();
        guard.merge_branch(source_branch, Some(&dst))
    }

    /// Transactional vector similarity search on the active branch.
    pub fn vector_search(
        &self,
        table: &str,
        col: &str,
        query_vec: &[f32],
        top_k: usize,
    ) -> Result<Vec<VectorHit>, String> {
        let guard = self.db.read()?;
        guard.vector_search(
            table,
            col,
            query_vec,
            top_k,
            None,
            &self.session.clearance,
            Some(&self.session.branch),
        )
    }

    /// Register a `SourceArtifact` using a locked canonical `SourceRef` ID
    /// (`repo:<path>@<commit>`, `adr:<id>`, `run:<id>`, `eval:<id>`).
    ///
    /// Enforces immutable content binding: re-registering the exact same `SourceRef` with the
    /// exact same content hash is idempotent; re-registering with different content is rejected.
    /// Automatically indexes the artifact body into the branch's transactional BM25 index!
    pub fn register_source(
        &self,
        source_ref: &SourceRef,
        name: &str,
        url: Option<&str>,
        source_type: Option<SourceType>,
        raw_content: Option<&[u8]>,
        confidentiality: Confidentiality,
        role: Role,
        author: &str,
    ) -> Result<SourceArtifact, CommitError> {
        if !matches!(role, Role::Reviewer | Role::Owner | Role::System) {
            return Err(CommitError::RoleViolation {
                role,
                action: "create source artifact".to_string(),
                detail: "only Reviewer (or Owner/System) creates Source rows".to_string(),
            });
        }
        let mut guard = self.db.write().map_err(CommitError::Storage)?;
        let _wlock = guard
            .store_mut()
            .repo_mut()
            .acquire_write_lock()
            .map_err(CommitError::Storage)?;
        if guard.current_branch() != self.session.branch {
            guard
                .checkout(&self.session.branch)
                .map_err(CommitError::Storage)?;
        }
        let branch = self.session.branch.clone();
        let tree = guard
            .store_mut()
            .branch_tree_checkpointed(&branch)
            .map_err(CommitError::Storage)?;

        let id = source_ref.as_canonical_id();
        let content_hash = match raw_content {
            Some(bytes) if !bytes.is_empty() => guard
                .store()
                .repo()
                .cas()
                .put(bytes)
                .map_err(CommitError::Storage)?,
            _ => ContentHash::ZERO,
        };

        // Immutable content binding on canonical SourceRef IDs!
        if let Some(existing) = load_source(&tree, &id).map_err(CommitError::Storage)? {
            if existing.content_hash == content_hash {
                return Ok(existing);
            }
            return Err(CommitError::InvariantViolation(format!(
                "canonical SourceRef '{}' already bound to content {} (cannot overwrite with {})",
                id,
                existing.content_hash.short(),
                content_hash.short()
            )));
        }

        let resolved_url = url
            .map(|u| u.to_string())
            .unwrap_or_else(|| source_ref.default_url());
        let inferred_trust = crate::model::SourceTrust::infer_from_ref(&id, &resolved_url);
        let src = SourceArtifact {
            id: id.clone(),
            name: name.to_string(),
            url: resolved_url.clone(),
            source_type: source_type.unwrap_or_else(|| source_ref.default_source_type()),
            creator: Some(author.to_string()),
            source_date: None,
            content_hash,
            confidentiality,
            notes: None,
            source_trust: Some(inferred_trust),
        };

        let mut edits = BTreeMap::new();
        edits.insert(
            format!("src/{}", id).into_bytes(),
            Some(src.to_json().to_compact_string().into_bytes()),
        );
        let mut index_text = format!("{} {} {}", id, name, resolved_url);
        if let Some(bytes) = raw_content {
            if !bytes.starts_with(b"WDB_ENV1:") {
                if let Ok(t) = std::str::from_utf8(bytes) {
                    index_text.push(' ');
                    index_text.push_str(t);
                }
            }
        }
        index_document_tokens(&mut edits, &format!("src:{}", id), &index_text);

        guard
            .store_mut()
            .commit_prolly_edits(
                &edits,
                author,
                role.as_str(),
                &format!("register source {} ({})", id, name),
            )
            .map_err(CommitError::Storage)?;
        Ok(src)
    }

    pub fn get_source(&self, id: &str) -> Result<Option<SourceArtifact>, String> {
        let mut guard = self.db.write()?;
        let _rlock = guard.store_mut().repo_mut().acquire_read_lock()?;
        let tree = guard.store_mut().branch_tree_checkpointed(&self.session.branch)?;
        load_source(&tree, id)
    }

    pub fn get_source_body(&self, id: &str) -> Result<Option<Vec<u8>>, String> {
        let mut guard = self.db.write()?;
        let _rlock = guard.store_mut().repo_mut().acquire_read_lock()?;
        let tree = guard.store_mut().branch_tree_checkpointed(&self.session.branch)?;
        let Some(src) = load_source(&tree, id)? else {
            return Ok(None);
        };
        if src.content_hash.is_zero() {
            return Ok(None);
        }
        Ok(Some(guard.store().repo().cas().get(&src.content_hash)?))
    }

    /// Commit an epistemic assertion onto the shared Prolly Tree, updating `idx/ea/*`,
    /// `idx/dep/*`, `idx/conf/*`, `idx/repl_by/*`, and transactional BM25 postings atomically!
    pub fn assert_fact(
        &self,
        input: ProposalInput,
        role: Role,
        author: &str,
    ) -> Result<Assertion, CommitError> {
        self.assert_fact_with_memory_at(input, MemoryMeta::default(), role, author, now_ms())
    }

    /// Commit an epistemic assertion with first-class Memory-State metadata (`claim_state`,
    /// `memory_scope`, `memory_tier`, `ttl_ms`, `half_life_ms`, `last_verified_ms`).
    pub fn assert_fact_with_memory(
        &self,
        input: ProposalInput,
        meta: MemoryMeta,
        role: Role,
        author: &str,
    ) -> Result<Assertion, CommitError> {
        self.assert_fact_with_memory_at(input, meta, role, author, now_ms())
    }

    /// Commit a high-level `MemoryClaimInput` directly into the native Memory-State Engine.
    pub fn commit_memory_claim(
        &self,
        input: MemoryClaimInput,
        role: Role,
        author: &str,
    ) -> Result<Assertion, CommitError> {
        let (prop, meta) = input.into_proposal_and_meta();
        self.assert_fact_with_memory_at(prop, meta, role, author, now_ms())
    }

    /// Commit a `MemoryClaimInput` at an explicit `tx_time_ms` (for deterministic time/decay tests).
    pub fn commit_memory_claim_at(
        &self,
        input: MemoryClaimInput,
        role: Role,
        author: &str,
        tx_time_ms: u64,
    ) -> Result<Assertion, CommitError> {
        let (prop, meta) = input.into_proposal_and_meta();
        self.assert_fact_with_memory_at(prop, meta, role, author, tx_time_ms)
    }

    pub fn assert_fact_with_memory_at(
        &self,
        input: ProposalInput,
        meta: MemoryMeta,
        role: Role,
        author: &str,
        tx_time_ms: u64,
    ) -> Result<Assertion, CommitError> {
        let mut guard = self.db.write().map_err(CommitError::Storage)?;
        let _wlock = guard
            .store_mut()
            .repo_mut()
            .acquire_write_lock()
            .map_err(CommitError::Storage)?;
        if guard.current_branch() != self.session.branch {
            guard
                .checkout(&self.session.branch)
                .map_err(CommitError::Storage)?;
        }
        let branch = self.session.branch.clone();
        let tree = guard
            .store_mut()
            .branch_tree_checkpointed(&branch)
            .map_err(CommitError::Storage)?;
        let ks = self
            .db
            .keystore()
            .lock()
            .map_err(|_| CommitError::Storage("keystore lock poisoned".into()))?;
        let status = validate_new_assertion_with_keystore(
            &tree,
            guard.store().repo().cas(),
            Some(&*ks),
            &input,
            role,
            tx_time_ms,
        )?;
        drop(ks);
        let (id, seq_bytes) = next_id(&tree, "assert", "A").map_err(CommitError::Storage)?;
        let mut assertion = build_assertion(id.clone(), input, status, author.to_string(), tx_time_ms);
        assertion.clause_anchor =
            compute_clause_anchor_for_assertion(&tree, guard.store().repo().cas(), &assertion);

        // Apply first-class Memory-State Engine 4-axis metadata cleanly when supplied.
        let has_mem_meta = meta.evidence.is_some()
            || meta.freshness.is_some()
            || meta.agreement.is_some()
            || meta.lifecycle.is_some()
            || meta.evidence_type.is_some()
            || meta.source_trust.is_some()
            || !meta.watch_globs.is_empty()
            || meta.git_branch.is_some()
            || meta.env.is_some()
            || meta.scope.is_some()
            || meta.tier.is_some()
            || meta.ttl_ms.is_some()
            || meta.half_life_ms.is_some()
            || meta.topic.is_some();
        let mut inherited_untrusted = false;
        for sid in &assertion.source_ids {
            if let Ok(Some(src)) = crate::engine::commit::load_source(&tree, sid) {
                if src.effective_source_trust() == crate::model::SourceTrust::ExternalUntrusted {
                    inherited_untrusted = true;
                    break;
                }
            }
        }
        if has_mem_meta || inherited_untrusted {
            assertion.memory_scope = meta.scope;
            assertion.memory_tier = meta.tier;
            assertion.ttl_ms = meta.ttl_ms;
            assertion.half_life_ms = meta.half_life_ms;
            if let Some(ref raw_topic) = meta.topic {
                let (resolved_topic, _) =
                    resolve_topic_in_tree(&tree, Some(raw_topic.as_str()))
                        .map_err(CommitError::Storage)?;
                assertion.topic = Some(resolved_topic);
            }
            assertion.watch_globs = meta.watch_globs;
            assertion.git_branch = meta.git_branch;
            assertion.env = meta.env;
            assertion.evidence_type = meta.evidence_type;
            assertion.source_trust = if inherited_untrusted {
                Some(crate::model::SourceTrust::ExternalUntrusted)
            } else {
                meta.source_trust
            };

            let ev_type = assertion.effective_evidence_type();
            let resolved_evidence = match meta.evidence {
                Some(ev) => ev,
                None if ev_type == EvidenceType::Declared => EvidenceLevel::Declared,
                None => {
                    if status == Status::Proposed
                        || (!assertion.derived_from.is_empty()
                            && assertion.grounding.quote_text().is_none())
                    {
                        EvidenceLevel::Inferred
                    } else {
                        EvidenceLevel::Verified
                    }
                }
            };
            assertion.evidence_level = Some(resolved_evidence);
            assertion.freshness = Some(meta.freshness.unwrap_or(FreshnessState::Current));
            assertion.agreement = Some(meta.agreement.unwrap_or(AgreementState::Uncontested));
            assertion.lifecycle = Some(meta.lifecycle.unwrap_or(LifecycleState::Active));
            if matches!(
                resolved_evidence,
                EvidenceLevel::Verified | EvidenceLevel::Declared
            ) && status == Status::InEffect
            {
                assertion.last_verified_ms = Some(tx_time_ms);
            }
        }

        let key_specs = load_key_specs(&tree).map_err(CommitError::Storage)?;

        let mut edits = BTreeMap::new();
        edits.insert(b"meta/seq".to_vec(), Some(seq_bytes));
        put_assertion_with_indexes(&mut edits, &assertion, &key_specs);
        index_document_tokens(
            &mut edits,
            &format!("a:{}", assertion.id),
            &format!(
                "{} {} {} {}",
                assertion.entity,
                assertion.attribute,
                assertion.claim,
                assertion.particulars.as_deref().unwrap_or("")
            ),
        );

        guard
            .store_mut()
            .commit_prolly_edits(
                &edits,
                author,
                role.as_str(),
                &format!("assert {} ({}.{})", assertion.id, assertion.entity, assertion.attribute),
            )
            .map_err(CommitError::Storage)?;
        Ok(assertion)
    }

    /// Native token-budgeted recall (`recall` / `FIT <N> TOKENS`) on this harness's active branch!
    /// Also resolves in-DB layered `memory_scope` priority (`session > agent > subproject > project > global`).
    pub fn recall(&self, req: &RecallRequest) -> Result<RecallResult, MemoryError> {
        let mut guard = self.db.write().map_err(MemoryError::Storage)?;
        let _rlock = guard
            .store_mut()
            .repo_mut()
            .acquire_read_lock()
            .map_err(MemoryError::Storage)?;
        let branch = self.session.branch.clone();
        let tree = guard
            .store_mut()
            .branch_tree_checkpointed(&branch)
            .map_err(MemoryError::Storage)?;
        let seed = guard.store().repo().prolly_config().hash_seed;
        let store_id = store_id_from_seed(seed);
        let db_path = guard
            .store()
            .repo()
            .root_dir()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| "memory://local".to_string());
        let cas = guard.store().repo().cas().clone();
        drop(guard);
        let info = MountInfo {
            id: "local".to_string(),
            label: "local".to_string(),
            scope: ScopeKind::Project,
            access: MountAccess::ReadWrite,
            branch,
            db_path,
            store_id,
            priority: ScopeKind::Project.priority(),
        };
        recall_single_tree(&tree, &cas, info, req)
    }

    /// Promote a verified claim upward to a broader scope inside this WitnessDB store.
    pub fn promote_claim(
        &self,
        claim_id: &str,
        target_scope: ScopeKind,
        role: Role,
        author: &str,
    ) -> Result<PromoteReport, MemoryError> {
        promote_in_single_harness(self, claim_id, target_scope, role, author)
    }

    /// Summarize all active free-form topics (plus `unsorted` holding bucket) on the active branch.
    pub fn list_topics(&self, as_of_ms: Option<u64>) -> Result<Vec<TopicSummary>, String> {
        let mut guard = self.db.write()?;
        let _rlock = guard.store_mut().repo_mut().acquire_read_lock()?;
        let branch = self.session.branch.clone();
        let tree = guard.store_mut().branch_tree_checkpointed(&branch)?;
        summarize_topics_in_tree(&tree, as_of_ms)
    }

    /// File an `unsorted` or existing claim into a normalized topic slug in one step.
    pub fn recategorize_claim(
        &self,
        claim_id: &str,
        new_topic: &str,
        role: Role,
        author: &str,
    ) -> Result<RecategorizeReport, String> {
        let mut guard = self.db.write()?;
        let _wlock = guard.store_mut().repo_mut().acquire_write_lock()?;
        if guard.current_branch() != self.session.branch {
            guard.checkout(&self.session.branch)?;
        }
        let branch = self.session.branch.clone();
        let tree = guard.store_mut().branch_tree_checkpointed(&branch)?;
        let (edits, report) = plan_recategorize_edits(&tree, claim_id, new_topic, now_ms())?;
        guard.store_mut().commit_prolly_edits(
            &edits,
            author,
            role.as_str(),
            &format!(
                "recategorize {} ({} -> {})",
                report.claim_id, report.old_topic, report.new_topic
            ),
        )?;
        Ok(report)
    }

    /// Record a symmetric conflict edge (`idx/conf/*`) between two assertions and propagate causal taint.
    pub fn record_conflict(
        &self,
        id_a: &str,
        id_b: &str,
        role: Role,
        author: &str,
    ) -> Result<TaintReport, CommitError> {
        let mut guard = self.db.write().map_err(CommitError::Storage)?;
        let _wlock = guard
            .store_mut()
            .repo_mut()
            .acquire_write_lock()
            .map_err(CommitError::Storage)?;
        if guard.current_branch() != self.session.branch {
            guard
                .checkout(&self.session.branch)
                .map_err(CommitError::Storage)?;
        }
        let branch = self.session.branch.clone();
        let tree = guard
            .store_mut()
            .branch_tree_checkpointed(&branch)
            .map_err(CommitError::Storage)?;
        let mut a = load_assertion(&tree, id_a)
            .map_err(CommitError::Storage)?
            .ok_or_else(|| CommitError::NotFound(id_a.to_string()))?;
        let mut b = load_assertion(&tree, id_b)
            .map_err(CommitError::Storage)?
            .ok_or_else(|| CommitError::NotFound(id_b.to_string()))?;
        validate_maintainer_conflict(&tree, &a, &b, role)?;
        if !a.conflicts_with.contains(&b.id) {
            a.conflicts_with.push(b.id.clone());
        }
        if !b.conflicts_with.contains(&a.id) {
            b.conflicts_with.push(a.id.clone());
        }
        a.agreement = Some(AgreementState::Disputed);
        b.agreement = Some(AgreementState::Disputed);

        let key_specs = load_key_specs(&tree).map_err(CommitError::Storage)?;
        let mut edits = BTreeMap::new();
        put_assertion_with_indexes(&mut edits, &a, &key_specs);
        put_assertion_with_indexes(&mut edits, &b, &key_specs);
        let mut taint = propagate_taint(&tree, &a.id, &format!("conflicts with {}", b.id), &mut edits)
            .map_err(CommitError::Storage)?;
        let taint_b = propagate_taint(&tree, &b.id, &format!("conflicts with {}", a.id), &mut edits)
            .map_err(CommitError::Storage)?;
        taint.tainted_downstream.extend(taint_b.tainted_downstream);

        guard
            .store_mut()
            .commit_prolly_edits(
                &edits,
                author,
                role.as_str(),
                &format!("conflict {} <-> {}", id_a, id_b),
            )
            .map_err(CommitError::Storage)?;
        Ok(taint)
    }

    /// Record a supersession edge (`idx/repl_by/*`) replacing `old_id` with `new_id` and propagate taint.
    pub fn record_replacement(
        &self,
        old_id: &str,
        new_id: &str,
        role: Role,
        author: &str,
    ) -> Result<TaintReport, CommitError> {
        let mut guard = self.db.write().map_err(CommitError::Storage)?;
        let _wlock = guard
            .store_mut()
            .repo_mut()
            .acquire_write_lock()
            .map_err(CommitError::Storage)?;
        if guard.current_branch() != self.session.branch {
            guard
                .checkout(&self.session.branch)
                .map_err(CommitError::Storage)?;
        }
        let branch = self.session.branch.clone();
        let tree = guard
            .store_mut()
            .branch_tree_checkpointed(&branch)
            .map_err(CommitError::Storage)?;
        let mut old = load_assertion(&tree, old_id)
            .map_err(CommitError::Storage)?
            .ok_or_else(|| CommitError::NotFound(old_id.to_string()))?;
        let mut new = load_assertion(&tree, new_id)
            .map_err(CommitError::Storage)?
            .ok_or_else(|| CommitError::NotFound(new_id.to_string()))?;
        validate_maintainer_replacement(&old, &new, role)?;
        old.status = Status::Replaced;
        old.lifecycle = Some(LifecycleState::Superseded);
        let cleared_recheck = old.needs_recheck.take().is_some();
        if !old.replaced_by.contains(&new.id) {
            old.replaced_by.push(new.id.clone());
        }
        if !new.replaces.contains(&old.id) {
            new.replaces.push(old.id.clone());
        }

        let key_specs = load_key_specs(&tree).map_err(CommitError::Storage)?;
        let mut edits = BTreeMap::new();
        if cleared_recheck {
            edits.insert(format!("idx/recheck/{}", old.id).into_bytes(), None);
        }
        put_assertion_with_indexes(&mut edits, &old, &key_specs);
        put_assertion_with_indexes(&mut edits, &new, &key_specs);
        let taint = propagate_taint(&tree, &old.id, &format!("replaced by {}", new.id), &mut edits)
            .map_err(CommitError::Storage)?;

        guard
            .store_mut()
            .commit_prolly_edits(
                &edits,
                author,
                role.as_str(),
                &format!("replace {} -> {}", old_id, new_id),
            )
            .map_err(CommitError::Storage)?;
        Ok(taint)
    }

    /// Transactional BM25 full-text search across sources and assertions on the active branch.
    pub fn search_bm25(
        &self,
        query: &str,
        limit: usize,
        clearance: Option<&Clearance>,
    ) -> Result<Vec<SearchHit>, String> {
        let mut guard = self.db.write()?;
        let _rlock = guard.store_mut().repo_mut().acquire_read_lock()?;
        let tree = guard.store_mut().branch_tree_checkpointed(&self.session.branch)?;
        let clr = clearance.unwrap_or(&self.session.clearance);
        search_bm25(&tree, guard.store().repo().cas(), query, limit, clr)
    }

    /// Run the 5-stage deterministic epistemic resolver and return a `ProofBundle` containing
    /// the verdict, proof witness, and resolved canonical `SourceRef` links (`repo:path@commit`,
    /// `adr:id`, `run:id`, `eval:id` + CAS `content_hash`).
    pub fn get_witness(
        &self,
        entity: &str,
        attribute: &str,
        ctx: Option<&QueryContext>,
    ) -> Result<ProofBundle, String> {
        self.resolve_witness(entity, attribute, None, ctx)
    }

    pub fn ask_witness(
        &self,
        entity: &str,
        attribute: &str,
        expected: &Value,
        ctx: Option<&QueryContext>,
    ) -> Result<ProofBundle, String> {
        self.resolve_witness(entity, attribute, Some(expected), ctx)
    }

    fn resolve_witness(
        &self,
        entity: &str,
        attribute: &str,
        expected: Option<&Value>,
        ctx: Option<&QueryContext>,
    ) -> Result<ProofBundle, String> {
        let mut guard = self.db.write()?;
        let _rlock = guard.store_mut().repo_mut().acquire_read_lock()?;
        let tree = guard.store_mut().branch_tree_checkpointed(&self.session.branch)?;
        let default_ctx = QueryContext {
            clearance: self.session.clearance.clone(),
            ..QueryContext::default()
        };
        let qctx = ctx.unwrap_or(&default_ctx);
        let empty = BTreeMap::new();
        let resolution = resolve(&tree, entity, attribute, expected, &empty, qctx)?;
        let resolved_sources = resolution.resolved_sources(&tree)?;
        Ok(ProofBundle {
            resolution,
            resolved_sources,
        })
    }

    /// Direct 1-hop inspection of causal, conflict, and supersession edges (`idx/dep/*`,
    /// `idx/conf/*`, `idx/repl_by/*`, plus upstream `derived_from` and `replaces`).
    pub fn edges_for(&self, node_id: &str, allowed: &[EdgeKind]) -> Result<Vec<GraphEdge>, String> {
        let mut guard = self.db.write()?;
        let _rlock = guard.store_mut().repo_mut().acquire_read_lock()?;
        let tree = guard.store_mut().branch_tree_checkpointed(&self.session.branch)?;
        edges_for_node(&tree, node_id, allowed)
    }

    /// Bounded deterministic BFS over `idx/dep/*`, `idx/conf/*`, and `idx/repl_by/*`
    /// with `max_hops` and `max_nodes` for 1–2 hop context packing!
    pub fn walk_graph(
        &self,
        start_ids: &[&str],
        opts: &GraphWalkOptions,
    ) -> Result<GraphWalkResult, String> {
        let mut guard = self.db.write()?;
        let _rlock = guard.store_mut().repo_mut().acquire_read_lock()?;
        let tree = guard.store_mut().branch_tree_checkpointed(&self.session.branch)?;
        walk_graph(&tree, start_ids, opts)
    }

    // -------------------------------------------------------------------------
    // Pillar 1 ("Git for Truth"): Lane 2 Governed Proposals & Multi-Agent Concurrency
    // -------------------------------------------------------------------------

    /// Bind this session to an enterprise IAM principal `(subject, Role, Clearance)`.
    pub fn set_principal(&mut self, principal: AuthPrincipal) {
        self.session.principal = principal.subject;
        self.session.role = principal.role;
        self.session.clearance = principal.clearance;
    }

    /// Safely propose a fact in **Lane 2 (`Status::Proposed`)** as a `Contributor` agent without
    /// mutating canonical truth until a Reviewer accepts it.
    pub fn propose_fact(
        &self,
        input: ProposalInput,
        author: &str,
    ) -> Result<Assertion, CommitError> {
        self.propose_fact_with_memory(input, MemoryMeta::default(), author)
    }

    /// Safely propose a Lane 2 fact with optional native Memory-State metadata (`scope`, `tier`, `ttl_ms`, `half_life_ms`).
    pub fn propose_fact_with_memory(
        &self,
        mut input: ProposalInput,
        meta: MemoryMeta,
        author: &str,
    ) -> Result<Assertion, CommitError> {
        input.lane = CommitLane::Lane2Governed;
        let a = self.assert_fact_with_memory(input, meta, Role::Contributor, author)?;
        self.db.audit_log().record(
            author,
            Role::Contributor,
            &self.session.branch,
            "propose_fact",
            &format!("{} ({}.{})", a.id, a.entity, a.attribute),
            "ok",
        );
        Ok(a)
    }

    /// List all pending Lane 2 proposals (`Status::Proposed`) on the active branch.
    pub fn list_proposals(&self) -> Result<Vec<Assertion>, String> {
        let mut guard = self.db.write()?;
        let _rlock = guard.store_mut().repo_mut().acquire_read_lock()?;
        let tree = guard.store_mut().branch_tree_checkpointed(&self.session.branch)?;
        Ok(load_all_assertions(&tree)?
            .into_iter()
            .filter(|a| a.status == Status::Proposed && self.session.clearance.can_read(&a.confidentiality))
            .collect())
    }

    /// Reviewer acceptance: promotes a Lane 2 proposal from `Proposed -> InEffect`!
    pub fn accept_proposal(
        &self,
        assertion_id: &str,
        hedged: bool,
        role: Role,
        reviewer: &str,
    ) -> Result<Assertion, CommitError> {
        let mut guard = self.db.write().map_err(CommitError::Storage)?;
        let _wlock = guard
            .store_mut()
            .repo_mut()
            .acquire_write_lock()
            .map_err(CommitError::Storage)?;
        if guard.current_branch() != self.session.branch {
            guard
                .checkout(&self.session.branch)
                .map_err(CommitError::Storage)?;
        }
        let branch = self.session.branch.clone();
        let tree = guard
            .store_mut()
            .branch_tree_checkpointed(&branch)
            .map_err(CommitError::Storage)?;
        let mut a = load_assertion(&tree, assertion_id)
            .map_err(CommitError::Storage)?
            .ok_or_else(|| CommitError::NotFound(assertion_id.to_string()))?;
        validate_reviewer_accept(&tree, &a, role, a.approval_id.as_deref(), now_ms())?;

        a.status = Status::InEffect;
        let accepted_now = now_ms();
        a.last_verified_ms = Some(accepted_now);
        if a.evidence_level != Some(EvidenceLevel::Declared) {
            a.evidence_level = Some(
                if a.grounding.quote_text().is_some() || a.lane == CommitLane::Lane0Axiomatic {
                    EvidenceLevel::Verified
                } else {
                    EvidenceLevel::Inferred
                },
            );
        }
        a.lifecycle = Some(LifecycleState::Active);
        let today = "2026-12-28".to_string();
        a.hedged = if hedged {
            TriState::AttestedTrue {
                by: reviewer.to_string(),
                at: today,
            }
        } else {
            TriState::AttestedFalse {
                by: reviewer.to_string(),
                at: today,
            }
        };

        let key_specs = load_key_specs(&tree).map_err(CommitError::Storage)?;
        let mut edits = BTreeMap::new();
        put_assertion_with_indexes(&mut edits, &a, &key_specs);
        let intermediate = tree.apply_batch(&edits).map_err(CommitError::Storage)?;
        let mut w_edits = BTreeMap::new();
        let _ = evaluate_watches(
            &intermediate,
            &a.entity,
            &a.attribute,
            &a.id,
            &QueryContext::default(),
            &mut w_edits,
        )
        .map_err(CommitError::Storage)?;
        edits.extend(w_edits);

        guard
            .store_mut()
            .commit_prolly_edits(
                &edits,
                reviewer,
                role.as_str(),
                &format!("accept proposal {}", a.id),
            )
            .map_err(CommitError::Storage)?;
        self.db.audit_log().record(
            reviewer,
            role,
            &branch,
            "accept_proposal",
            &a.id,
            "ok",
        );
        Ok(a)
    }

    /// Reviewer rejection: transitions a Lane 2 proposal to `Rejected` and taints any dependents.
    pub fn reject_proposal(
        &self,
        assertion_id: &str,
        reason: &str,
        role: Role,
        reviewer: &str,
    ) -> Result<Assertion, CommitError> {
        if !matches!(role, Role::Reviewer | Role::Owner | Role::System) {
            return Err(CommitError::RoleViolation {
                role,
                action: "reject proposal".to_string(),
                detail: "only Reviewer/Owner/System may reject proposals".to_string(),
            });
        }
        let mut guard = self.db.write().map_err(CommitError::Storage)?;
        let _wlock = guard
            .store_mut()
            .repo_mut()
            .acquire_write_lock()
            .map_err(CommitError::Storage)?;
        if guard.current_branch() != self.session.branch {
            guard
                .checkout(&self.session.branch)
                .map_err(CommitError::Storage)?;
        }
        let branch = self.session.branch.clone();
        let tree = guard
            .store_mut()
            .branch_tree_checkpointed(&branch)
            .map_err(CommitError::Storage)?;
        let mut a = load_assertion(&tree, assertion_id)
            .map_err(CommitError::Storage)?
            .ok_or_else(|| CommitError::NotFound(assertion_id.to_string()))?;
        a.status = Status::Rejected;
        a.lifecycle = Some(LifecycleState::Archived);
        let cleared_recheck = a.needs_recheck.take().is_some();
        a.reject_reason = Some(reason.to_string());

        let key_specs = load_key_specs(&tree).map_err(CommitError::Storage)?;
        let mut edits = BTreeMap::new();
        if cleared_recheck {
            edits.insert(format!("idx/recheck/{}", a.id).into_bytes(), None);
        }
        put_assertion_with_indexes(&mut edits, &a, &key_specs);
        let _ = propagate_taint(&tree, &a.id, &format!("rejected: {}", reason), &mut edits)
            .map_err(CommitError::Storage)?;

        guard
            .store_mut()
            .commit_prolly_edits(
                &edits,
                reviewer,
                role.as_str(),
                &format!("reject proposal {} ({})", a.id, reason),
            )
            .map_err(CommitError::Storage)?;
        self.db.audit_log().record(
            reviewer,
            role,
            &branch,
            "reject_proposal",
            &format!("{}: {}", a.id, reason),
            "ok",
        );
        Ok(a)
    }

    pub fn spawn_group_commit_writer(
        &self,
        max_batch_size: usize,
        linger_us: u64,
    ) -> GroupCommitHandle {
        self.db.spawn_group_commit_writer(max_batch_size, linger_us)
    }

    pub fn commit_with_retry<F>(
        &self,
        max_retries: usize,
        build_tx: F,
    ) -> Result<Vec<IvmDeltaEvent>, OccError>
    where
        F: FnMut(&RelationalDB, &mut Transaction) -> Result<(), String>,
    {
        self.db
            .commit_with_retry(&self.session.branch, max_retries, build_tx)
    }

    // -------------------------------------------------------------------------
    // Pillar 2 (Live Self-Consistent World Model): Source Supersede Ripple & Health
    // -------------------------------------------------------------------------

    /// Register a standing epistemic `WatchSpec` on `(entity, attribute)` that fires whenever
    /// truth transitions occur (e.g., `Yes -> Disputed` or premise taint during a source ripple).
    pub fn add_watch(&self, entity: &str, attribute: &str, author: &str) -> Result<WatchSpec, String> {
        let mut guard = self.db.write()?;
        let _wlock = guard.store_mut().repo_mut().acquire_write_lock()?;
        if guard.current_branch() != self.session.branch {
            guard.checkout(&self.session.branch)?;
        }
        let branch = self.session.branch.clone();
        let tree = guard.store_mut().branch_tree_checkpointed(&branch)?;
        let (id, seq_bytes) = next_id(&tree, "watch", "W")?;
        let spec = WatchSpec {
            id: id.clone(),
            entity: entity.to_string(),
            attribute: attribute.to_string(),
            last_verdict: None,
            events_fired: 0,
        };
        let mut edits = BTreeMap::new();
        edits.insert(b"meta/seq".to_vec(), Some(seq_bytes));
        edits.insert(
            format!("watch/{}", id).into_bytes(),
            Some(spec.to_json().to_compact_string().into_bytes()),
        );
        guard.store_mut().commit_prolly_edits(
            &edits,
            author,
            "System",
            &format!("add watch {} on {}.{}", id, entity, attribute),
        )?;
        Ok(spec)
    }

    /// When a source changes (`old_source_id` -> `new_ref` with `new_body`), automatically
    /// re-verify every grounded verbatim quote, taint broken assertions, ripple causal taint
    /// transitively across `idx/dep/*`, evaluate standing watches, and return a `WorldRippleReport`!
    pub fn supersede_source(
        &self,
        old_source_id: &str,
        new_ref: &SourceRef,
        new_name: &str,
        new_url: Option<&str>,
        new_source_type: Option<SourceType>,
        new_body: &[u8],
        confidentiality: Confidentiality,
        role: Role,
        author: &str,
    ) -> Result<WorldRippleReport, CommitError> {
        let mut guard = self.db.write().map_err(CommitError::Storage)?;
        let _wlock = guard
            .store_mut()
            .repo_mut()
            .acquire_write_lock()
            .map_err(CommitError::Storage)?;
        if guard.current_branch() != self.session.branch {
            guard
                .checkout(&self.session.branch)
                .map_err(CommitError::Storage)?;
        }
        let branch = self.session.branch.clone();
        let tree = guard
            .store_mut()
            .branch_tree_checkpointed(&branch)
            .map_err(CommitError::Storage)?;
        let cas = guard.store().repo().cas().clone();
        let (edits, _new_src, report) = plan_source_supersede_ripple(
            &tree,
            &cas,
            old_source_id,
            new_ref,
            new_name,
            new_url,
            new_source_type,
            new_body,
            confidentiality,
            role,
            author,
        )?;
        guard
            .store_mut()
            .commit_prolly_edits(
                &edits,
                author,
                role.as_str(),
                &format!("supersede source {} -> {}", old_source_id, report.new_source_id),
            )
            .map_err(CommitError::Storage)?;
        self.db
            .metrics()
            .source_ripples
            .fetch_add(1, Ordering::Relaxed);
        self.db.audit_log().record(
            author,
            role,
            &branch,
            "supersede_source",
            &format!(
                "{} -> {} (invalidated={}, cascaded={})",
                old_source_id,
                report.new_source_id,
                report.directly_invalidated.len(),
                report.cascaded_stale.len()
            ),
            "ok",
        );
        Ok(report)
    }

    /// Fetch a single assertion record by ID from the active branch (includes `clause_anchor`,
    /// `needs_recheck`, `premise_tainted`, and `recheck_resolution`).
    pub fn get_assertion(&self, id: &str) -> Result<Option<Assertion>, String> {
        let mut guard = self.db.write()?;
        let _rlock = guard.store_mut().repo_mut().acquire_read_lock()?;
        let tree = guard.store_mut().branch_tree_checkpointed(&self.session.branch)?;
        load_assertion(&tree, id)
    }

    /// Resolve a `needs_recheck` assertion (`still_backed`, `refuted`, or `disputed`) with an
    /// audit explanation after evaluating the minimal `old_clause` vs `new_clause` diff.
    pub fn resolve_recheck(
        &self,
        assertion_id: &str,
        verdict: RecheckVerdict,
        reason: &str,
        role: Role,
        reviewer: &str,
    ) -> Result<RecheckResolutionReport, CommitError> {
        let mut guard = self.db.write().map_err(CommitError::Storage)?;
        let _wlock = guard
            .store_mut()
            .repo_mut()
            .acquire_write_lock()
            .map_err(CommitError::Storage)?;
        if guard.current_branch() != self.session.branch {
            guard
                .checkout(&self.session.branch)
                .map_err(CommitError::Storage)?;
        }
        let branch = self.session.branch.clone();
        let tree = guard
            .store_mut()
            .branch_tree_checkpointed(&branch)
            .map_err(CommitError::Storage)?;
        let (edits, report) =
            plan_resolve_recheck(&tree, assertion_id, verdict, reason, role, reviewer)?;
        guard
            .store_mut()
            .commit_prolly_edits(
                &edits,
                reviewer,
                role.as_str(),
                &format!("resolve recheck {} as {}", assertion_id, verdict.as_str()),
            )
            .map_err(CommitError::Storage)?;
        self.db.audit_log().record(
            reviewer,
            role,
            &branch,
            "resolve_recheck",
            &format!("{} -> {} ({})", assertion_id, verdict.as_str(), reason),
            "ok",
        );
        Ok(report)
    }

    /// Snapshot live world-model health (active, pending Lane 2 proposals, disputed, needs_recheck, tainted, stale, gaps).
    pub fn world_health(&self, today: Option<&str>) -> Result<WorldHealthReport, String> {
        let mut guard = self.db.write()?;
        let _rlock = guard.store_mut().repo_mut().acquire_read_lock()?;
        let tree = guard.store_mut().branch_tree_checkpointed(&self.session.branch)?;
        compute_world_health(&tree, today.unwrap_or("2026-12-28"))
    }

    // -------------------------------------------------------------------------
    // Pillar 3 (Auditable AI System of Record): Forensic Audit & GDPR Crypto-Shredding
    // -------------------------------------------------------------------------

    /// Cryptographically verifiable Forensic Audit Certificate:
    /// "What did the AI believe on Tuesday (`commit_prefix` or `as_of_tx_ms`, at `valid_date`),
    /// and which exact verbatim CAS-verified quote backed it?"
    pub fn audit_belief(
        &self,
        entity: &str,
        attribute: &str,
        commit_prefix: Option<&str>,
        as_of_tx_ms: Option<u64>,
        valid_date: Option<&str>,
    ) -> Result<ForensicAuditCertificate, String> {
        let mut guard = self.db.write()?;
        let _rlock = guard.store_mut().repo_mut().acquire_read_lock()?;
        let branch = self.session.branch.clone();
        let _ = guard.store_mut().branch_tree_checkpointed(&branch)?;
        let ks = self
            .db
            .keystore()
            .lock()
            .map_err(|_| "keystore lock poisoned")?;
        let cert = build_forensic_audit_certificate(
            guard.store().repo(),
            &ks,
            &branch,
            commit_prefix,
            as_of_tx_ms,
            entity,
            attribute,
            valid_date,
            &self.session.clearance,
        )?;
        self.db
            .metrics()
            .audit_queries
            .fetch_add(1, Ordering::Relaxed);
        self.db.audit_log().record(
            &self.session.principal,
            self.session.role,
            &branch,
            "audit_belief",
            &format!("{}.{} commit={}", entity, attribute, cert.commit_hash.short()),
            "ok",
        );
        Ok(cert)
    }

    /// Register a PII source blob encrypted under a per-subject GDPR envelope key (`SubjectKeyStore`).
    /// The immutable Prolly Tree & CAS store only the authenticated ciphertext envelope (tagged
    /// `Label::Private(subject)`), preserving Merkle audit integrity even after `shred_subject(subject)`!
    pub fn register_encrypted_source(
        &self,
        source_ref: &SourceRef,
        subject: &str,
        name: &str,
        url: Option<&str>,
        source_type: Option<SourceType>,
        plaintext_body: &[u8],
        role: Role,
        author: &str,
    ) -> Result<SourceArtifact, CommitError> {
        let envelope_bytes = {
            let mut ks = self
                .db
                .keystore()
                .lock()
                .map_err(|_| CommitError::Storage("keystore lock poisoned".into()))?;
            ks.encrypt_for_subject(subject, plaintext_body)
                .map_err(CommitError::InvariantViolation)?
                .to_bytes()
        };
        // Note: intentionally do NOT pass plaintext into BM25 postings so shredding leaves zero PII residue!
        self.register_source(
            source_ref,
            name,
            url,
            source_type,
            Some(&envelope_bytes),
            Confidentiality::single(Label::Private(subject.to_string())),
            role,
            author,
        )
    }

    /// Read and transparently decrypt a source artifact body (returns `DecryptedPayload::Redacted`
    /// if its subject has been GDPR crypto-shredded!).
    pub fn get_source_body_decrypted(&self, id: &str) -> Result<Option<DecryptedPayload>, String> {
        let Some(raw) = self.get_source_body(id)? else {
            return Ok(None);
        };
        let ks = self
            .db
            .keystore()
            .lock()
            .map_err(|_| "keystore lock poisoned")?;
        Ok(Some(ks.decrypt_bytes(&raw)?))
    }

    /// GDPR Right-to-be-Forgotten: destroy `subject`'s 256-bit DEK in `O(1)` across all historical
    /// snapshots and branches without invalidating a single Merkle Commit SHA-256 hash!
    pub fn shred_subject(&self, subject: &str) -> Result<ShredReceipt, String> {
        let receipt = {
            let mut ks = self
                .db
                .keystore()
                .lock()
                .map_err(|_| "keystore lock poisoned")?;
            ks.shred_subject(subject)?
        };
        self.db
            .metrics()
            .shred_events
            .fetch_add(1, Ordering::Relaxed);
        self.db.audit_log().record(
            &self.session.principal,
            self.session.role,
            &self.session.branch,
            "shred_subject",
            &format!("{} (key_id={})", subject, receipt.key_id),
            "ok",
        );
        Ok(receipt)
    }

    pub fn metrics(&self) -> MetricsSnapshot {
        self.db.metrics().snapshot()
    }

    pub fn recent_audit_log(&self, limit: usize) -> Vec<AuditEntry> {
        self.db.audit_log().recent(limit)
    }
}
