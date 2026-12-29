//! Unified WitnessDB Embedded Engine Facade.
//!
//! Coordinates the Content-Addressed Prolly Tree, Commit DAG, Multi-Lane Commit Kernel,
//! 5-Stage Epistemic Resolver, Provenance Semiring Aggregator, 3-Way Conflict-Tolerant Merger,
//! Incremental Causal Truth Maintenance, Standing Watches, Gap Queue, and Progressive Crystallizer.

use std::collections::BTreeMap;
use std::path::Path;

use crate::engine::causal::{evaluate_watches, propagate_taint, trace_lineage, LineageTrace, TaintReport};
use crate::engine::commit::{
    build_assertion, compute_clause_anchor_for_assertion, load_key_spec,
    validate_maintainer_conflict, validate_maintainer_replacement, validate_maintainer_verify,
    validate_new_assertion, validate_reviewer_accept, CommitError, ProposalInput,
};
use crate::engine::crystallize::{
    crystallize_from_sources, index_document_tokens, search_bm25, CrystallizeReport, SearchHit,
};
use crate::engine::graph::{
    edges_for_node, walk_graph, EdgeKind, GraphEdge, GraphWalkOptions, GraphWalkResult,
};
use crate::engine::merge::{put_assertion_with_indexes, three_way_merge, MergeReport};
use crate::engine::procedure::{eval_procedure, ProcedureTrace};
use crate::engine::resolver::{
    load_all_assertions, load_assertion, load_key_specs, resolve, PendingGap, QueryContext,
    ResolutionResult,
};
use crate::engine::semiring::{aggregate_semiring, AggOp, SemiringAggregate};
use crate::hash::ContentHash;
use crate::json::Json;
use crate::memory::{
    plan_recategorize_edits, recall_single_tree, resolve_topic_in_tree, store_id_from_seed,
    summarize_topics_in_tree, MemoryError, MemoryMeta, MountInfo, PromoteReport,
    RecategorizeReport, RecallRequest, RecallResult, TopicSummary,
};
use crate::model::{
    AgreementState, ApprovalRecord, Assertion, CommitLane, CompletenessWitness, Confidentiality,
    EvidenceGrounding, EvidenceLevel, EvidenceType, FreshnessState, GapEvent, KeySpec,
    LifecycleState, MemoryTier, MergePolicy, MountAccess, Polarity, PrecedenceRule, Procedure,
    Provenance, Role, ScopeKind, SourceArtifact, SourceRef, SourceTrust, SourceType, Status,
    TriState, ValidWindow, Value, WatchEvent, WatchSpec,
};
use crate::storage::repo::now_ms;
use crate::storage::{Commit, DeltaBundle, DiffEntry, ProllyTree, Repo};

pub struct WitnessDB {
    repo: Repo,
    pub auto_record_gaps: bool,
    pub last_watch_events: Vec<WatchEvent>,
    pub last_taint_reports: Vec<TaintReport>,
}

impl WitnessDB {
    pub fn in_memory() -> Result<Self, String> {
        Ok(Self {
            repo: Repo::in_memory()?,
            auto_record_gaps: true,
            last_watch_events: Vec::new(),
            last_taint_reports: Vec::new(),
        })
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        Ok(Self {
            repo: Repo::open_disk(path)?,
            auto_record_gaps: true,
            last_watch_events: Vec::new(),
            last_taint_reports: Vec::new(),
        })
    }

    pub fn repo(&self) -> &Repo {
        &self.repo
    }

    pub fn repo_mut(&mut self) -> &mut Repo {
        &mut self.repo
    }

    /// Refresh on-disk CAS segments and branch refs under a shared cross-process lock.
    pub fn refresh_from_disk(&mut self) -> Result<(), String> {
        let _rlock = self.repo.acquire_read_lock()?;
        Ok(())
    }

    pub fn current_branch(&self) -> &str {
        self.repo.current_branch()
    }

    pub fn head_commit(&self) -> Result<ContentHash, String> {
        self.repo.branch_head(self.repo.current_branch())
    }

    pub fn current_tree(&self) -> Result<ProllyTree, String> {
        self.repo.tree_for_branch(self.repo.current_branch())
    }

    /// Native token-budgeted recall (`recall` / `FIT <N> TOKENS`) directly on `WitnessDB`.
    pub fn recall(&mut self, req: &RecallRequest) -> Result<RecallResult, MemoryError> {
        let _rlock = self.repo.acquire_read_lock().map_err(MemoryError::Storage)?;
        let tree = self.current_tree().map_err(MemoryError::Storage)?;
        let seed = self.repo.prolly_config().hash_seed;
        let store_id = store_id_from_seed(seed);
        let db_path = self
            .repo
            .root_dir()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| "memory://local".to_string());
        let info = MountInfo {
            id: "local".to_string(),
            label: "local".to_string(),
            scope: ScopeKind::Project,
            access: MountAccess::ReadWrite,
            branch: self.current_branch().to_string(),
            db_path,
            store_id,
            priority: ScopeKind::Project.priority(),
        };
        recall_single_tree(&tree, self.repo.cas(), info, req)
    }

    /// Summarize all active free-form topics (plus `unsorted` holding bucket) with stale/expired/disputed counts.
    pub fn list_topics(&mut self, as_of_ms: Option<u64>) -> Result<Vec<TopicSummary>, String> {
        let _rlock = self.repo.acquire_read_lock()?;
        let tree = self.current_tree()?;
        summarize_topics_in_tree(&tree, as_of_ms)
    }

    /// File an `unsorted` or existing claim into a normalized topic slug in one step.
    pub fn recategorize_claim(
        &mut self,
        claim_id: &str,
        new_topic: &str,
        role: Role,
        author: &str,
    ) -> Result<RecategorizeReport, String> {
        let _wlock = self.repo.acquire_write_lock()?;
        let tree = self.current_tree()?;
        let (edits, report) = plan_recategorize_edits(&tree, claim_id, new_topic, now_ms())?;
        let new_tree = tree.apply_batch(&edits)?;
        let branch = self.current_branch().to_string();
        self.repo.commit_on(
            &branch,
            &new_tree,
            Vec::new(),
            author,
            role.as_str(),
            &format!(
                "recategorize {} ({} -> {})",
                report.claim_id, report.old_topic, report.new_topic
            ),
        )?;
        Ok(report)
    }

    /// Promote a verified claim upward to a broader scope inside this `WitnessDB` store.
    pub fn promote_claim(
        &mut self,
        claim_id: &str,
        target_scope: ScopeKind,
        role: Role,
        author: &str,
    ) -> Result<PromoteReport, MemoryError> {
        if !matches!(role, Role::Reviewer | Role::Maintainer | Role::Owner | Role::System) {
            return Err(MemoryError::Commit(CommitError::RoleViolation {
                role,
                action: "promote claim".to_string(),
                detail: "Contributor cannot promote claims upward (requires Reviewer/Maintainer/Owner)"
                    .to_string(),
            }));
        }
        let ts = now_ms();
        let src_assertion = {
            let _rlock = self.repo.acquire_read_lock().map_err(MemoryError::Storage)?;
            let tree = self.current_tree().map_err(MemoryError::Storage)?;
            load_assertion(&tree, claim_id)
                .map_err(MemoryError::Storage)?
                .ok_or_else(|| MemoryError::NotFound(format!("claim '{}' not found", claim_id)))?
        };
        let src_scope_str = src_assertion
            .memory_scope
            .clone()
            .unwrap_or_else(|| "session".to_string());
        let src_scope = ScopeKind::parse(&src_scope_str).unwrap_or(ScopeKind::Session);
        if target_scope.priority() >= src_scope.priority() {
            return Err(MemoryError::InvalidPromotionDirection {
                from_scope: src_scope,
                to_scope: target_scope,
            });
        }
        let state = src_assertion.effective_epistemic_state(ts);
        if !state.is_promotable() {
            return Err(MemoryError::NotPromotable {
                claim_id: claim_id.to_string(),
                state,
            });
        }
        let trust = src_assertion.effective_source_trust();
        if trust == SourceTrust::ExternalUntrusted
            && matches!(target_scope, ScopeKind::Project | ScopeKind::Global)
        {
            return Err(MemoryError::UntrustedSourceBlocked {
                claim_id: claim_id.to_string(),
                reason: "external_untrusted source cannot auto-promote to project/global invariant"
                    .to_string(),
            });
        }
        let ev_type = src_assertion.effective_evidence_type();
        let upgraded_tier = match src_assertion.effective_tier() {
            MemoryTier::Pinned => MemoryTier::Pinned,
            MemoryTier::Durable | MemoryTier::SessionScratch => MemoryTier::Durable,
        };
        let mut props = src_assertion.properties.clone();
        props.insert(
            "promoted_from_scope".to_string(),
            Value::Str(src_scope.as_str().to_string()),
        );
        props.insert(
            "promoted_from_claim".to_string(),
            Value::Str(src_assertion.id.clone()),
        );
        let quote = src_assertion.grounding.quote_text().map(|q| q.to_string());
        let has_quote = quote.as_deref().map(|q| !q.trim().is_empty()).unwrap_or(false);
        let lane = if has_quote && !src_assertion.source_ids.is_empty() {
            CommitLane::Lane1Autonomous
        } else {
            CommitLane::Lane0Axiomatic
        };
        let grounding = if let Some(q) = quote {
            EvidenceGrounding::FullQuote {
                quote: q,
                source_line: format!("Source: {:?}", src_assertion.source_ids),
            }
        } else {
            EvidenceGrounding::Axiomatic {
                event_ref: format!("promote:{}", src_assertion.id),
            }
        };
        let commit_role = if lane == CommitLane::Lane0Axiomatic {
            Role::Owner
        } else {
            role
        };
        let prop = ProposalInput {
            entity: src_assertion.entity.clone(),
            attribute: src_assertion.attribute.clone(),
            value: src_assertion.value.clone(),
            polarity: Polarity::Positive,
            claim: src_assertion.claim.clone(),
            particulars: src_assertion.particulars.clone(),
            kind: "memory".to_string(),
            provenance: if has_quote {
                Provenance::Recorded
            } else {
                Provenance::Axiomatic
            },
            grounding,
            source_ids: src_assertion.source_ids.clone(),
            source_date: src_assertion.clocks.source_date.clone(),
            source_timestamp: src_assertion.source_timestamp.clone(),
            feature_version: src_assertion.feature_version.clone(),
            valid_window: ValidWindow::default(),
            properties: props,
            key_spec: src_assertion.key_spec.clone(),
            derived_from: src_assertion.derived_from.clone(),
            confidentiality: src_assertion.confidentiality.clone(),
            lane,
            hedged: TriState::AttestedFalse {
                by: author.to_string(),
                at: "promote".to_string(),
            },
            approval_id: None,
        };
        let meta = MemoryMeta {
            evidence: Some(state.evidence),
            freshness: Some(FreshnessState::Current),
            agreement: Some(AgreementState::Uncontested),
            lifecycle: Some(LifecycleState::Active),
            evidence_type: Some(ev_type),
            source_trust: Some(trust),
            watch_globs: src_assertion.watch_globs.clone(),
            git_branch: src_assertion.git_branch.clone(),
            env: src_assertion.env.clone(),
            scope: Some(target_scope.as_str().to_string()),
            tier: Some(upgraded_tier),
            ttl_ms: None,
            half_life_ms: None,
            topic: src_assertion.topic.clone(),
        };
        let promoted = self.commit_assertion_with_memory_at(prop, meta, commit_role, author, ts)?;
        let _ = self.maintain_replace(&src_assertion.id, &promoted.id, Role::Owner, author)?;
        let clause_hash = promoted
            .clause_anchor
            .as_ref()
            .map(|ca| ca.clause_hash.to_hex());
        let epistemic_state = promoted.effective_epistemic_state(ts);
        let last_verified_ms = promoted.last_verified_ms.unwrap_or(ts);
        Ok(PromoteReport {
            source_mount: src_scope_str,
            source_scope: src_scope,
            source_claim_id: src_assertion.id,
            target_mount: target_scope.as_str().to_string(),
            target_scope,
            target_claim_id: promoted.id,
            copied_sources: Vec::new(),
            upgraded_tier,
            epistemic_state,
            evidence_type: ev_type,
            clause_hash,
            last_verified_ms,
        })
    }

    /// Batch exit commit for ephemeral `session` claims inside a single WitnessDB store.
    ///
    /// Promotes verified, current, active claims tagged with `session_scope` (default `"session"`)
    /// upward to `target_scope` (e.g. `ScopeKind::Project`), leaving unpromoted scratch notes to
    /// expire naturally via their TTL lease.
    pub fn commit_session_exit(
        &mut self,
        session_scope: Option<&str>,
        target_scope: ScopeKind,
        claim_ids: &[String],
        role: Role,
        author: &str,
    ) -> Result<crate::memory::SessionExitReport, crate::memory::MemoryError> {
        use crate::memory::{MemoryError, SessionExitReport, SessionExitSkipped};
        if target_scope.priority() >= ScopeKind::Session.priority() {
            return Err(MemoryError::InvalidPromotionDirection {
                from_scope: ScopeKind::Session,
                to_scope: target_scope,
            });
        }
        let match_scope = session_scope.unwrap_or("session");
        let ts = now_ms();
        let target_ids: Vec<String> = if !claim_ids.is_empty() {
            claim_ids.to_vec()
        } else {
            let tree = self.current_tree().map_err(MemoryError::Storage)?;
            let mut all = load_all_assertions(&tree).map_err(MemoryError::Storage)?;
            all.sort_by(|a, b| a.id.cmp(&b.id));
            all.into_iter()
                .filter(|a| {
                    let s = a.memory_scope.as_deref().unwrap_or("");
                    let matches_session = if match_scope == "session" {
                        s == "session" || s.starts_with("session:")
                    } else {
                        s == match_scope
                    };
                    matches_session
                        && a.effective_epistemic_state(ts).lifecycle == LifecycleState::Active
                })
                .map(|a| a.id)
                .collect()
        };

        let mut promoted = Vec::new();
        let mut skipped = Vec::new();
        for cid in target_ids {
            match self.promote_claim(&cid, target_scope, role, author) {
                Ok(rep) => promoted.push(rep),
                Err(MemoryError::NotPromotable { state, .. }) => {
                    skipped.push(SessionExitSkipped {
                        claim_id: cid,
                        reason: format!("not promotable ({})", state.summary()),
                    });
                }
                Err(MemoryError::UntrustedSourceBlocked { reason, .. }) => {
                    skipped.push(SessionExitSkipped {
                        claim_id: cid,
                        reason,
                    });
                }
                Err(MemoryError::NotFound(msg)) => {
                    skipped.push(SessionExitSkipped {
                        claim_id: cid,
                        reason: msg,
                    });
                }
                Err(other) => return Err(other),
            }
        }
        Ok(SessionExitReport {
            session_mount: match_scope.to_string(),
            target_mount: target_scope.as_str().to_string(),
            target_scope,
            lease_ttl_ms: None,
            promoted,
            skipped,
        })
    }

    pub fn tree_for_branch(&self, branch: &str) -> Result<ProllyTree, String> {
        self.repo.tree_for_branch(branch)
    }

    pub fn tree_for_commit(&self, commit: &ContentHash) -> Result<ProllyTree, String> {
        self.repo.tree_for_commit(commit)
    }

    pub fn list_branches(&self) -> Vec<(String, ContentHash)> {
        self.repo.list_branches()
    }

    pub fn log(&self, branch: Option<&str>, limit: usize) -> Result<Vec<(ContentHash, Commit)>, String> {
        let b = branch.unwrap_or_else(|| self.repo.current_branch());
        self.repo.log(b, limit)
    }

    /// O(1) copy-on-write branch fork!
    pub fn fork_branch(&mut self, from_branch: Option<&str>, new_branch: &str) -> Result<ContentHash, String> {
        let _wlock = self.repo.acquire_write_lock()?;
        let base = from_branch.unwrap_or_else(|| self.repo.current_branch()).to_string();
        self.repo.fork_branch(&base, new_branch)
    }

    pub fn checkout(&mut self, branch: &str) -> Result<(), String> {
        let _wlock = self.repo.acquire_write_lock()?;
        self.repo.checkout(branch)
    }

    /// O(changed_chunks) structural Merkle diff between two branches.
    pub fn diff_branches(&self, base_branch: &str, head_branch: &str) -> Result<Vec<DiffEntry>, String> {
        let t1 = self.repo.tree_for_branch(base_branch)?;
        let t2 = self.repo.tree_for_branch(head_branch)?;
        t1.diff(&t2)
    }

    /// Policy-driven conflict-tolerant 3-way merge of `source_branch` into `target_branch`.
    pub fn merge_branch(
        &mut self,
        source_branch: &str,
        target_branch: Option<&str>,
        author: &str,
        role: Role,
    ) -> Result<MergeReport, String> {
        let _wlock = self.repo.acquire_write_lock()?;
        let target = target_branch
            .unwrap_or_else(|| self.repo.current_branch())
            .to_string();
        let target_head = self.repo.branch_head(&target)?;
        let source_head = self.repo.branch_head(source_branch)?;
        let lca = self.repo.find_lca(target_head, source_head)?;
        let lca_tree = match lca {
            Some(h) => self.repo.tree_for_commit(&h)?,
            None => ProllyTree::empty(self.repo.cas().clone()),
        };
        let target_tree = self.repo.tree_for_commit(&target_head)?;
        let source_tree = self.repo.tree_for_commit(&source_head)?;

        let (merged_tree, applied_keys, conflicts) =
            three_way_merge(&lca_tree, &target_tree, &source_tree)?;

        let merge_commit = self.repo.commit_on(
            &target,
            &merged_tree,
            vec![source_head],
            author,
            role.as_str(),
            &format!("merge branch '{}' into '{}'", source_branch, target),
        )?;

        Ok(MergeReport {
            source_branch: source_branch.to_string(),
            target_branch: target,
            lca_commit: lca,
            merge_commit,
            applied_keys,
            conflicts,
        })
    }

    /// Export minimal content-addressed delta bundle for local-first peer sync.
    pub fn export_delta(
        &self,
        branch: Option<&str>,
        remote_head: Option<ContentHash>,
    ) -> Result<DeltaBundle, String> {
        let b = branch.unwrap_or_else(|| self.repo.current_branch());
        self.repo.export_delta(b, remote_head)
    }

    /// Import a peer's content-addressed delta bundle.
    pub fn import_delta(&mut self, bundle: &DeltaBundle) -> Result<usize, String> {
        let _wlock = self.repo.acquire_write_lock()?;
        self.repo.import_delta(bundle)
    }

    // -------------------------------------------------------------------------
    // Schema, Sources, Approvals, Precedence, Completeness, Procedures, Watches
    // -------------------------------------------------------------------------

    pub fn register_source(
        &mut self,
        name: &str,
        url: &str,
        source_type: SourceType,
        creator: Option<String>,
        source_date: Option<String>,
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
        let _wlock = self.repo.acquire_write_lock()?;
        let tree = self.current_tree()?;
        let (id, seq_bytes) = next_id(&tree, "src", "S")?;
        let content_hash = match raw_content {
            Some(bytes) if !bytes.is_empty() => self.repo.cas().put(bytes)?,
            _ => ContentHash::ZERO,
        };
        let inferred_trust = SourceTrust::infer_from_ref(&id, url);
        let src = SourceArtifact {
            id: id.clone(),
            name: name.to_string(),
            url: url.to_string(),
            source_type,
            creator,
            source_date,
            content_hash,
            confidentiality,
            notes: None,
            source_trust: Some(inferred_trust),
        };
        let mut edits = BTreeMap::new();
        edits.insert(b"meta/seq".to_vec(), Some(seq_bytes));
        edits.insert(
            format!("src/{}", id).into_bytes(),
            Some(src.to_json().to_compact_string().into_bytes()),
        );
        // Index source name + raw text into transactional BM25 inside the exact same Merkle root!
        let mut index_text = format!("{} {}", name, url);
        if let Some(bytes) = raw_content {
            if let Ok(t) = std::str::from_utf8(bytes) {
                index_text.push(' ');
                index_text.push_str(t);
            }
        }
        index_document_tokens(&mut edits, &format!("src:{}", id), &index_text);

        let new_tree = tree.apply_batch(&edits)?;
        let branch = self.current_branch().to_string();
        self.repo.commit_on(
            &branch,
            &new_tree,
            Vec::new(),
            author,
            role.as_str(),
            &format!("register source {} ({})", id, name),
        )?;
        Ok(src)
    }

    /// Register a `SourceArtifact` under a locked canonical `SourceRef` ID
    /// (`repo:<path>@<commit>`, `adr:<id>`, `run:<id>`, `eval:<id>`) with immutable content binding.
    pub fn register_source_ref(
        &mut self,
        source_ref: &SourceRef,
        name: &str,
        url: Option<&str>,
        source_type: Option<SourceType>,
        creator: Option<String>,
        source_date: Option<String>,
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
        let _wlock = self.repo.acquire_write_lock()?;
        let tree = self.current_tree()?;
        let id = source_ref.as_canonical_id();
        let content_hash = match raw_content {
            Some(bytes) if !bytes.is_empty() => self.repo.cas().put(bytes)?,
            _ => ContentHash::ZERO,
        };
        if let Some(existing) = crate::engine::commit::load_source(&tree, &id)? {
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
        let inferred_trust = SourceTrust::infer_from_ref(&id, &resolved_url);
        let src = SourceArtifact {
            id: id.clone(),
            name: name.to_string(),
            url: resolved_url.clone(),
            source_type: source_type.unwrap_or_else(|| source_ref.default_source_type()),
            creator,
            source_date,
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
            if let Ok(t) = std::str::from_utf8(bytes) {
                index_text.push(' ');
                index_text.push_str(t);
            }
        }
        index_document_tokens(&mut edits, &format!("src:{}", id), &index_text);
        let new_tree = tree.apply_batch(&edits)?;
        let branch = self.current_branch().to_string();
        self.repo.commit_on(
            &branch,
            &new_tree,
            Vec::new(),
            author,
            role.as_str(),
            &format!("register source {} ({})", id, name),
        )?;
        Ok(src)
    }

    /// Bounded deterministic BFS over `idx/dep/*`, `idx/conf/*`, and `idx/repl_by/*`.
    pub fn walk_graph(
        &self,
        start_ids: &[&str],
        opts: &GraphWalkOptions,
    ) -> Result<GraphWalkResult, String> {
        let tree = self.current_tree()?;
        walk_graph(&tree, start_ids, opts)
    }

    pub fn edges_for(&self, node_id: &str, allowed: &[EdgeKind]) -> Result<Vec<GraphEdge>, String> {
        let tree = self.current_tree()?;
        edges_for_node(&tree, node_id, allowed)
    }

    pub fn register_key_spec(
        &mut self,
        spec: KeySpec,
        role: Role,
        author: &str,
    ) -> Result<(), CommitError> {
        if !matches!(role, Role::Reviewer | Role::Owner | Role::System) {
            return Err(CommitError::RoleViolation {
                role,
                action: "register key spec".to_string(),
                detail: "Maintainer/Contributor cannot modify schema key specs".to_string(),
            });
        }
        spec.validate().map_err(CommitError::InvariantViolation)?;
        let _wlock = self.repo.acquire_write_lock()?;
        let tree = self.current_tree()?;
        let mut edits = BTreeMap::new();
        edits.insert(
            format!("keyspec/{}", spec.name).into_bytes(),
            Some(spec.to_json().to_compact_string().into_bytes()),
        );
        let new_tree = tree.apply_batch(&edits)?;
        let branch = self.current_branch().to_string();
        self.repo.commit_on(
            &branch,
            &new_tree,
            Vec::new(),
            author,
            role.as_str(),
            &format!("register key_spec {}", spec.name),
        )?;
        Ok(())
    }

    pub fn record_approval(
        &mut self,
        approver: &str,
        scope: &str,
        note: &str,
        approved_at_ms: Option<u64>,
        role: Role,
    ) -> Result<ApprovalRecord, CommitError> {
        if !matches!(role, Role::Owner | Role::System) {
            return Err(CommitError::RoleViolation {
                role,
                action: "record owner approval".to_string(),
                detail: "only Owner or System may issue an ApprovalRecord".to_string(),
            });
        }
        let _wlock = self.repo.acquire_write_lock()?;
        let tree = self.current_tree()?;
        let (id, seq_bytes) = next_id(&tree, "appr", "AP")?;
        let appr = ApprovalRecord {
            id: id.clone(),
            approver: approver.to_string(),
            scope: scope.to_string(),
            approved_at_ms: approved_at_ms.unwrap_or_else(now_ms),
            note: note.to_string(),
        };
        let mut edits = BTreeMap::new();
        edits.insert(b"meta/seq".to_vec(), Some(seq_bytes));
        edits.insert(
            format!("appr/{}", id).into_bytes(),
            Some(appr.to_json().to_compact_string().into_bytes()),
        );
        let new_tree = tree.apply_batch(&edits)?;
        let branch = self.current_branch().to_string();
        self.repo.commit_on(
            &branch,
            &new_tree,
            Vec::new(),
            approver,
            role.as_str(),
            &format!("record approval {} for {}", id, scope),
        )?;
        Ok(appr)
    }

    pub fn register_precedence(
        &mut self,
        mut rule: PrecedenceRule,
        role: Role,
        author: &str,
    ) -> Result<PrecedenceRule, CommitError> {
        if !matches!(role, Role::Reviewer | Role::Owner | Role::System) {
            return Err(CommitError::RoleViolation {
                role,
                action: "register precedence rule".to_string(),
                detail: "only Reviewer/Owner/System may register precedence rules".to_string(),
            });
        }
        let _wlock = self.repo.acquire_write_lock()?;
        let tree = self.current_tree()?;
        let (id, seq_bytes) = next_id(&tree, "prec", "PR")?;
        rule.id = id.clone();
        let mut edits = BTreeMap::new();
        edits.insert(b"meta/seq".to_vec(), Some(seq_bytes));
        edits.insert(
            format!("prec/{}", id).into_bytes(),
            Some(rule.to_json().to_compact_string().into_bytes()),
        );
        let new_tree = tree.apply_batch(&edits)?;
        let branch = self.current_branch().to_string();
        self.repo.commit_on(
            &branch,
            &new_tree,
            Vec::new(),
            author,
            role.as_str(),
            &format!("register precedence {}", id),
        )?;
        Ok(rule)
    }

    pub fn register_completeness(
        &mut self,
        mut witness: CompletenessWitness,
        role: Role,
        author: &str,
    ) -> Result<CompletenessWitness, CommitError> {
        if !matches!(role, Role::Reviewer | Role::Owner | Role::System) {
            return Err(CommitError::RoleViolation {
                role,
                action: "register completeness witness".to_string(),
                detail: "only Reviewer/Owner/System may register completeness witnesses"
                    .to_string(),
            });
        }
        let _wlock = self.repo.acquire_write_lock()?;
        let tree = self.current_tree()?;
        let (id, seq_bytes) = next_id(&tree, "comp", "CW")?;
        witness.id = id.clone();
        let mut edits = BTreeMap::new();
        edits.insert(b"meta/seq".to_vec(), Some(seq_bytes));
        edits.insert(
            format!("comp/{}", id).into_bytes(),
            Some(witness.to_json().to_compact_string().into_bytes()),
        );
        let new_tree = tree.apply_batch(&edits)?;
        let branch = self.current_branch().to_string();
        self.repo.commit_on(
            &branch,
            &new_tree,
            Vec::new(),
            author,
            role.as_str(),
            &format!("register completeness witness {}", id),
        )?;
        Ok(witness)
    }

    pub fn register_procedure(
        &mut self,
        mut proc: Procedure,
        role: Role,
        author: &str,
    ) -> Result<Procedure, CommitError> {
        if !matches!(role, Role::Reviewer | Role::Owner | Role::System) {
            return Err(CommitError::RoleViolation {
                role,
                action: "register procedure".to_string(),
                detail: "only Reviewer/Owner/System may register procedures".to_string(),
            });
        }
        let _wlock = self.repo.acquire_write_lock()?;
        let tree = self.current_tree()?;
        let (id, seq_bytes) = next_id(&tree, "proc", "PROC")?;
        if proc.id.is_empty() {
            proc.id = id.clone();
        }
        let mut edits = BTreeMap::new();
        edits.insert(b"meta/seq".to_vec(), Some(seq_bytes));
        edits.insert(
            format!("proc/{}", proc.id).into_bytes(),
            Some(proc.to_json().to_compact_string().into_bytes()),
        );
        let new_tree = tree.apply_batch(&edits)?;
        let branch = self.current_branch().to_string();
        self.repo.commit_on(
            &branch,
            &new_tree,
            Vec::new(),
            author,
            role.as_str(),
            &format!("register procedure {}", proc.id),
        )?;
        Ok(proc)
    }

    pub fn add_watch(
        &mut self,
        entity: &str,
        attribute: &str,
        author: &str,
    ) -> Result<WatchSpec, String> {
        let _wlock = self.repo.acquire_write_lock()?;
        let tree = self.current_tree()?;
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
        let new_tree = tree.apply_batch(&edits)?;
        let branch = self.current_branch().to_string();
        self.repo.commit_on(
            &branch,
            &new_tree,
            Vec::new(),
            author,
            "System",
            &format!("add watch {} on {}.{}", id, entity, attribute),
        )?;
        Ok(spec)
    }

    // -------------------------------------------------------------------------
    // Multi-Lane Assertion Writes & Separation of Powers Transitions
    // -------------------------------------------------------------------------

    pub fn commit_assertion(
        &mut self,
        input: ProposalInput,
        role: Role,
        author: &str,
    ) -> Result<Assertion, CommitError> {
        self.commit_assertion_with_memory_at(input, MemoryMeta::default(), role, author, now_ms())
    }

    pub fn commit_assertion_at(
        &mut self,
        input: ProposalInput,
        role: Role,
        author: &str,
        tx_time_ms: u64,
    ) -> Result<Assertion, CommitError> {
        self.commit_assertion_with_memory_at(input, MemoryMeta::default(), role, author, tx_time_ms)
    }

    pub fn commit_assertion_with_memory(
        &mut self,
        input: ProposalInput,
        meta: MemoryMeta,
        role: Role,
        author: &str,
    ) -> Result<Assertion, CommitError> {
        self.commit_assertion_with_memory_at(input, meta, role, author, now_ms())
    }

    pub fn commit_assertion_with_memory_at(
        &mut self,
        input: ProposalInput,
        meta: MemoryMeta,
        role: Role,
        author: &str,
        tx_time_ms: u64,
    ) -> Result<Assertion, CommitError> {
        let _wlock = self.repo.acquire_write_lock()?;
        let tree = self.current_tree()?;
        let status = validate_new_assertion(&tree, self.repo.cas(), &input, role, tx_time_ms)?;
        let (id, seq_bytes) = next_id(&tree, "assert", "A")?;
        let mut assertion = build_assertion(id.clone(), input, status, author.to_string(), tx_time_ms);
        assertion.clause_anchor =
            compute_clause_anchor_for_assertion(&tree, self.repo.cas(), &assertion);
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
        // Propagate `external_untrusted` taint from ANY cited SourceArtifact automatically!
        let mut inherited_untrusted = false;
        for sid in &assertion.source_ids {
            if let Ok(Some(src)) = crate::engine::commit::load_source(&tree, sid) {
                if src.effective_source_trust() == SourceTrust::ExternalUntrusted {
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
                Some(SourceTrust::ExternalUntrusted)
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
        let key_specs = load_key_specs(&tree)?;

        let mut edits = BTreeMap::new();
        edits.insert(b"meta/seq".to_vec(), Some(seq_bytes));

        // Lane 0 / Lane 1 functional key collision policy handling when committing straight to InEffect
        if status == Status::InEffect {
            if let Some(ref ks_name) = assertion.key_spec {
                if let Some(ks) = key_specs.get(ks_name) {
                    if let Some(tuple) = ks.compute_tuple(&assertion) {
                        let prefix = format!("idx/key/{}\0{}\0", ks.name, tuple);
                        for (k, _) in tree.scan_prefix(prefix.as_bytes())? {
                            if let Some(existing_id_bytes) = k.strip_prefix(prefix.as_bytes()) {
                                let existing_id =
                                    String::from_utf8_lossy(existing_id_bytes).to_string();
                                if let Some(mut existing) = load_assertion(&tree, &existing_id)? {
                                    if existing.status == Status::InEffect
                                        && (!existing.value.equals_loose(&assertion.value)
                                            || existing.polarity != assertion.polarity)
                                    {
                                        match ks.merge_policy {
                                            MergePolicy::StrictAbort => {
                                                return Err(CommitError::InvariantViolation(format!(
                                                    "StrictAbort key collision on '{}' with existing row {}",
                                                    ks.name, existing.id
                                                )));
                                            }
                                            MergePolicy::MaterializeDispute => {
                                                existing.conflicts_with.push(assertion.id.clone());
                                                assertion.conflicts_with.push(existing.id.clone());
                                                put_assertion_with_indexes(&mut edits, &existing, &key_specs);
                                                let taint = propagate_taint(
                                                    &tree,
                                                    &existing.id,
                                                    &format!("entered dispute with {}", assertion.id),
                                                    &mut edits,
                                                )?;
                                                self.last_taint_reports.push(taint);
                                            }
                                            MergePolicy::LatestAxiomatic => {
                                                existing.status = Status::Replaced;
                                                existing.replaced_by.push(assertion.id.clone());
                                                assertion.replaces.push(existing.id.clone());
                                                put_assertion_with_indexes(&mut edits, &existing, &key_specs);
                                                let taint = propagate_taint(
                                                    &tree,
                                                    &existing.id,
                                                    &format!("superseded by {}", assertion.id),
                                                    &mut edits,
                                                )?;
                                                self.last_taint_reports.push(taint);
                                            }
                                            MergePolicy::CrdtCounter => {
                                                let sum = existing.value.as_f64().unwrap_or(0.0)
                                                    + assertion.value.as_f64().unwrap_or(0.0);
                                                assertion.value = if sum.fract() == 0.0
                                                    && matches!(existing.value, Value::Int(_))
                                                {
                                                    Value::Int(sum as i64)
                                                } else {
                                                    Value::Float(sum)
                                                };
                                                existing.status = Status::Replaced;
                                                existing.replaced_by.push(assertion.id.clone());
                                                assertion.replaces.push(existing.id.clone());
                                                put_assertion_with_indexes(&mut edits, &existing, &key_specs);
                                            }
                                            MergePolicy::CrdtAddSet => {
                                                let mut union = match &existing.value {
                                                    Value::List(xs) => xs.clone(),
                                                    other => vec![other.clone()],
                                                };
                                                let added = match &assertion.value {
                                                    Value::List(xs) => xs.clone(),
                                                    other => vec![other.clone()],
                                                };
                                                for item in added {
                                                    if !union.iter().any(|u| u.equals_loose(&item)) {
                                                        union.push(item);
                                                    }
                                                }
                                                assertion.value = Value::List(union);
                                                existing.status = Status::Replaced;
                                                existing.replaced_by.push(assertion.id.clone());
                                                assertion.replaces.push(existing.id.clone());
                                                put_assertion_with_indexes(&mut edits, &existing, &key_specs);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        put_assertion_with_indexes(&mut edits, &assertion, &key_specs);
        // Index claim into transactional BM25 index!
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

        let intermediate_tree = tree.apply_batch(&edits)?;
        // Evaluate standing reactive watches against the updated tree!
        let mut watch_edits = BTreeMap::new();
        let watch_events = evaluate_watches(
            &intermediate_tree,
            &assertion.entity,
            &assertion.attribute,
            &assertion.id,
            &QueryContext::default(),
            &mut watch_edits,
        )?;
        self.last_watch_events.extend(watch_events);
        let final_tree = if watch_edits.is_empty() {
            intermediate_tree
        } else {
            intermediate_tree.apply_batch(&watch_edits)?
        };

        let branch = self.current_branch().to_string();
        self.repo.commit_on(
            &branch,
            &final_tree,
            Vec::new(),
            author,
            role.as_str(),
            &format!(
                "commit {} ({}.{} = {}) [{}]",
                assertion.id,
                assertion.entity,
                assertion.attribute,
                assertion.value,
                assertion.status.as_str()
            ),
        )?;
        Ok(assertion)
    }

    /// Reviewer accepts a Proposed row into InEffect (optionally attesting `hedged`).
    pub fn review_accept(
        &mut self,
        id: &str,
        hedged: Option<TriState>,
        approval_id: Option<&str>,
        role: Role,
        author: &str,
    ) -> Result<Assertion, CommitError> {
        let _wlock = self.repo.acquire_write_lock()?;
        let tree = self.current_tree()?;
        let mut row = load_assertion(&tree, id)?
            .ok_or_else(|| CommitError::NotFound(format!("assertion '{}'", id)))?;
        validate_reviewer_accept(&tree, &row, role, approval_id, now_ms())?;
        row.status = Status::InEffect;
        if let Some(h) = hedged {
            row.hedged = h;
        }
        if let Some(aid) = approval_id {
            row.approval_id = Some(aid.to_string());
        }
        let key_specs = load_key_specs(&tree)?;
        let mut edits = BTreeMap::new();
        put_assertion_with_indexes(&mut edits, &row, &key_specs);

        let intermediate = tree.apply_batch(&edits)?;
        let mut watch_edits = BTreeMap::new();
        let events = evaluate_watches(
            &intermediate,
            &row.entity,
            &row.attribute,
            &row.id,
            &QueryContext::default(),
            &mut watch_edits,
        )?;
        self.last_watch_events.extend(events);
        let final_tree = if watch_edits.is_empty() {
            intermediate
        } else {
            intermediate.apply_batch(&watch_edits)?
        };

        let branch = self.current_branch().to_string();
        self.repo.commit_on(
            &branch,
            &final_tree,
            Vec::new(),
            author,
            role.as_str(),
            &format!("review accept {}", id),
        )?;
        Ok(row)
    }

    /// Reviewer rejects a Proposed row (or merges a duplicate proposal into an existing InEffect row).
    pub fn review_reject(
        &mut self,
        id: &str,
        reason: &str,
        merged_into: Option<&str>,
        role: Role,
        author: &str,
    ) -> Result<Assertion, CommitError> {
        if !matches!(role, Role::Reviewer | Role::Owner | Role::System) {
            return Err(CommitError::RoleViolation {
                role,
                action: "reject proposed row".to_string(),
                detail: "only Reviewer may reject or merge proposed rows".to_string(),
            });
        }
        let _wlock = self.repo.acquire_write_lock()?;
        let tree = self.current_tree()?;
        let mut row = load_assertion(&tree, id)?
            .ok_or_else(|| CommitError::NotFound(format!("assertion '{}'", id)))?;
        if row.status != Status::Proposed {
            return Err(CommitError::InvariantViolation(format!(
                "can only reject proposed rows (row {} is {})",
                id,
                row.status.as_str()
            )));
        }
        let key_specs = load_key_specs(&tree)?;
        let mut edits = BTreeMap::new();
        if let Some(target_id) = merged_into {
            let mut existing = load_assertion(&tree, target_id)?
                .ok_or_else(|| CommitError::NotFound(format!("merge target '{}'", target_id)))?;
            for sid in &row.source_ids {
                if !existing.source_ids.contains(sid) {
                    existing.source_ids.push(sid.clone());
                }
            }
            put_assertion_with_indexes(&mut edits, &existing, &key_specs);
            row.merged_into = Some(target_id.to_string());
        }
        row.status = Status::Rejected;
        row.lifecycle = Some(LifecycleState::Archived);
        row.reject_reason = Some(reason.to_string());
        put_assertion_with_indexes(&mut edits, &row, &key_specs);
        let new_tree = tree.apply_batch(&edits)?;
        let branch = self.current_branch().to_string();
        self.repo.commit_on(
            &branch,
            &new_tree,
            Vec::new(),
            author,
            role.as_str(),
            &format!("review reject {} ({})", id, reason),
        )?;
        Ok(row)
    }

    /// Reviewer updates hedged attestation (e.g., during a Hedged pass) on an assertion.
    pub fn review_set_hedged(
        &mut self,
        id: &str,
        hedged: TriState,
        role: Role,
        author: &str,
    ) -> Result<Assertion, CommitError> {
        if !matches!(role, Role::Reviewer | Role::Owner | Role::System) {
            return Err(CommitError::RoleViolation {
                role,
                action: "set hedged".to_string(),
                detail: "only Reviewer sets hedged attestation".to_string(),
            });
        }
        let _wlock = self.repo.acquire_write_lock()?;
        let tree = self.current_tree()?;
        let mut row = load_assertion(&tree, id)?
            .ok_or_else(|| CommitError::NotFound(format!("assertion '{}'", id)))?;
        let became_hedged = !row.hedged.is_true() && hedged.is_true();
        row.hedged = hedged;
        let key_specs = load_key_specs(&tree)?;
        let mut edits = BTreeMap::new();
        put_assertion_with_indexes(&mut edits, &row, &key_specs);
        if became_hedged {
            let taint = propagate_taint(&tree, &row.id, "marked hedged", &mut edits)?;
            self.last_taint_reports.push(taint);
        }
        let new_tree = tree.apply_batch(&edits)?;
        let branch = self.current_branch().to_string();
        self.repo.commit_on(
            &branch,
            &new_tree,
            Vec::new(),
            author,
            role.as_str(),
            &format!("review set hedged on {}", id),
        )?;
        Ok(row)
    }

    /// Maintainer verifies an InEffect row's source and stamps `verified_date`
    /// (computed `recheck_due` shifts automatically; never hand-written!).
    pub fn maintain_verify(
        &mut self,
        id: &str,
        verified_date: &str,
        role: Role,
        author: &str,
    ) -> Result<Assertion, CommitError> {
        let _wlock = self.repo.acquire_write_lock()?;
        let tree = self.current_tree()?;
        let mut row = load_assertion(&tree, id)?
            .ok_or_else(|| CommitError::NotFound(format!("assertion '{}'", id)))?;
        validate_maintainer_verify(&row, role)?;
        row.clocks.verified_date = Some(verified_date.to_string());
        let key_specs = load_key_specs(&tree)?;
        let mut edits = BTreeMap::new();
        put_assertion_with_indexes(&mut edits, &row, &key_specs);
        let new_tree = tree.apply_batch(&edits)?;
        let branch = self.current_branch().to_string();
        self.repo.commit_on(
            &branch,
            &new_tree,
            Vec::new(),
            author,
            role.as_str(),
            &format!("maintain verify {} on {}", id, verified_date),
        )?;
        Ok(row)
    }

    /// Maintainer marks `old_id` Replaced and atomically fills both `replaced_by` and `replaces`,
    /// propagating Causal Truth Maintenance taint to any downstream assertions derived from `old_id`.
    pub fn maintain_replace(
        &mut self,
        old_id: &str,
        new_id: &str,
        role: Role,
        author: &str,
    ) -> Result<TaintReport, CommitError> {
        let _wlock = self.repo.acquire_write_lock()?;
        let tree = self.current_tree()?;
        let mut old_row = load_assertion(&tree, old_id)?
            .ok_or_else(|| CommitError::NotFound(format!("assertion '{}'", old_id)))?;
        let mut new_row = load_assertion(&tree, new_id)?
            .ok_or_else(|| CommitError::NotFound(format!("assertion '{}'", new_id)))?;
        validate_maintainer_replacement(&old_row, &new_row, role)?;

        old_row.status = Status::Replaced;
        old_row.lifecycle = Some(LifecycleState::Superseded);
        let cleared_recheck = old_row.needs_recheck.take().is_some();
        if !old_row.replaced_by.contains(&new_row.id) {
            old_row.replaced_by.push(new_row.id.clone());
        }
        if !new_row.replaces.contains(&old_row.id) {
            new_row.replaces.push(old_row.id.clone());
        }

        let key_specs = load_key_specs(&tree)?;
        let mut edits = BTreeMap::new();
        if cleared_recheck {
            edits.insert(format!("idx/recheck/{}", old_row.id).into_bytes(), None);
        }
        put_assertion_with_indexes(&mut edits, &old_row, &key_specs);
        put_assertion_with_indexes(&mut edits, &new_row, &key_specs);
        let taint = propagate_taint(
            &tree,
            &old_row.id,
            &format!("replaced by {}", new_row.id),
            &mut edits,
        )?;
        self.last_taint_reports.push(taint.clone());

        let new_tree = tree.apply_batch(&edits)?;
        let branch = self.current_branch().to_string();
        self.repo.commit_on(
            &branch,
            &new_tree,
            Vec::new(),
            author,
            role.as_str(),
            &format!("maintain replace {} -> {}", old_id, new_id),
        )?;
        Ok(taint)
    }

    /// Maintainer links two InEffect rows with symmetric conflict edges (and source-rank check),
    /// propagating Causal Truth Maintenance taint to downstream derivations of either side.
    pub fn maintain_conflict(
        &mut self,
        id_a: &str,
        id_b: &str,
        role: Role,
        author: &str,
    ) -> Result<Vec<TaintReport>, CommitError> {
        let _wlock = self.repo.acquire_write_lock()?;
        let tree = self.current_tree()?;
        let mut row_a = load_assertion(&tree, id_a)?
            .ok_or_else(|| CommitError::NotFound(format!("assertion '{}'", id_a)))?;
        let mut row_b = load_assertion(&tree, id_b)?
            .ok_or_else(|| CommitError::NotFound(format!("assertion '{}'", id_b)))?;
        validate_maintainer_conflict(&tree, &row_a, &row_b, role)?;

        if !row_a.conflicts_with.contains(&row_b.id) {
            row_a.conflicts_with.push(row_b.id.clone());
        }
        if !row_b.conflicts_with.contains(&row_a.id) {
            row_b.conflicts_with.push(row_a.id.clone());
        }

        let key_specs = load_key_specs(&tree)?;
        let mut edits = BTreeMap::new();
        put_assertion_with_indexes(&mut edits, &row_a, &key_specs);
        put_assertion_with_indexes(&mut edits, &row_b, &key_specs);

        let t1 = propagate_taint(
            &tree,
            &row_a.id,
            &format!("entered dispute with {}", row_b.id),
            &mut edits,
        )?;
        let t2 = propagate_taint(
            &tree,
            &row_b.id,
            &format!("entered dispute with {}", row_a.id),
            &mut edits,
        )?;
        self.last_taint_reports.push(t1.clone());
        self.last_taint_reports.push(t2.clone());

        let intermediate = tree.apply_batch(&edits)?;
        let mut watch_edits = BTreeMap::new();
        let events = evaluate_watches(
            &intermediate,
            &row_a.entity,
            &row_a.attribute,
            &row_a.id,
            &QueryContext::default(),
            &mut watch_edits,
        )?;
        self.last_watch_events.extend(events);
        let final_tree = if watch_edits.is_empty() {
            intermediate
        } else {
            intermediate.apply_batch(&watch_edits)?
        };

        let branch = self.current_branch().to_string();
        self.repo.commit_on(
            &branch,
            &final_tree,
            Vec::new(),
            author,
            role.as_str(),
            &format!("maintain conflict {} <-> {}", id_a, id_b),
        )?;
        Ok(vec![t1, t2])
    }

    /// Maintainer attempting to edit content fields is rejected structurally!
    pub fn edit_content_claim(
        &mut self,
        id: &str,
        new_claim: &str,
        role: Role,
        author: &str,
    ) -> Result<Assertion, CommitError> {
        if !matches!(role, Role::Reviewer | Role::Owner | Role::System) {
            return Err(CommitError::RoleViolation {
                role,
                action: "edit assertion content".to_string(),
                detail: "only Reviewer owns assertion content (Contributor & Maintainer cannot edit content)".to_string(),
            });
        }
        let _wlock = self.repo.acquire_write_lock()?;
        let tree = self.current_tree()?;
        let mut row = load_assertion(&tree, id)?
            .ok_or_else(|| CommitError::NotFound(format!("assertion '{}'", id)))?;
        row.claim = new_claim.to_string();
        let key_specs = load_key_specs(&tree)?;
        let mut edits = BTreeMap::new();
        put_assertion_with_indexes(&mut edits, &row, &key_specs);
        let new_tree = tree.apply_batch(&edits)?;
        let branch = self.current_branch().to_string();
        self.repo.commit_on(
            &branch,
            &new_tree,
            Vec::new(),
            author,
            role.as_str(),
            &format!("edit claim on {}", id),
        )?;
        Ok(row)
    }

    // -------------------------------------------------------------------------
    // Queries, Semiring Aggregations, Lineage, Crystallization, Procedures, Gaps
    // -------------------------------------------------------------------------

    pub fn ask(
        &mut self,
        entity: &str,
        attribute: &str,
        expected: &Value,
        scope_props: &BTreeMap<String, Value>,
        ctx: &QueryContext,
        branch: Option<&str>,
    ) -> Result<ResolutionResult, String> {
        let res = {
            let _rlock = self.repo.acquire_read_lock()?;
            let tree = match branch {
                Some(b) => self.repo.tree_for_branch(b)?,
                None => self.current_tree()?,
            };
            resolve(&tree, entity, attribute, Some(expected), scope_props, ctx)?
        };
        if self.auto_record_gaps && branch.is_none() && !res.suggested_gaps.is_empty() {
            self.record_gaps(&res.suggested_gaps)?;
        }
        Ok(res)
    }

    pub fn get(
        &mut self,
        entity: &str,
        attribute: &str,
        scope_props: &BTreeMap<String, Value>,
        ctx: &QueryContext,
        branch: Option<&str>,
    ) -> Result<ResolutionResult, String> {
        let res = {
            let _rlock = self.repo.acquire_read_lock()?;
            let tree = match branch {
                Some(b) => self.repo.tree_for_branch(b)?,
                None => self.current_tree()?,
            };
            resolve(&tree, entity, attribute, None, scope_props, ctx)?
        };
        if self.auto_record_gaps && branch.is_none() && !res.suggested_gaps.is_empty() {
            self.record_gaps(&res.suggested_gaps)?;
        }
        Ok(res)
    }

    pub fn get_assertion_by_id(&self, id: &str) -> Result<Option<Assertion>, String> {
        let tree = self.current_tree()?;
        load_assertion(&tree, id)
    }

    pub fn list_assertions(&self, branch: Option<&str>) -> Result<Vec<Assertion>, String> {
        let tree = match branch {
            Some(b) => self.repo.tree_for_branch(b)?,
            None => self.current_tree()?,
        };
        load_all_assertions(&tree)
    }

    pub fn aggregate(
        &self,
        op: AggOp,
        target_attr: &str,
        where_filters: &[(String, Value)],
        scope_props: &BTreeMap<String, Value>,
        ctx: &QueryContext,
        branch: Option<&str>,
    ) -> Result<SemiringAggregate, String> {
        let tree = match branch {
            Some(b) => self.repo.tree_for_branch(b)?,
            None => self.current_tree()?,
        };
        aggregate_semiring(&tree, op, target_attr, where_filters, scope_props, ctx)
    }

    pub fn eval_procedure_by_id(
        &self,
        proc_id: &str,
        ctx: &QueryContext,
    ) -> Result<ProcedureTrace, String> {
        let tree = self.current_tree()?;
        let key = format!("proc/{}", proc_id);
        let bytes = tree
            .get(key.as_bytes())?
            .ok_or_else(|| format!("procedure '{}' not found", proc_id))?;
        let s = std::str::from_utf8(&bytes).map_err(|e| e.to_string())?;
        let proc = Procedure::from_json(&Json::parse(s)?)?;
        eval_procedure(&tree, &proc, ctx)
    }

    pub fn trace(&self, id: &str) -> Result<LineageTrace, String> {
        let tree = self.current_tree()?;
        trace_lineage(&tree, id)
    }

    pub fn search(
        &self,
        query: &str,
        limit: usize,
        ctx: &QueryContext,
        branch: Option<&str>,
    ) -> Result<Vec<SearchHit>, String> {
        let tree = match branch {
            Some(b) => self.repo.tree_for_branch(b)?,
            None => self.current_tree()?,
        };
        search_bm25(&tree, self.repo.cas(), query, limit, &ctx.clearance)
    }

    /// Run progressive crystallization over raw sources, memoizing extractions in the Prolly Tree
    /// and optionally staging candidate `Proposed` assertions!
    pub fn crystallize(
        &mut self,
        query: &str,
        budget_docs: usize,
        stage_proposals: bool,
        ctx: &QueryContext,
        author: &str,
    ) -> Result<CrystallizeReport, String> {
        let _wlock = self.repo.acquire_write_lock()?;
        let tree = self.current_tree()?;
        let mut memo_edits = BTreeMap::new();
        let (mut report, proposals) = crystallize_from_sources(
            &tree,
            self.repo.cas(),
            query,
            budget_docs,
            &ctx.clearance,
            &mut memo_edits,
        )?;
        if !memo_edits.is_empty() {
            let new_tree = tree.apply_batch(&memo_edits)?;
            let branch = self.current_branch().to_string();
            self.repo.commit_on(
                &branch,
                &new_tree,
                Vec::new(),
                author,
                "System",
                &format!("memoize crystallization for '{}'", query),
            )?;
        }
        if stage_proposals {
            for (idx, p) in proposals.into_iter().enumerate() {
                if let Ok(a) = self.commit_assertion(p, Role::Contributor, author) {
                    if let Some(hit) = report.hits.get_mut(idx) {
                        hit.staged_assertion_id = Some(a.id);
                    }
                }
            }
        }
        Ok(report)
    }

    pub fn list_gaps(&self) -> Result<Vec<GapEvent>, String> {
        let tree = self.current_tree()?;
        let mut out = Vec::new();
        for (_, val) in tree.scan_prefix(b"gap/")? {
            let s = std::str::from_utf8(&val).map_err(|e| e.to_string())?;
            out.push(GapEvent::from_json(&Json::parse(s)?)?);
        }
        Ok(out)
    }

    fn record_gaps(&mut self, pending: &[PendingGap]) -> Result<(), String> {
        if pending.is_empty() {
            return Ok(());
        }
        let _wlock = self.repo.acquire_write_lock()?;
        let tree = self.current_tree()?;
        let mut seq_map = load_seq_map(&tree)?;
        let mut edits = BTreeMap::new();
        for pg in pending {
            let n = seq_map.entry("gap".to_string()).or_insert(0);
            *n += 1;
            let id = format!("G-{:04}", *n);
            let ev = GapEvent {
                id: id.clone(),
                kind: pg.kind,
                summary: pg.summary.clone(),
                rows_found: pg.rows_found.clone(),
                timestamp_ms: now_ms(),
            };
            edits.insert(
                format!("gap/{}", id).into_bytes(),
                Some(ev.to_json().to_compact_string().into_bytes()),
            );
        }
        edits.insert(b"meta/seq".to_vec(), Some(encode_seq_map(&seq_map)));
        let new_tree = tree.apply_batch(&edits)?;
        let branch = self.current_branch().to_string();
        self.repo.commit_on(
            &branch,
            &new_tree,
            Vec::new(),
            "telemetry",
            "System",
            &format!("record {} gap event(s)", pending.len()),
        )?;
        Ok(())
    }

    /// Direct fast batch insert helper for benchmarking and bulk ingestion of Lane 0 operational records.
    pub fn bulk_insert_axiomatic(
        &mut self,
        rows: Vec<(String, String, Value)>,
        author: &str,
    ) -> Result<usize, String> {
        let _wlock = self.repo.acquire_write_lock()?;
        let tree = self.current_tree()?;
        let mut seq_map = load_seq_map(&tree)?;
        let key_specs = load_key_specs(&tree)?;
        let mut edits = BTreeMap::new();
        let ts = now_ms();
        let count = rows.len();
        for (entity, attr, val) in rows {
            let n = seq_map.entry("assert".to_string()).or_insert(0);
            *n += 1;
            let id = format!("A-{:06}", *n);
            let input = ProposalInput::axiomatic(entity, attr, val, format!("bulk:{}", id));
            let a = build_assertion(id, input, Status::InEffect, author.to_string(), ts);
            put_assertion_with_indexes(&mut edits, &a, &key_specs);
        }
        edits.insert(b"meta/seq".to_vec(), Some(encode_seq_map(&seq_map)));
        let new_tree = tree.apply_batch(&edits)?;
        let branch = self.current_branch().to_string();
        self.repo.commit_on(
            &branch,
            &new_tree,
            Vec::new(),
            author,
            "System",
            &format!("bulk insert {} axiomatic assertions", count),
        )?;
        Ok(count)
    }

    pub fn key_spec(&self, name: &str) -> Result<Option<KeySpec>, String> {
        let tree = self.current_tree()?;
        load_key_spec(&tree, name)
    }
}

fn load_seq_map(tree: &ProllyTree) -> Result<BTreeMap<String, u64>, String> {
    let mut map = BTreeMap::new();
    if let Some(bytes) = tree.get(b"meta/seq")? {
        let s = std::str::from_utf8(&bytes).map_err(|e| e.to_string())?;
        let j = Json::parse(s)?;
        if let Some(obj) = j.as_object() {
            for (k, v) in obj {
                map.insert(k.clone(), v.as_i64().unwrap_or(0) as u64);
            }
        }
    }
    Ok(map)
}

fn encode_seq_map(map: &BTreeMap<String, u64>) -> Vec<u8> {
    let mut obj = BTreeMap::new();
    for (k, &v) in map {
        obj.insert(k.clone(), Json::Int(v as i64));
    }
    Json::Object(obj).to_compact_string().into_bytes()
}

pub(crate) fn next_id(tree: &ProllyTree, counter: &str, prefix: &str) -> Result<(String, Vec<u8>), String> {
    let mut map = load_seq_map(tree)?;
    let n = map.entry(counter.to_string()).or_insert(0);
    *n += 1;
    let id = format!("{}-{:04}", prefix, *n);
    Ok((id, encode_seq_map(&map)))
}
