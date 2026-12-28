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

use crate::engine::causal::{propagate_taint, TaintReport};
use crate::engine::commit::{
    build_assertion, load_source, validate_maintainer_conflict, validate_maintainer_replacement,
    validate_new_assertion, CommitError, ProposalInput,
};
use crate::engine::crystallize::{index_document_tokens, search_bm25, SearchHit};
use crate::engine::db::next_id;
use crate::engine::graph::{
    edges_for_node, walk_graph, EdgeKind, GraphEdge, GraphWalkOptions, GraphWalkResult,
};
use crate::engine::merge::put_assertion_with_indexes;
use crate::engine::resolver::{load_assertion, load_key_specs, resolve, QueryContext, ResolutionResult};
use crate::hash::ContentHash;
use crate::json::Json;
use crate::model::{
    Assertion, Clearance, Confidentiality, ResolvedSourceRef, Role, SourceArtifact, SourceRef,
    SourceType, Status, Value,
};
use crate::relational::{
    ConcurrentRelationalDB, RelationalMergeReport, SessionState, VectorHit,
};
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
        if guard.current_branch() != self.session.branch {
            guard.checkout(&self.session.branch)?;
        }
        guard.fork_branch(Some(&self.session.branch), new_branch)
    }

    pub fn use_branch(&mut self, branch: &str) -> Result<(), String> {
        let mut guard = self.db.write()?;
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
        let tree = guard.store_mut().branch_tree_checkpointed(&self.session.branch)?;
        load_source(&tree, id)
    }

    pub fn get_source_body(&self, id: &str) -> Result<Option<Vec<u8>>, String> {
        let mut guard = self.db.write()?;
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
        let tx_time_ms = now_ms();
        let mut guard = self.db.write().map_err(CommitError::Storage)?;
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
        let status = validate_new_assertion(&tree, guard.store().repo().cas(), &input, role, tx_time_ms)?;
        let (id, seq_bytes) = next_id(&tree, "assert", "A").map_err(CommitError::Storage)?;
        let assertion = build_assertion(id.clone(), input, status, author.to_string(), tx_time_ms);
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

    /// Record a symmetric conflict edge (`idx/conf/*`) between two assertions and propagate causal taint.
    pub fn record_conflict(
        &self,
        id_a: &str,
        id_b: &str,
        role: Role,
        author: &str,
    ) -> Result<TaintReport, CommitError> {
        let mut guard = self.db.write().map_err(CommitError::Storage)?;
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
        if !old.replaced_by.contains(&new.id) {
            old.replaced_by.push(new.id.clone());
        }
        if !new.replaces.contains(&old.id) {
            new.replaces.push(old.id.clone());
        }

        let key_specs = load_key_specs(&tree).map_err(CommitError::Storage)?;
        let mut edits = BTreeMap::new();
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
        let tree = guard.store_mut().branch_tree_checkpointed(&self.session.branch)?;
        walk_graph(&tree, start_ids, opts)
    }
}
