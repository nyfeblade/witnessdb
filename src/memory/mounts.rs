//! Layered, Forkable Scope Mounts (`ScopeMountStack`).
//!
//! Resolves a mount stack in strict priority order:
//!   `global (0) -> project (1) -> subproject (2) -> agent (3) -> session (4)`
//! with explicit `R` (read-only) vs `RW` (read-write) enforcement per mount, O(1) per-mount
//! branch forking, non-mutating cross-scope overrides, token-budgeted `recall`, and explicit
//! upward `promote`.

use std::path::Path;

use crate::engine::{RecheckResolutionReport, WorldRippleReport};
use crate::hash::ContentHash;
use crate::memory::promote::promote_between_harnesses;
use crate::memory::recall::{recall_snapshots, MountSnapshot};
use crate::memory::types::{
    store_id_from_seed, MemoryClaimInput, MemoryError, MountInfo, PromoteReport, RecallRequest,
    RecallResult,
};
use crate::model::{
    Assertion, Confidentiality, MountAccess, RecheckVerdict, Role, ScopeKind, SourceArtifact,
    SourceRef,
};
use crate::unified::WitnessHarness;

/// One mounted WitnessDB store inside a `ScopeMountStack`.
pub struct ScopeMount {
    pub id: String,
    pub label: String,
    pub scope: ScopeKind,
    pub access: MountAccess,
    pub db_display: String,
    pub harness: WitnessHarness,
}

impl ScopeMount {
    pub fn store_id(&self) -> Result<String, MemoryError> {
        let guard = self.harness.db().read().map_err(MemoryError::Storage)?;
        let seed = guard.store().repo().prolly_config().hash_seed;
        Ok(store_id_from_seed(seed))
    }

    pub fn info(&self) -> Result<MountInfo, MemoryError> {
        Ok(MountInfo {
            id: self.id.clone(),
            label: self.label.clone(),
            scope: self.scope,
            access: self.access,
            branch: self.harness.current_branch().to_string(),
            db_path: self.db_display.clone(),
            store_id: self.store_id()?,
            priority: self.scope.priority(),
        })
    }
}

/// Specification parsed from CLI/MCP `--mount <scope>:<R|RW>:<label>:<path>[:<branch>]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeMountSpec {
    pub id: String,
    pub label: String,
    pub scope: ScopeKind,
    pub access: MountAccess,
    pub db_path: String,
    pub branch: Option<String>,
}

impl ScopeMountSpec {
    /// Parse `<scope>:<R|RW>:<db_path>` or `<scope>:<R|RW>:<label>:<db_path>[:<branch>]`.
    pub fn parse(spec: &str) -> Result<Self, MemoryError> {
        let parts: Vec<&str> = spec.split(':').collect();
        if parts.len() < 3 {
            return Err(MemoryError::InvalidInput(format!(
                "invalid mount spec '{}': expected <scope>:<R|RW>:<path> or <scope>:<R|RW>:<label>:<path>[:<branch>]",
                spec
            )));
        }
        let scope = ScopeKind::parse(parts[0]).map_err(MemoryError::InvalidInput)?;
        let access = MountAccess::parse(parts[1]).map_err(MemoryError::InvalidInput)?;
        let (label, db_path, branch) = if parts.len() == 3 {
            let p = parts[2].trim().to_string();
            let lbl = Path::new(&p)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(scope.as_str())
                .to_string();
            (lbl, p, None)
        } else if parts.len() == 4 {
            (parts[2].trim().to_string(), parts[3].trim().to_string(), None)
        } else {
            (
                parts[2].trim().to_string(),
                parts[3].trim().to_string(),
                Some(parts[4..].join(":")),
            )
        };
        if db_path.is_empty() {
            return Err(MemoryError::InvalidInput(format!(
                "empty db_path in mount spec '{}'",
                spec
            )));
        }
        let id = if scope == ScopeKind::Global {
            "global".to_string()
        } else {
            format!("{}:{}", scope.as_str(), label)
        };
        Ok(Self {
            id,
            label,
            scope,
            access,
            db_path,
            branch: branch.filter(|b| !b.is_empty()),
        })
    }
}

/// Composable stack of layered, forkable local WitnessDB mounts.
#[derive(Default)]
pub struct ScopeMountStack {
    mounts: Vec<ScopeMount>,
}

impl ScopeMountStack {
    pub fn new() -> Self {
        Self { mounts: Vec::new() }
    }

    pub fn mount_harness(
        &mut self,
        id: impl Into<String>,
        label: impl Into<String>,
        scope: ScopeKind,
        access: MountAccess,
        db_display: impl Into<String>,
        harness: WitnessHarness,
    ) -> &mut Self {
        let id_s = id.into();
        self.mounts.retain(|m| m.id != id_s);
        self.mounts.push(ScopeMount {
            id: id_s,
            label: label.into(),
            scope,
            access,
            db_display: db_display.into(),
            harness,
        });
        self.mounts.sort_by_key(|m| m.scope.priority());
        self
    }

    pub fn mount_in_memory(
        &mut self,
        id: impl Into<String>,
        label: impl Into<String>,
        scope: ScopeKind,
        access: MountAccess,
    ) -> Result<&mut Self, MemoryError> {
        let id_s = id.into();
        let h = WitnessHarness::in_memory().map_err(MemoryError::Storage)?;
        let disp = format!("memory://{}", id_s);
        Ok(self.mount_harness(id_s, label, scope, access, disp, h))
    }

    pub fn mount_disk(
        &mut self,
        id: impl Into<String>,
        label: impl Into<String>,
        scope: ScopeKind,
        access: MountAccess,
        path: impl AsRef<Path>,
        branch: Option<&str>,
    ) -> Result<&mut Self, MemoryError> {
        let p = path.as_ref();
        let mut h = WitnessHarness::open_disk(p).map_err(MemoryError::Storage)?;
        if let Some(b) = branch {
            if b != "main" {
                h.use_branch(b).map_err(MemoryError::Storage)?;
            }
        }
        Ok(self.mount_harness(
            id,
            label,
            scope,
            access,
            p.to_string_lossy().to_string(),
            h,
        ))
    }

    pub fn mount_spec(&mut self, spec: &ScopeMountSpec) -> Result<&mut Self, MemoryError> {
        self.mount_disk(
            &spec.id,
            &spec.label,
            spec.scope,
            spec.access,
            &spec.db_path,
            spec.branch.as_deref(),
        )
    }

    pub fn mounts(&self) -> &[ScopeMount] {
        &self.mounts
    }

    pub fn mount_infos(&self) -> Result<Vec<MountInfo>, MemoryError> {
        self.mounts.iter().map(|m| m.info()).collect()
    }

    /// Resolve a mount index by exact `id`, `label`, or `scope` name (e.g. `"project"`).
    pub fn find_mount_index(&self, selector: &str) -> Result<usize, MemoryError> {
        let sel = selector.trim();
        if let Some(idx) = self.mounts.iter().position(|m| m.id == sel) {
            return Ok(idx);
        }
        if let Some(idx) = self.mounts.iter().position(|m| m.label == sel) {
            return Ok(idx);
        }
        if let Ok(scope) = ScopeKind::parse(sel) {
            // Prefer the last (highest-order) mount matching that scope kind.
            if let Some(idx) = self.mounts.iter().rposition(|m| m.scope == scope) {
                return Ok(idx);
            }
        }
        Err(MemoryError::NotFound(format!(
            "mount or scope '{}' not found in stack",
            selector
        )))
    }

    pub fn get_mount(&self, selector: &str) -> Result<&ScopeMount, MemoryError> {
        let idx = self.find_mount_index(selector)?;
        Ok(&self.mounts[idx])
    }

    pub fn get_mount_mut(&mut self, selector: &str) -> Result<&mut ScopeMount, MemoryError> {
        let idx = self.find_mount_index(selector)?;
        Ok(&mut self.mounts[idx])
    }

    fn require_writable(&self, idx: usize, action: &str) -> Result<(), MemoryError> {
        let m = &self.mounts[idx];
        if !m.access.is_writable() {
            return Err(MemoryError::ReadOnlyMount {
                mount_id: m.id.clone(),
                scope: m.scope,
                action: action.to_string(),
            });
        }
        Ok(())
    }

    /// O(1) copy-on-write fork of a mounted scope onto a new branch (enforces `RW`!) and switch
    /// that mount to the new branch without mutating other mounts in the stack.
    pub fn fork_mount(
        &mut self,
        mount_selector: &str,
        new_branch: &str,
    ) -> Result<ContentHash, MemoryError> {
        let idx = self.find_mount_index(mount_selector)?;
        self.require_writable(idx, "fork branch")?;
        let m = &mut self.mounts[idx];
        let head = m
            .harness
            .fork_branch(new_branch)
            .map_err(MemoryError::Storage)?;
        m.harness
            .use_branch(new_branch)
            .map_err(MemoryError::Storage)?;
        Ok(head)
    }

    /// Switch which branch a mount reads from (allowed on both `R` and `RW` mounts).
    pub fn use_branch(&mut self, mount_selector: &str, branch: &str) -> Result<(), MemoryError> {
        let idx = self.find_mount_index(mount_selector)?;
        self.mounts[idx]
            .harness
            .use_branch(branch)
            .map_err(MemoryError::Storage)
    }

    pub fn register_source(
        &self,
        mount_selector: &str,
        source_ref: &SourceRef,
        name: &str,
        body: &[u8],
        role: Role,
        author: &str,
    ) -> Result<SourceArtifact, MemoryError> {
        let idx = self.find_mount_index(mount_selector)?;
        self.require_writable(idx, "register source")?;
        Ok(self.mounts[idx].harness.register_source(
            source_ref,
            name,
            None,
            None,
            Some(body),
            Confidentiality::public(),
            role,
            author,
        )?)
    }

    /// Commit a first-class claim into a writable (`RW`) mount, stamping its owning scope automatically.
    pub fn commit_claim(
        &self,
        mount_selector: &str,
        mut input: MemoryClaimInput,
        role: Role,
        author: &str,
    ) -> Result<Assertion, MemoryError> {
        let idx = self.find_mount_index(mount_selector)?;
        self.require_writable(idx, "commit claim")?;
        let m = &self.mounts[idx];
        if input.scope.is_none() {
            input.scope = Some(m.id.clone());
        }
        Ok(m.harness.commit_memory_claim(input, role, author)?)
    }

    /// Supersede a source inside a writable (`RW`) mount and ripple `needs_recheck` / `stale` state.
    pub fn supersede_source(
        &self,
        mount_selector: &str,
        old_source_id: &str,
        new_ref: &SourceRef,
        new_name: &str,
        new_body: &[u8],
        role: Role,
        author: &str,
    ) -> Result<WorldRippleReport, MemoryError> {
        let idx = self.find_mount_index(mount_selector)?;
        self.require_writable(idx, "supersede source")?;
        Ok(self.mounts[idx].harness.supersede_source(
            old_source_id,
            new_ref,
            new_name,
            None,
            None,
            new_body,
            Confidentiality::public(),
            role,
            author,
        )?)
    }

    /// Resolve a `needs_recheck` claim inside a writable (`RW`) mount (`still_backed`, `refuted`, `disputed`).
    pub fn resolve_recheck(
        &self,
        mount_selector: &str,
        claim_id: &str,
        verdict: RecheckVerdict,
        reason: &str,
        role: Role,
        reviewer: &str,
    ) -> Result<RecheckResolutionReport, MemoryError> {
        let idx = self.find_mount_index(mount_selector)?;
        self.require_writable(idx, "resolve recheck")?;
        Ok(self.mounts[idx]
            .harness
            .resolve_recheck(claim_id, verdict, reason, role, reviewer)?)
    }

    /// Execute token-budgeted recall (`recall` / `FIT <N> TOKENS`) across the entire layered mount stack!
    pub fn recall(&self, req: &RecallRequest) -> Result<RecallResult, MemoryError> {
        let mut owned: Vec<(MountInfo, crate::storage::ProllyTree, crate::storage::CasStore)> =
            Vec::with_capacity(self.mounts.len());
        for m in &self.mounts {
            let info = m.info()?;
            let mut guard = m.harness.db().write().map_err(MemoryError::Storage)?;
            let _rlock = guard
                .store_mut()
                .repo_mut()
                .acquire_read_lock()
                .map_err(MemoryError::Storage)?;
            let tree = guard
                .store_mut()
                .branch_tree_checkpointed(m.harness.current_branch())
                .map_err(MemoryError::Storage)?;
            let cas = guard.store().repo().cas().clone();
            owned.push((info, tree, cas));
        }
        let snaps: Vec<MountSnapshot<'_>> = owned
            .iter()
            .map(|(info, tree, cas)| MountSnapshot {
                info: info.clone(),
                tree,
                cas,
            })
            .collect();
        recall_snapshots(&snaps, req)
    }

    /// Explicitly promote a verified claim upward to a broader writable scope
    /// (e.g. `session -> project`, `agent -> project`, `project -> global`).
    ///
    /// If `from_mount` is `None`, locates `claim_id` automatically searching narrowest -> broadest.
    pub fn promote(
        &self,
        from_mount: Option<&str>,
        claim_id: &str,
        target_mount_or_scope: &str,
        role: Role,
        author: &str,
    ) -> Result<PromoteReport, MemoryError> {
        let dst_idx = self.find_mount_index(target_mount_or_scope)?;
        self.require_writable(dst_idx, "promote into target mount")?;

        let src_idx = match from_mount {
            Some(sel) => self.find_mount_index(sel)?,
            None => {
                // Search narrowest -> broadest for the first mount containing `claim_id`.
                let mut found = None;
                for (i, m) in self.mounts.iter().enumerate().rev() {
                    if m.harness
                        .get_assertion(claim_id)
                        .map_err(MemoryError::Storage)?
                        .is_some()
                    {
                        found = Some(i);
                        break;
                    }
                }
                found.ok_or_else(|| {
                    MemoryError::NotFound(format!(
                        "claim '{}' not found in any mounted scope",
                        claim_id
                    ))
                })?
            }
        };

        let src = &self.mounts[src_idx];
        let dst = &self.mounts[dst_idx];
        let src_store_id = src.store_id()?;
        promote_between_harnesses(
            &src.harness,
            &src.id,
            src.scope,
            &src_store_id,
            claim_id,
            &dst.harness,
            &dst.id,
            dst.scope,
            role,
            author,
        )
    }
}
