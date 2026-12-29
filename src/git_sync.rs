//! Read-Only Git Listener (`witness sync`) & Opt-In Git Hook Installer.
//!
//! Design principle: **Hook into Git to listen, never manage Git.**
//! - Strictly read-only Git commands (`rev-parse`, `diff-tree`, `show`, `cat-file`).
//! - Never wraps `git commit`, never duplicates code history into WitnessDB, never touches
//!   Git branches, staging, remotes, or PRs.
//! - Only inspects active `repo:<path>@<commit>` sources already tracked in WitnessDB, reads
//!   the changed file bytes at the target commit, and fires `SUPERSEDE SOURCE` so stale or
//!   broken downstream beliefs ripple automatically and silently.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::engine::merge::put_assertion_with_indexes;
use crate::engine::resolver::{load_assertion, load_key_specs};
use crate::engine::world::{CascadedStaleNode, NeedsRecheckItem};
use crate::hash::ContentHash;
use crate::json::Json;
use crate::memory::glob::matches_any_glob;
use crate::model::{
    EvidenceLevel, EvidenceType, FreshnessState, LifecycleState, RecheckPending, Role,
    SourceArtifact, SourceRef, SourceType, Status,
};
use crate::unified::WitnessHarness;

const HOOK_START_MARKER: &str = "# >>> witnessdb-sync (opt-in read-only listener)";
const HOOK_END_MARKER: &str = "# <<< witnessdb-sync";

#[derive(Clone, Debug)]
pub struct GitSyncOptions {
    pub repo_dir: PathBuf,
    /// Optional base revision (e.g. `HEAD~1` in `post-commit`, `ORIG_HEAD` in `post-merge`).
    /// When `Some`, narrows candidate files to `git diff-tree <from> <to>`.
    /// When `None`, checks every active tracked `repo:<path>@<commit>` source against `to_rev`.
    pub from_rev: Option<String>,
    /// Target commit revision to sync against (defaults to `"HEAD"`).
    pub to_rev: String,
    /// Optional WitnessDB branch to sync (defaults to active DB branch).
    pub branch: Option<String>,
    /// Inspect drift without committing any supersession edits into WitnessDB.
    pub dry_run: bool,
}

impl Default for GitSyncOptions {
    fn default() -> Self {
        Self {
            repo_dir: PathBuf::from("."),
            from_rev: None,
            to_rev: "HEAD".to_string(),
            branch: None,
            dry_run: false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct GitSyncedSource {
    pub path: String,
    pub old_source_id: String,
    pub new_source_id: String,
    pub deleted_in_git: bool,
    pub still_backed: Vec<String>,
    pub needs_recheck: Vec<NeedsRecheckItem>,
    pub directly_invalidated: Vec<String>,
    pub cascaded_stale: Vec<CascadedStaleNode>,
    pub watch_events_fired: usize,
}

impl GitSyncedSource {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            (
                "cascaded_stale",
                Json::Array(self.cascaded_stale.iter().map(|c| c.to_json()).collect()),
            ),
            ("deleted_in_git", Json::Bool(self.deleted_in_git)),
            (
                "directly_invalidated",
                Json::Array(self.directly_invalidated.iter().map(Json::str).collect()),
            ),
            (
                "needs_recheck",
                Json::Array(self.needs_recheck.iter().map(|n| n.to_json()).collect()),
            ),
            ("new_source_id", Json::str(&self.new_source_id)),
            ("old_source_id", Json::str(&self.old_source_id)),
            ("path", Json::str(&self.path)),
            (
                "still_backed",
                Json::Array(self.still_backed.iter().map(Json::str).collect()),
            ),
            ("watch_events_fired", Json::Int(self.watch_events_fired as i64)),
        ])
    }
}

#[derive(Clone, Debug)]
pub struct GitGlobInvalidation {
    pub assertion_id: String,
    pub evidence_type: EvidenceType,
    pub matched_globs: Vec<String>,
    pub changed_files: Vec<String>,
    pub cascaded_stale: Vec<CascadedStaleNode>,
}

impl GitGlobInvalidation {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("assertion_id", Json::str(&self.assertion_id)),
            (
                "cascaded_stale",
                Json::Array(self.cascaded_stale.iter().map(|c| c.to_json()).collect()),
            ),
            (
                "changed_files",
                Json::Array(self.changed_files.iter().map(Json::str).collect()),
            ),
            ("evidence_type", self.evidence_type.to_json()),
            (
                "matched_globs",
                Json::Array(self.matched_globs.iter().map(Json::str).collect()),
            ),
        ])
    }
}

#[derive(Clone, Debug)]
pub struct GitSyncReport {
    pub repo_root: String,
    pub from_commit: Option<String>,
    pub to_commit: String,
    pub tracked_sources_checked: usize,
    pub changed_files_scanned: usize,
    pub superseded: Vec<GitSyncedSource>,
    pub glob_invalidated: Vec<GitGlobInvalidation>,
    pub skipped_unchanged: usize,
    pub dry_run: bool,
}

impl GitSyncReport {
    pub fn total_invalidated(&self) -> usize {
        self.superseded
            .iter()
            .map(|s| s.directly_invalidated.len())
            .sum()
    }

    pub fn total_needs_recheck(&self) -> usize {
        self.superseded
            .iter()
            .map(|s| s.needs_recheck.len())
            .sum::<usize>()
            + self.glob_invalidated.len()
    }

    pub fn total_cascaded_stale(&self) -> usize {
        self.superseded
            .iter()
            .map(|s| s.cascaded_stale.len())
            .sum::<usize>()
            + self
                .glob_invalidated
                .iter()
                .map(|g| g.cascaded_stale.len())
                .sum::<usize>()
    }

    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            (
                "changed_files_scanned",
                Json::Int(self.changed_files_scanned as i64),
            ),
            ("dry_run", Json::Bool(self.dry_run)),
            (
                "from_commit",
                match &self.from_commit {
                    Some(c) => Json::str(c),
                    None => Json::Null,
                },
            ),
            (
                "glob_invalidated",
                Json::Array(self.glob_invalidated.iter().map(|g| g.to_json()).collect()),
            ),
            ("repo_root", Json::str(&self.repo_root)),
            ("skipped_unchanged", Json::Int(self.skipped_unchanged as i64)),
            (
                "superseded",
                Json::Array(self.superseded.iter().map(|s| s.to_json()).collect()),
            ),
            ("to_commit", Json::str(&self.to_commit)),
            (
                "total_cascaded_stale",
                Json::Int(self.total_cascaded_stale() as i64),
            ),
            (
                "total_invalidated",
                Json::Int(self.total_invalidated() as i64),
            ),
            (
                "total_needs_recheck",
                Json::Int(self.total_needs_recheck() as i64),
            ),
            (
                "tracked_sources_checked",
                Json::Int(self.tracked_sources_checked as i64),
            ),
        ])
    }

    /// Compact 1-line summary suitable for `--quiet` hook alerts (prints only when beliefs break)
    /// or full summary for manual `witness sync`.
    pub fn format_summary(&self) -> String {
        let prefix = if self.dry_run {
            "[witnessdb dry-run]"
        } else {
            "[witnessdb]"
        };
        if self.superseded.is_empty() && self.glob_invalidated.is_empty() {
            return format!(
                "{} sync @{}: up to date (tracked_sources={}, changed_files={}, skipped={})",
                prefix,
                self.to_commit,
                self.tracked_sources_checked,
                self.changed_files_scanned,
                self.skipped_unchanged
            );
        }
        let mut lines = Vec::new();
        let inv = self.total_invalidated();
        let rec = self.total_needs_recheck();
        let casc = self.total_cascaded_stale();
        let paths: Vec<&str> = self.superseded.iter().map(|s| s.path.as_str()).collect();
        lines.push(format!(
            "{} sync @{}: {} source(s) superseded ({}) -> {} needs_recheck, {} invalidated, {} cascaded stale",
            prefix,
            self.to_commit,
            self.superseded.len(),
            paths.join(", "),
            rec,
            inv,
            casc
        ));
        for s in &self.superseded {
            let del = if s.deleted_in_git { " [DELETED]" } else { "" };
            let mut detail = format!("  - {} -> {}{}", s.old_source_id, s.new_source_id, del);
            if !s.still_backed.is_empty() {
                detail.push_str(&format!(" | still_backed=[{}]", s.still_backed.join(", ")));
            }
            if !s.needs_recheck.is_empty() {
                let nids: Vec<String> = s
                    .needs_recheck
                    .iter()
                    .map(|n| format!("{} ({})", n.assertion_id, n.minimal_diff))
                    .collect();
                detail.push_str(&format!(" | needs_recheck=[{}]", nids.join(", ")));
            }
            if !s.directly_invalidated.is_empty() {
                detail.push_str(&format!(
                    " | invalidated=[{}]",
                    s.directly_invalidated.join(", ")
                ));
            }
            if !s.cascaded_stale.is_empty() {
                let cids: Vec<String> = s
                    .cascaded_stale
                    .iter()
                    .map(|c| format!("{}@hop{}", c.assertion_id, c.hop))
                    .collect();
                detail.push_str(&format!(" | cascaded=[{}]", cids.join(", ")));
            }
            lines.push(detail);
        }
        for g in &self.glob_invalidated {
            let mut detail = format!(
                "  - [{}] {} matched [{}] via {}",
                g.evidence_type.as_str(),
                g.assertion_id,
                g.matched_globs.join(", "),
                g.changed_files.join(", ")
            );
            if !g.cascaded_stale.is_empty() {
                let cids: Vec<String> = g
                    .cascaded_stale
                    .iter()
                    .map(|c| format!("{}@hop{}", c.assertion_id, c.hop))
                    .collect();
                detail.push_str(&format!(" | cascaded=[{}]", cids.join(", ")));
            }
            lines.push(detail);
        }
        lines.join("\n")
    }
}

#[derive(Clone, Debug)]
pub struct HookInstallReport {
    pub hooks_dir: PathBuf,
    pub installed: Vec<PathBuf>,
    pub removed: Vec<PathBuf>,
}

/// Listen (read-only) to a Git repository, match changed files against active
/// `repo:<path>@<commit>` sources in WitnessDB, and fire `supersede_source` automatically.
pub fn sync_from_git(
    harness: &mut WitnessHarness,
    opts: &GitSyncOptions,
) -> Result<GitSyncReport, String> {
    let repo_root = git_stdout(&opts.repo_dir, &["rev-parse", "--show-toplevel"])?;
    let repo_root_path = PathBuf::from(&repo_root);
    let to_full = git_stdout(
        &repo_root_path,
        &["rev-parse", "--verify", &format!("{}^{{commit}}", opts.to_rev)],
    )?;
    let to_short = git_stdout(&repo_root_path, &["rev-parse", "--short=12", &to_full])?;

    if let Some(ref br) = opts.branch {
        harness.use_branch(br)?;
    }

    // 1. Collect all active (non-superseded) `repo:<path>@<commit>` sources AND watched-glob
    //    claims (`structural` / `empirical`) currently tracked in WitnessDB.
    let (active_by_path, encrypted_ids) = load_active_repo_sources(harness)?;
    let tracked_sources_checked: usize = active_by_path.values().map(|v| v.len()).sum();
    let has_watch_globs = has_any_watch_glob_claims(harness)?;

    if tracked_sources_checked == 0 && !has_watch_globs {
        return Ok(GitSyncReport {
            repo_root,
            from_commit: None,
            to_commit: to_short,
            tracked_sources_checked: 0,
            changed_files_scanned: 0,
            superseded: Vec::new(),
            glob_invalidated: Vec::new(),
            skipped_unchanged: 0,
            dry_run: opts.dry_run,
        });
    }

    // 2. Narrow candidate paths via read-only `git diff-tree` when `from_rev` is provided,
    //    or check every tracked active `repo:` path against `to_full` when running full sync.
    //    Also capture the full `all_changed_files` set for `structural` / `empirical` glob matching!
    let (resolved_from, candidate_paths, all_changed_files, changed_files_scanned) = match &opts.from_rev {
        Some(from_rev) => {
            if let Ok(from_full) = git_stdout(
                &repo_root_path,
                &["rev-parse", "--verify", &format!("{}^{{commit}}", from_rev)],
            ) {
                let changed = git_diff_paths(&repo_root_path, Some(&from_full), &to_full)?;
                let scanned = changed.len();
                let filtered: Vec<String> = changed
                    .iter()
                    .filter(|p| active_by_path.contains_key(p.as_str()))
                    .cloned()
                    .collect();
                let from_short =
                    git_stdout(&repo_root_path, &["rev-parse", "--short=12", &from_full])
                        .unwrap_or(from_full);
                (Some(from_short), filtered, changed, scanned)
            } else if from_rev == "HEAD~1" {
                let changed = git_diff_paths(&repo_root_path, None, &to_full)?;
                let scanned = changed.len();
                let filtered: Vec<String> = changed
                    .iter()
                    .filter(|p| active_by_path.contains_key(p.as_str()))
                    .cloned()
                    .collect();
                (None, filtered, changed, scanned)
            } else {
                let all_paths: Vec<String> = active_by_path.keys().cloned().collect();
                let n = all_paths.len();
                (None, all_paths, Vec::new(), n)
            }
        }
        None => {
            let all_paths: Vec<String> = active_by_path.keys().cloned().collect();
            let prev_commit = read_last_sync_commit(harness).ok().flatten();
            let glob_changed = if let Some(ref prev) = prev_commit {
                if prev == &to_full {
                    Vec::new()
                } else {
                    git_diff_paths(&repo_root_path, Some(prev), &to_full).unwrap_or_default()
                }
            } else if let Ok(parent_full) = git_stdout(
                &repo_root_path,
                &["rev-parse", "--verify", &format!("{}~1^{{commit}}", to_full)],
            ) {
                git_diff_paths(&repo_root_path, Some(&parent_full), &to_full).unwrap_or_default()
            } else {
                git_diff_paths(&repo_root_path, None, &to_full).unwrap_or_default()
            };
            let n = all_paths.len().max(glob_changed.len());
            (None, all_paths, glob_changed, n)
        }
    };

    let mut superseded = Vec::new();
    let mut skipped_unchanged = 0usize;

    for path in candidate_paths {
        let Some(old_sources) = active_by_path.get(&path) else {
            continue;
        };
        let (deleted_in_git, new_body) = git_read_blob_at(&repo_root_path, &to_full, &path)?;
        let new_hash = if new_body.is_empty() {
            ContentHash::ZERO
        } else {
            ContentHash::of(&new_body)
        };

        let Ok(new_ref) = SourceRef::repo(&path, &to_short) else {
            continue;
        };
        let new_id = new_ref.as_canonical_id();

        for (old_commit, old_src) in old_sources {
            if encrypted_ids.contains(&old_src.id) {
                // Never overwrite GDPR-encrypted envelope sources with plaintext git blobs.
                skipped_unchanged += 1;
                continue;
            }
            if commits_equivalent(old_commit, &to_full, &to_short) {
                skipped_unchanged += 1;
                continue;
            }
            if !deleted_in_git && !new_hash.is_zero() && old_src.content_hash == new_hash {
                // File bytes are cryptographically identical to what WitnessDB already verified!
                skipped_unchanged += 1;
                continue;
            }

            if opts.dry_run {
                superseded.push(GitSyncedSource {
                    path: path.clone(),
                    old_source_id: old_src.id.clone(),
                    new_source_id: new_id.clone(),
                    deleted_in_git,
                    still_backed: Vec::new(),
                    needs_recheck: Vec::new(),
                    directly_invalidated: Vec::new(),
                    cascaded_stale: Vec::new(),
                    watch_events_fired: 0,
                });
                continue;
            }

            let url = format!("git://{}/{}", to_short, path);
            let ripple = harness
                .supersede_source(
                    &old_src.id,
                    &new_ref,
                    &path,
                    Some(&url),
                    Some(SourceType::OfficialDoc),
                    &new_body,
                    old_src.confidentiality.clone(),
                    Role::Maintainer,
                    "git-sync",
                )
                .map_err(|e| e.to_string())?;

            superseded.push(GitSyncedSource {
                path: path.clone(),
                old_source_id: ripple.old_source_id,
                new_source_id: ripple.new_source_id,
                deleted_in_git,
                still_backed: ripple.still_backed,
                needs_recheck: ripple.needs_recheck,
                directly_invalidated: ripple.directly_invalidated,
                cascaded_stale: ripple.cascaded_stale,
                watch_events_fired: ripple.watch_events.len(),
            });
        }
    }

    // 3. Evaluate `structural` and `empirical` claims with watched globs against ALL changed files
    //    (including files superseded above), cascading `derived` dependents and skipping `declared`!
    let mut combined_changed: BTreeSet<String> = all_changed_files.into_iter().collect();
    for s in &superseded {
        combined_changed.insert(s.path.clone());
    }
    let changed_list: Vec<String> = combined_changed.into_iter().collect();
    let glob_invalidated = if has_watch_globs && !changed_list.is_empty() {
        invalidate_watched_glob_claims(harness, &changed_list, &to_short, opts.dry_run)?
    } else {
        Vec::new()
    };

    if !opts.dry_run && has_watch_globs {
        let _ = write_last_sync_commit(harness, &to_full);
    }

    Ok(GitSyncReport {
        repo_root,
        from_commit: resolved_from,
        to_commit: to_short,
        tracked_sources_checked,
        changed_files_scanned,
        superseded,
        glob_invalidated,
        skipped_unchanged,
        dry_run: opts.dry_run,
    })
}

fn has_any_watch_glob_claims(harness: &WitnessHarness) -> Result<bool, String> {
    let mut guard = harness.db().write()?;
    let _rlock = guard.store_mut().repo_mut().acquire_read_lock()?;
    let branch = harness.session().branch.clone();
    let tree = guard.store_mut().branch_tree_checkpointed(&branch)?;
    Ok(!tree.scan_prefix(b"idx/watch_glob/")?.is_empty())
}

fn read_last_sync_commit(harness: &WitnessHarness) -> Result<Option<String>, String> {
    let mut guard = harness.db().write()?;
    let _rlock = guard.store_mut().repo_mut().acquire_read_lock()?;
    let branch = harness.session().branch.clone();
    let tree = guard.store_mut().branch_tree_checkpointed(&branch)?;
    Ok(tree
        .get(b"meta/last_git_sync_commit")?
        .and_then(|b| String::from_utf8(b).ok()))
}

fn write_last_sync_commit(harness: &WitnessHarness, commit: &str) -> Result<(), String> {
    let mut guard = harness.db().write()?;
    let _wlock = guard.store_mut().repo_mut().acquire_write_lock()?;
    let branch = harness.session().branch.clone();
    if guard.current_branch() != branch {
        guard.checkout(&branch)?;
    }
    let mut edits = BTreeMap::new();
    edits.insert(
        b"meta/last_git_sync_commit".to_vec(),
        Some(commit.as_bytes().to_vec()),
    );
    guard.store_mut().commit_prolly_edits(
        &edits,
        "git-sync",
        "Maintainer",
        "update last_git_sync_commit checkpoint",
    )?;
    Ok(())
}

/// Flag every active `structural` or `empirical` claim whose `watch_globs` match any changed Git
/// path as `freshness = stale` (with `needs_recheck` listing matched paths) and cascade `derived`
/// dependents along `idx/dep/*`. `declared` invariants are strictly immune.
fn invalidate_watched_glob_claims(
    harness: &WitnessHarness,
    changed_files: &[String],
    to_short: &str,
    dry_run: bool,
) -> Result<Vec<GitGlobInvalidation>, String> {
    let mut guard = harness.db().write()?;
    let _wlock = guard.store_mut().repo_mut().acquire_write_lock()?;
    let branch = harness.session().branch.clone();
    if guard.current_branch() != branch {
        guard.checkout(&branch)?;
    }
    let tree = guard.store_mut().branch_tree_checkpointed(&branch)?;
    let key_specs = load_key_specs(&tree)?;

    let mut edits: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
    let mut reports: Vec<GitGlobInvalidation> = Vec::new();
    let mut glob_ids: Vec<String> = Vec::new();
    for (k, _) in tree.scan_prefix(b"idx/watch_glob/")? {
        if let Some(aid_b) = k.strip_prefix(b"idx/watch_glob/") {
            glob_ids.push(String::from_utf8_lossy(aid_b).to_string());
        }
    }

    for aid in glob_ids {
        let Some(mut a) = load_assertion(&tree, &aid)? else {
            continue;
        };
        if !matches!(a.status, Status::InEffect | Status::Proposed)
            || matches!(
                a.lifecycle,
                Some(LifecycleState::Superseded | LifecycleState::Archived)
            )
        {
            continue;
        }
        let ev_type = a.effective_evidence_type();
        if ev_type == EvidenceType::Declared || a.evidence_level == Some(EvidenceLevel::Declared) {
            continue;
        }
        if !matches!(ev_type, EvidenceType::Structural | EvidenceType::Empirical) {
            continue;
        }

        let mut matched_globs: BTreeSet<String> = BTreeSet::new();
        let mut matched_files: BTreeSet<String> = BTreeSet::new();
        for f in changed_files {
            if let Some(g) = matches_any_glob(&a.watch_globs, f) {
                matched_globs.insert(g);
                matched_files.insert(f.clone());
            }
        }
        if matched_files.is_empty() {
            continue;
        }

        let globs_vec: Vec<String> = matched_globs.into_iter().collect();
        let files_vec: Vec<String> = matched_files.into_iter().collect();
        let diff_summary = format!(
            "{} glob [{}] matched: {}",
            ev_type.as_str(),
            globs_vec.join(", "),
            files_vec.join(", ")
        );
        let reason = format!(
            "watched {} paths changed at git@{}: {}",
            ev_type.as_str(),
            to_short,
            files_vec.join(", ")
        );

        a.freshness = Some(FreshnessState::Stale);
        a.needs_recheck = Some(RecheckPending {
            old_source_id: format!("glob:{}", globs_vec.join(",")),
            new_source_id: format!("git:@{}", to_short),
            old_clause: format!("watched globs: {}", globs_vec.join(", ")),
            new_clause: format!("changed files at @{}: {}", to_short, files_vec.join(", ")),
            minimal_diff: diff_summary.clone(),
            reason: reason.clone(),
        });
        put_assertion_with_indexes(&mut edits, &a, &key_specs);

        let mut cascaded_stale: Vec<CascadedStaleNode> = Vec::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        seen.insert(a.id.clone());
        let mut q: VecDeque<(String, usize)> = VecDeque::new();
        q.push_back((a.id.clone(), 0));
        let cause_msg = format!("upstream {} needs_recheck ({})", a.id, diff_summary);

        while let Some((cur_id, hop)) = q.pop_front() {
            let dep_prefix = format!("idx/dep/{}\0", cur_id);
            for (k, _) in tree.scan_prefix(dep_prefix.as_bytes())? {
                if let Some(cb) = k.strip_prefix(dep_prefix.as_bytes()) {
                    let cid = String::from_utf8_lossy(cb).to_string();
                    if seen.insert(cid.clone()) {
                        if let Some(mut child) = load_assertion(&tree, &cid)? {
                            if child.effective_evidence_type() == EvidenceType::Declared
                                || child.evidence_level == Some(EvidenceLevel::Declared)
                            {
                                continue;
                            }
                            child.premise_tainted = Some(cause_msg.clone());
                            child.freshness = Some(FreshnessState::Stale);
                            put_assertion_with_indexes(&mut edits, &child, &key_specs);
                            cascaded_stale.push(CascadedStaleNode {
                                assertion_id: child.id.clone(),
                                entity: child.entity,
                                attribute: child.attribute,
                                hop: hop + 1,
                                root_cause_id: a.id.clone(),
                                reason: cause_msg.clone(),
                            });
                            q.push_back((cid, hop + 1));
                        }
                    }
                }
            }
        }

        reports.push(GitGlobInvalidation {
            assertion_id: a.id,
            evidence_type: ev_type,
            matched_globs: globs_vec,
            changed_files: files_vec,
            cascaded_stale,
        });
    }

    if !dry_run && !edits.is_empty() {
        guard.store_mut().commit_prolly_edits(
            &edits,
            "git-sync",
            "Maintainer",
            &format!(
                "invalidate {} watched-glob claim(s) at @{}",
                reports.len(),
                to_short
            ),
        )?;
    }

    Ok(reports)
}

/// Install opt-in, non-blocking, read-only `post-commit` and `post-merge` Git hooks.
/// Existing hook content is strictly preserved; hooks always exit 0 (`|| true`) so WitnessDB
/// can never block or interfere with Git operations.
pub fn install_git_hooks(
    repo_dir: &Path,
    db_path: &Path,
    witness_bin: &Path,
) -> Result<HookInstallReport, String> {
    let repo_root = PathBuf::from(git_stdout(repo_dir, &["rev-parse", "--show-toplevel"])?);
    let hooks_raw = git_stdout(&repo_root, &["rev-parse", "--git-path", "hooks"])?;
    let hooks_dir = if Path::new(&hooks_raw).is_absolute() {
        PathBuf::from(hooks_raw)
    } else {
        repo_root.join(hooks_raw)
    };
    fs::create_dir_all(&hooks_dir).map_err(|e| e.to_string())?;

    let abs_db = fs::canonicalize(db_path).unwrap_or_else(|_| db_path.to_path_buf());
    let abs_bin = fs::canonicalize(witness_bin).unwrap_or_else(|_| witness_bin.to_path_buf());

    let mut installed = Vec::new();
    for (hook_name, from_rev) in [("post-commit", "HEAD~1"), ("post-merge", "ORIG_HEAD")] {
        let hook_path = hooks_dir.join(hook_name);
        let snippet = format!(
            "{start}\n{bin} --db {db} sync-git --repo {repo} --from {from} --to HEAD --quiet || true\n{end}\n",
            start = HOOK_START_MARKER,
            bin = sh_quote(&abs_bin.to_string_lossy()),
            db = sh_quote(&abs_db.to_string_lossy()),
            repo = sh_quote(&repo_root.to_string_lossy()),
            from = from_rev,
            end = HOOK_END_MARKER,
        );
        upsert_hook_block(&hook_path, &snippet)?;
        installed.push(hook_path);
    }

    Ok(HookInstallReport {
        hooks_dir,
        installed,
        removed: Vec::new(),
    })
}

/// Cleanly remove WitnessDB's opt-in hook blocks while leaving any user-authored hook logic intact.
pub fn uninstall_git_hooks(repo_dir: &Path) -> Result<HookInstallReport, String> {
    let repo_root = PathBuf::from(git_stdout(repo_dir, &["rev-parse", "--show-toplevel"])?);
    let hooks_raw = git_stdout(&repo_root, &["rev-parse", "--git-path", "hooks"])?;
    let hooks_dir = if Path::new(&hooks_raw).is_absolute() {
        PathBuf::from(hooks_raw)
    } else {
        repo_root.join(hooks_raw)
    };

    let mut removed = Vec::new();
    for hook_name in ["post-commit", "post-merge"] {
        let hook_path = hooks_dir.join(hook_name);
        if remove_hook_block(&hook_path)? {
            removed.push(hook_path);
        }
    }

    Ok(HookInstallReport {
        hooks_dir,
        installed: Vec::new(),
        removed,
    })
}

// -----------------------------------------------------------------------------
// Internal read-only Git & WitnessDB helpers
// -----------------------------------------------------------------------------

fn load_active_repo_sources(
    harness: &WitnessHarness,
) -> Result<(BTreeMap<String, Vec<(String, SourceArtifact)>>, BTreeSet<String>), String> {
    let mut guard = harness.db().write()?;
    let _rlock = guard.store_mut().repo_mut().acquire_read_lock()?;
    let branch = harness.session().branch.clone();
    let tree = guard.store_mut().branch_tree_checkpointed(&branch)?;

    // Any source present as LHS of `idx/src_repl/<old>\0<new>` has already been superseded.
    let mut superseded_ids: BTreeSet<String> = BTreeSet::new();
    for (k, _) in tree.scan_prefix(b"idx/src_repl/")? {
        if let Some(rest) = k.strip_prefix(b"idx/src_repl/") {
            if let Some(nul) = rest.iter().position(|&b| b == 0) {
                superseded_ids.insert(String::from_utf8_lossy(&rest[..nul]).to_string());
            }
        }
    }

    let cas = guard.store().repo().cas();
    let mut by_path: BTreeMap<String, Vec<(String, SourceArtifact)>> = BTreeMap::new();
    let mut encrypted_ids: BTreeSet<String> = BTreeSet::new();

    for (_, raw) in tree.scan_prefix(b"src/repo:")? {
        let s = std::str::from_utf8(&raw).map_err(|e| e.to_string())?;
        let src = SourceArtifact::from_json(&Json::parse(s)?)?;
        if superseded_ids.contains(&src.id) {
            continue;
        }
        if !src.content_hash.is_zero() {
            if let Ok(blob) = cas.get(&src.content_hash) {
                if blob.starts_with(b"WDB_ENV1:") {
                    encrypted_ids.insert(src.id.clone());
                }
            }
        }
        if let Ok(SourceRef::RepoFile { path, commit }) = SourceRef::parse(&src.id) {
            by_path.entry(path).or_default().push((commit, src));
        }
    }

    Ok((by_path, encrypted_ids))
}

fn commits_equivalent(old_commit: &str, to_full: &str, to_short: &str) -> bool {
    let old = old_commit.trim().to_ascii_lowercase();
    let full = to_full.trim().to_ascii_lowercase();
    let short = to_short.trim().to_ascii_lowercase();
    if old == full || old == short {
        return true;
    }
    if old.len() >= 7 && old.chars().all(|c| c.is_ascii_hexdigit()) {
        return full.starts_with(&old);
    }
    false
}

fn git_stdout(repo_dir: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(args)
        .output()
        .map_err(|e| format!("failed to run git {:?}: {}", args, e))?;
    if !out.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Read-only `git diff-tree -z --no-commit-id --name-status --no-renames -r` returning
/// normalized relative paths touched between `from_commit` (or `--root`) and `to_commit`.
fn git_diff_paths(
    repo_root: &Path,
    from_commit: Option<&str>,
    to_commit: &str,
) -> Result<Vec<String>, String> {
    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(repo_root)
        .args(["diff-tree", "-z", "--no-commit-id", "--name-status", "--no-renames", "-r"]);
    if let Some(from) = from_commit {
        cmd.arg(from).arg(to_commit);
    } else {
        cmd.arg("--root").arg(to_commit);
    }
    let out = cmd
        .output()
        .map_err(|e| format!("failed to run git diff-tree: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "git diff-tree failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }

    let mut paths = BTreeSet::new();
    let mut parts = out.stdout.split(|&b| b == 0).filter(|s| !s.is_empty());
    while let Some(_status) = parts.next() {
        if let Some(path_bytes) = parts.next() {
            let p = String::from_utf8_lossy(path_bytes)
                .trim_start_matches("./")
                .trim_start_matches('/')
                .to_string();
            if !p.is_empty() {
                paths.insert(p);
            }
        }
    }
    Ok(paths.into_iter().collect())
}

/// Read file bytes at `<commit>:<path>` via read-only `git show`.
/// Returns `(true, Vec::new())` if the file was deleted/absent at `commit`.
fn git_read_blob_at(
    repo_root: &Path,
    commit: &str,
    path: &str,
) -> Result<(bool, Vec<u8>), String> {
    let spec = format!("{}:{}", commit, path);
    let exists = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["cat-file", "-e", &spec])
        .output()
        .map_err(|e| format!("failed to run git cat-file: {}", e))?;
    if !exists.status.success() {
        return Ok((true, Vec::new()));
    }
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["show", &spec])
        .output()
        .map_err(|e| format!("failed to run git show {}: {}", spec, e))?;
    if !out.status.success() {
        return Err(format!(
            "git show {} failed: {}",
            spec,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok((false, out.stdout))
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn upsert_hook_block(hook_path: &Path, snippet: &str) -> Result<(), String> {
    let existing = if hook_path.exists() {
        fs::read_to_string(hook_path).map_err(|e| e.to_string())?
    } else {
        "#!/bin/sh\n".to_string()
    };

    let updated = if let (Some(start), Some(end)) =
        (existing.find(HOOK_START_MARKER), existing.find(HOOK_END_MARKER))
    {
        let after_end = existing[end..]
            .find('\n')
            .map(|off| end + off + 1)
            .unwrap_or(existing.len());
        format!("{}{}{}", &existing[..start], snippet, &existing[after_end..])
    } else if existing.ends_with('\n') {
        format!("{}{}", existing, snippet)
    } else {
        format!("{}\n{}", existing, snippet)
    };

    fs::write(hook_path, updated).map_err(|e| e.to_string())?;
    set_executable(hook_path)?;
    Ok(())
}

fn remove_hook_block(hook_path: &Path) -> Result<bool, String> {
    if !hook_path.exists() {
        return Ok(false);
    }
    let existing = fs::read_to_string(hook_path).map_err(|e| e.to_string())?;
    let (Some(start), Some(end)) =
        (existing.find(HOOK_START_MARKER), existing.find(HOOK_END_MARKER))
    else {
        return Ok(false);
    };
    let after_end = existing[end..]
        .find('\n')
        .map(|off| end + off + 1)
        .unwrap_or(existing.len());
    let cleaned = format!("{}{}", &existing[..start], &existing[after_end..]);
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed == "#!/bin/sh" || trimmed == "#!/usr/bin/env sh" {
        fs::remove_file(hook_path).map_err(|e| e.to_string())?;
    } else {
        fs::write(hook_path, cleaned).map_err(|e| e.to_string())?;
    }
    Ok(true)
}

#[cfg(unix)]
fn set_executable(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(path).map_err(|e| e.to_string())?.permissions();
    perms.set_mode(perms.mode() | 0o755);
    fs::set_permissions(path, perms).map_err(|e| e.to_string())
}

#[cfg(not(unix))]
fn set_executable(_path: &Path) -> Result<(), String> {
    Ok(())
}
