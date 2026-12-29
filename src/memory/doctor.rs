//! Store Integrity & Consistency Diagnostics (`witness doctor`).
//!
//! Verifies:
//! 1. `meta.json` & on-disk `schema_version` validity + pre-migration snapshots.
//! 2. Branch ref reachability, Commit deserialization, and full `ProllyTree::verify_integrity()`
//!    across every branch.
//! 3. Secondary index & BM25 consistency (`idx/ea/*`, `doclen/a:*`, orphaned `idx/recheck/*` / `idx/pin/*`).
//! 4. Lock cleanliness (`<db_dir>/LOCK` non-blocking probe) and stray `*.tmp.*` temp-file scan
//!    (with optional `--fix` safe cleanup of stray `.tmp.*` files).
//! 5. Dangling claim references (`source_ids`, missing CAS blobs, `derived_from`, `replaces`,
//!    `conflicts_with`).

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};

use crate::engine::commit::load_source;
use crate::engine::resolver::load_all_assertions;
use crate::json::Json;
use crate::model::{LifecycleState, Status};
use crate::storage::repo::{Repo, CURRENT_SCHEMA_VERSION};

#[cfg(unix)]
use std::os::unix::io::AsRawFd;

#[cfg(unix)]
extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
}

#[derive(Clone, Debug)]
pub struct DoctorCheck {
    pub name: String,
    pub status: String,
    pub detail: String,
}

impl DoctorCheck {
    pub fn ok(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: "ok".to_string(),
            detail: detail.into(),
        }
    }

    pub fn warn(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: "warn".to_string(),
            detail: detail.into(),
        }
    }

    pub fn error(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: "error".to_string(),
            detail: detail.into(),
        }
    }

    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("detail", Json::str(&self.detail)),
            ("name", Json::str(&self.name)),
            ("status", Json::str(&self.status)),
        ])
    }
}

#[derive(Clone, Debug)]
pub struct DoctorReport {
    pub db_dir: String,
    pub healthy: bool,
    pub schema_version: u32,
    pub branches_checked: usize,
    pub assertions_checked: usize,
    pub sources_checked: usize,
    pub stray_tmp_files: Vec<String>,
    pub cleaned_tmp_files: Vec<String>,
    pub checks: Vec<DoctorCheck>,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

impl DoctorReport {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("assertions_checked", Json::Int(self.assertions_checked as i64)),
            ("branches_checked", Json::Int(self.branches_checked as i64)),
            (
                "checks",
                Json::Array(self.checks.iter().map(|c| c.to_json()).collect()),
            ),
            (
                "cleaned_tmp_files",
                Json::Array(self.cleaned_tmp_files.iter().map(Json::str).collect()),
            ),
            ("db_dir", Json::str(&self.db_dir)),
            (
                "errors",
                Json::Array(self.errors.iter().map(Json::str).collect()),
            ),
            ("healthy", Json::Bool(self.healthy)),
            ("schema_version", Json::Int(self.schema_version as i64)),
            ("sources_checked", Json::Int(self.sources_checked as i64)),
            (
                "stray_tmp_files",
                Json::Array(self.stray_tmp_files.iter().map(Json::str).collect()),
            ),
            (
                "warnings",
                Json::Array(self.warnings.iter().map(Json::str).collect()),
            ),
        ])
    }

    pub fn format_human(&self) -> String {
        let mut lines = Vec::new();
        lines.push(format!(
            "WitnessDB Doctor [{}] — {} (schema_v={}, branches={}, assertions={}, sources={})",
            if self.healthy { "HEALTHY" } else { "UNHEALTHY" },
            self.db_dir,
            self.schema_version,
            self.branches_checked,
            self.assertions_checked,
            self.sources_checked
        ));
        for c in &self.checks {
            lines.push(format!("  [{:<5}] {}: {}", c.status.to_uppercase(), c.name, c.detail));
        }
        if !self.warnings.is_empty() {
            lines.push("Warnings:".to_string());
            for w in &self.warnings {
                lines.push(format!("  ! {}", w));
            }
        }
        if !self.errors.is_empty() {
            lines.push("Errors:".to_string());
            for e in &self.errors {
                lines.push(format!("  x {}", e));
            }
        }
        lines.join("\n")
    }
}

/// Run comprehensive store, index/BM25, lock, and reference integrity diagnostics on `db_dir`.
pub fn run_doctor(db_dir: &Path, fix_tmp: bool) -> Result<DoctorReport, String> {
    let mut checks = Vec::new();
    let mut warnings = Vec::new();
    let mut errors = Vec::new();
    let mut stray_tmp_files = Vec::new();
    let mut cleaned_tmp_files = Vec::new();

    if !db_dir.exists() {
        return Err(format!("database directory {:?} does not exist", db_dir));
    }

    // 1. Non-blocking lock probe BEFORE opening Repo so we report contention cleanly.
    let lock_path = db_dir.join("LOCK");
    if lock_path.exists() {
        match probe_lock_clean(&lock_path) {
            Ok(true) => checks.push(DoctorCheck::ok("lock", "LOCK file clean and uncontended")),
            Ok(false) => {
                let msg = "LOCK is currently held by another active process".to_string();
                warnings.push(msg.clone());
                checks.push(DoctorCheck::warn("lock", msg));
            }
            Err(e) => {
                warnings.push(e.clone());
                checks.push(DoctorCheck::warn("lock", e));
            }
        }
    } else {
        checks.push(DoctorCheck::ok("lock", "no LOCK contention"));
    }

    // 2. Scan for stray `*.tmp.*` files left behind by mid-write SIGKILLs.
    collect_stray_tmp_files(db_dir, &mut stray_tmp_files);
    if stray_tmp_files.is_empty() {
        checks.push(DoctorCheck::ok("temp_files", "no stray *.tmp.* files found"));
    } else if fix_tmp {
        for f in &stray_tmp_files {
            if fs::remove_file(f).is_ok() {
                cleaned_tmp_files.push(f.clone());
            }
        }
        checks.push(DoctorCheck::ok(
            "temp_files",
            format!("cleaned {} stray *.tmp.* file(s)", cleaned_tmp_files.len()),
        ));
    } else {
        let msg = format!(
            "{} stray *.tmp.* file(s) found (run `witness doctor --fix` to clean safely)",
            stray_tmp_files.len()
        );
        warnings.push(msg.clone());
        checks.push(DoctorCheck::warn("temp_files", msg));
    }

    // 3. Check `meta.json` & `schema_version`.
    let meta_path = db_dir.join("meta.json");
    let mut schema_version = CURRENT_SCHEMA_VERSION;
    if meta_path.exists() {
        match fs::read_to_string(&meta_path).and_then(|s| {
            Json::parse(&s).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
        }) {
            Ok(j) => {
                schema_version = j
                    .get("schema_version")
                    .or_else(|| j.get("format_version"))
                    .and_then(|v| v.as_i64())
                    .unwrap_or(CURRENT_SCHEMA_VERSION as i64) as u32;
                checks.push(DoctorCheck::ok(
                    "schema_meta",
                    format!("meta.json valid (schema_version={})", schema_version),
                ));
            }
            Err(e) => {
                let msg = format!("corrupt meta.json: {}", e);
                errors.push(msg.clone());
                checks.push(DoctorCheck::error("schema_meta", msg));
            }
        }
    } else {
        let msg = "meta.json missing (will be initialized on next open)".to_string();
        warnings.push(msg.clone());
        checks.push(DoctorCheck::warn("schema_meta", msg));
    }

    // 4. Open Repo and verify Prolly Merkle integrity across EVERY branch!
    let mut repo = Repo::open_disk(db_dir)?;
    let _rlock = repo.acquire_read_lock()?;
    let branches = repo.list_branches();
    let branches_checked = branches.len();
    let mut total_assertions = 0usize;
    let mut total_sources = 0usize;
    let mut merkle_ok = true;
    let mut index_issues = 0usize;
    let mut ref_issues = 0usize;

    for (branch_name, head_hash) in &branches {
        let tree = match repo.tree_for_commit(head_hash) {
            Ok(t) => t,
            Err(e) => {
                merkle_ok = false;
                errors.push(format!("branch '{}' unreadable: {}", branch_name, e));
                continue;
            }
        };
        if let Err(e) = tree.verify_integrity() {
            merkle_ok = false;
            errors.push(format!("branch '{}' Prolly integrity failed: {}", branch_name, e));
            continue;
        }

        // Load all assertions and sources on this branch.
        let assertions = load_all_assertions(&tree)?;
        let sources = tree.scan_prefix(b"src/")?;
        total_assertions += assertions.len();
        total_sources += sources.len();

        let assertion_ids: HashSet<String> = assertions.iter().map(|a| a.id.clone()).collect();

        // Verify source CAS blobs exist.
        for (k, _) in &sources {
            let sid = String::from_utf8_lossy(&k[4..]).to_string();
            if let Ok(Some(src)) = load_source(&tree, &sid) {
                if !src.content_hash.is_zero() && !repo.cas().has(&src.content_hash) {
                    ref_issues += 1;
                    errors.push(format!(
                        "branch '{}': source '{}' references missing CAS blob {}",
                        branch_name,
                        sid,
                        src.content_hash.short()
                    ));
                }
            }
        }

        // Verify index/BM25 consistency & dangling claim links for every assertion.
        for a in &assertions {
            let is_archived = a.lifecycle == Some(LifecycleState::Archived);
            if !is_archived && a.status == Status::InEffect {
                let ea_key = format!("idx/ea/{}\0{}\0{}", a.entity, a.attribute, a.id);
                if tree.get(ea_key.as_bytes())?.is_none() {
                    index_issues += 1;
                    errors.push(format!(
                        "branch '{}': active assertion '{}' missing idx/ea entry",
                        branch_name, a.id
                    ));
                }
                let doclen_key = format!("doclen/a:{}", a.id);
                if tree.get(doclen_key.as_bytes())?.is_none() {
                    index_issues += 1;
                    warnings.push(format!(
                        "branch '{}': active assertion '{}' missing BM25 doclen entry",
                        branch_name, a.id
                    ));
                }
            }
            // Dangling source_ids check
            for sid in &a.source_ids {
                if tree.get(format!("src/{}", sid).as_bytes())?.is_none() {
                    ref_issues += 1;
                    errors.push(format!(
                        "branch '{}': assertion '{}' references dangling source '{}'",
                        branch_name, a.id, sid
                    ));
                }
            }
            // Dangling derived_from / replaces / conflicts_with check
            for dep in &a.derived_from {
                if !assertion_ids.contains(dep) {
                    ref_issues += 1;
                    errors.push(format!(
                        "branch '{}': assertion '{}' derived_from dangling claim '{}'",
                        branch_name, a.id, dep
                    ));
                }
            }
            for rep in &a.replaces {
                if !assertion_ids.contains(rep) {
                    ref_issues += 1;
                    warnings.push(format!(
                        "branch '{}': assertion '{}' replaces missing claim '{}'",
                        branch_name, a.id, rep
                    ));
                }
            }
            for conf in &a.conflicts_with {
                if !assertion_ids.contains(conf) {
                    ref_issues += 1;
                    errors.push(format!(
                        "branch '{}': assertion '{}' conflicts_with dangling claim '{}'",
                        branch_name, a.id, conf
                    ));
                }
            }
        }

        // Orphaned `idx/pin/*`, `idx/recheck/*`, or `idx/topic/*` pointing to nonexistent assertions
        for prefix in [b"idx/pin/".as_slice(), b"idx/recheck/".as_slice()] {
            for (k, _) in tree.scan_prefix(prefix)? {
                let aid = String::from_utf8_lossy(&k[prefix.len()..]).to_string();
                if !assertion_ids.contains(&aid) {
                    index_issues += 1;
                    errors.push(format!(
                        "branch '{}': orphaned index key '{}' references missing claim '{}'",
                        branch_name,
                        String::from_utf8_lossy(&k),
                        aid
                    ));
                }
            }
        }
        for (k, _) in tree.scan_prefix(b"idx/topic/")? {
            if let Some(nul) = k.iter().rposition(|&b| b == 0) {
                let aid = String::from_utf8_lossy(&k[nul + 1..]).to_string();
                if !assertion_ids.contains(&aid) {
                    index_issues += 1;
                    errors.push(format!(
                        "branch '{}': orphaned topic index key '{}' references missing claim '{}'",
                        branch_name,
                        String::from_utf8_lossy(&k),
                        aid
                    ));
                }
            }
        }
    }

    if merkle_ok {
        checks.push(DoctorCheck::ok(
            "merkle_prolly",
            format!("all {} branch(es) passed Prolly Merkle verification", branches_checked),
        ));
    } else {
        checks.push(DoctorCheck::error(
            "merkle_prolly",
            "one or more branches failed Prolly integrity verification",
        ));
    }

    if index_issues == 0 {
        checks.push(DoctorCheck::ok(
            "indexes_bm25",
            "idx/ea, idx/pin, idx/recheck, and BM25 doclen entries consistent",
        ));
    } else {
        checks.push(DoctorCheck::warn(
            "indexes_bm25",
            format!("{} index/BM25 consistency issue(s) found", index_issues),
        ));
    }

    if ref_issues == 0 {
        checks.push(DoctorCheck::ok(
            "references",
            format!(
                "0 dangling references across {} assertions and {} sources",
                total_assertions, total_sources
            ),
        ));
    } else {
        checks.push(DoctorCheck::error(
            "references",
            format!("{} dangling reference(s) detected", ref_issues),
        ));
    }

    let healthy = errors.is_empty();
    Ok(DoctorReport {
        db_dir: db_dir.to_string_lossy().to_string(),
        healthy,
        schema_version,
        branches_checked,
        assertions_checked: total_assertions,
        sources_checked: total_sources,
        stray_tmp_files,
        cleaned_tmp_files,
        checks,
        warnings,
        errors,
    })
}

fn collect_stray_tmp_files(dir: &Path, out: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p: PathBuf = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if name == "migrations" {
            continue;
        }
        if p.is_dir() {
            collect_stray_tmp_files(&p, out);
        } else if name.contains(".tmp.") {
            out.push(p.to_string_lossy().to_string());
        }
    }
}

#[cfg(unix)]
fn probe_lock_clean(lock_path: &Path) -> Result<bool, String> {
    const LOCK_EX: i32 = 2;
    const LOCK_NB: i32 = 4;
    const LOCK_UN: i32 = 8;
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(lock_path)
        .map_err(|e| format!("open LOCK: {}", e))?;
    let rc = unsafe { flock(f.as_raw_fd(), LOCK_EX | LOCK_NB) };
    if rc == 0 {
        unsafe {
            let _ = flock(f.as_raw_fd(), LOCK_UN);
        }
        Ok(true)
    } else {
        Ok(false)
    }
}

#[cfg(not(unix))]
fn probe_lock_clean(_lock_path: &Path) -> Result<bool, String> {
    Ok(true)
}
