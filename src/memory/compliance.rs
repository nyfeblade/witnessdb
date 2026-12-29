//! Per-Session Compliance Counters & Read-Only Git Context Detection.
//!
//! Tracks lightweight per-session telemetry so Git client History / Runs views can immediately
//! spot when an agent harness stops using WitnessDB:
//! - `recalled_count`: number of `witness_recall` / `recall` / `recall-packet` invocations
//! - `claims_written`: number of claims saved (`witness_remember` / `assert_fact` / `ingest-session`)
//! - `stale_flags_seen`: count of stale/disputed warnings surfaced to the session
//! - `handoff_written`: whether the session wrote a pre-compact / exit handoff (`ingest-session` or `commit_session`)
//!
//! Stored outside the Merkle Prolly Tree in `<db_dir>/sessions.json` (serialized via the same
//! POSIX `flock(2)` `<db_dir>/LOCK` + atomic write-fsync-rename), so read-only recalls NEVER
//! churn Merkle commit roots or break history independence.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};

use crate::json::Json;
use crate::storage::lock::DbFileLock;
use crate::storage::repo::now_ms;

/// Per-session compliance telemetry for History / Runs dashboards and audit checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionComplianceStats {
    pub session_id: String,
    pub agent: String,
    pub git_branch: Option<String>,
    pub started_at_ms: u64,
    pub last_activity_ms: u64,
    pub recalled_count: u64,
    pub claims_written: u64,
    pub stale_flags_seen: u64,
    pub handoff_written: bool,
}

impl SessionComplianceStats {
    pub fn new(session_id: impl Into<String>, agent: impl Into<String>, git_branch: Option<String>, now: u64) -> Self {
        Self {
            session_id: session_id.into(),
            agent: agent.into(),
            git_branch,
            started_at_ms: now,
            last_activity_ms: now,
            recalled_count: 0,
            claims_written: 0,
            stale_flags_seen: 0,
            handoff_written: false,
        }
    }

    /// True if this session actually consulted WitnessDB before acting (`recalled_count > 0`).
    pub fn compliant(&self) -> bool {
        self.recalled_count > 0
    }

    /// Human-readable compliance status for History / Runs UI badges.
    pub fn status(&self) -> &'static str {
        if self.recalled_count > 0 && self.handoff_written {
            "complete"
        } else if self.recalled_count > 0 {
            "active"
        } else if self.claims_written > 0 || self.handoff_written {
            "skipped_recall"
        } else {
            "idle"
        }
    }

    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("agent", Json::str(&self.agent)),
            ("claims_written", Json::Int(self.claims_written as i64)),
            ("compliant", Json::Bool(self.compliant())),
            (
                "git_branch",
                self.git_branch
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
            ("handoff_written", Json::Bool(self.handoff_written)),
            ("last_activity_ms", Json::Int(self.last_activity_ms as i64)),
            ("recalled_count", Json::Int(self.recalled_count as i64)),
            ("session_id", Json::str(&self.session_id)),
            ("stale_flags_seen", Json::Int(self.stale_flags_seen as i64)),
            ("started_at_ms", Json::Int(self.started_at_ms as i64)),
            ("status", Json::str(self.status())),
        ])
    }

    pub fn from_json(j: &Json) -> Option<Self> {
        let session_id = j.get("session_id")?.as_str()?.to_string();
        let agent = j
            .get("agent")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        let git_branch = j
            .get("git_branch")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        Some(Self {
            session_id,
            agent,
            git_branch,
            started_at_ms: j.get("started_at_ms").and_then(|v| v.as_i64()).unwrap_or(0) as u64,
            last_activity_ms: j
                .get("last_activity_ms")
                .and_then(|v| v.as_i64())
                .unwrap_or(0) as u64,
            recalled_count: j.get("recalled_count").and_then(|v| v.as_i64()).unwrap_or(0) as u64,
            claims_written: j.get("claims_written").and_then(|v| v.as_i64()).unwrap_or(0) as u64,
            stale_flags_seen: j
                .get("stale_flags_seen")
                .and_then(|v| v.as_i64())
                .unwrap_or(0) as u64,
            handoff_written: j
                .get("handoff_written")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
        })
    }
}

/// Event deltas applied atomically to a session's compliance record.
#[derive(Clone, Debug, Default)]
pub struct ComplianceDelta {
    pub recalled_inc: u64,
    pub claims_written_inc: u64,
    pub stale_flags_inc: u64,
    pub handoff_written: bool,
}

/// In-memory compliance table used ONLY for `:memory:` DBs (on-disk DBs persist to `<db_dir>/sessions.json`).
static IN_MEMORY_SESSIONS: OnceLock<Mutex<BTreeMap<String, SessionComplianceStats>>> =
    OnceLock::new();

fn mem_table() -> &'static Mutex<BTreeMap<String, SessionComplianceStats>> {
    IN_MEMORY_SESSIONS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Resolve a default session ID from common harness env vars or synthesize a per-process ID.
pub fn resolve_default_session_id() -> String {
    for var in [
        "WITNESS_SESSION_ID",
        "CLAUDE_SESSION_ID",
        "CODEX_SESSION_ID",
        "T3_SESSION_ID",
    ] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    format!("sess-{}", std::process::id())
}

/// Resolve a default agent name from env or fallback label.
pub fn resolve_default_agent(fallback: &str) -> String {
    for var in ["WITNESS_AGENT", "AGENT_NAME"] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    fallback.to_string()
}

/// Strictly read-only Git branch detection (`git rev-parse --abbrev-ref HEAD`).
///
/// Checks `hint_dir` (e.g., repo dir or DB parent dir), falling back to current working directory.
/// Never writes to Git, returns `None` outside Git repos or on detached HEAD.
pub fn detect_git_branch_readonly(hint_dir: Option<&Path>) -> Option<String> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(d) = hint_dir {
        dirs.push(d.to_path_buf());
        if let Some(parent) = d.parent() {
            if !parent.as_os_str().is_empty() {
                dirs.push(parent.to_path_buf());
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        dirs.push(cwd);
    }

    for dir in dirs {
        if !dir.exists() {
            continue;
        }
        let Ok(out) = Command::new("git")
            .args(["-C", &dir.to_string_lossy(), "rev-parse", "--abbrev-ref", "HEAD"])
            .output()
        else {
            continue;
        };
        if out.status.success() {
            let branch = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !branch.is_empty() && branch != "HEAD" {
                return Some(branch);
            }
        }
    }
    None
}

/// Strictly read-only Git HEAD short SHA + repository root detection.
pub fn detect_git_repo_and_head_readonly(hint_dir: Option<&Path>) -> Option<(PathBuf, String)> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(d) = hint_dir {
        dirs.push(d.to_path_buf());
        if let Some(parent) = d.parent() {
            if !parent.as_os_str().is_empty() {
                dirs.push(parent.to_path_buf());
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        dirs.push(cwd);
    }

    for dir in dirs {
        if !dir.exists() {
            continue;
        }
        let Ok(top) = Command::new("git")
            .args(["-C", &dir.to_string_lossy(), "rev-parse", "--show-toplevel"])
            .output()
        else {
            continue;
        };
        if !top.status.success() {
            continue;
        }
        let root = PathBuf::from(String::from_utf8_lossy(&top.stdout).trim());
        let Ok(sha_out) = Command::new("git")
            .args([
                "-C",
                &root.to_string_lossy(),
                "rev-parse",
                "--short=12",
                "HEAD",
            ])
            .output()
        else {
            continue;
        };
        if sha_out.status.success() {
            let sha = String::from_utf8_lossy(&sha_out.stdout).trim().to_string();
            if !sha.is_empty() {
                return Some((root, sha));
            }
        }
    }
    None
}

fn sessions_file(db_dir: &Path) -> PathBuf {
    db_dir.join("sessions.json")
}

fn parse_sessions_file(path: &Path) -> Result<BTreeMap<String, SessionComplianceStats>, String> {
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("read {:?}: {}", path, e))?;
    if raw.trim().is_empty() {
        return Ok(BTreeMap::new());
    }
    let j = Json::parse(&raw).map_err(|e| format!("parse {:?}: {}", path, e))?;
    let mut map = BTreeMap::new();
    if let Some(arr) = j.get("sessions").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(st) = SessionComplianceStats::from_json(item) {
                map.insert(st.session_id.clone(), st);
            }
        }
    }
    Ok(map)
}

fn write_sessions_atomic(
    path: &Path,
    map: &BTreeMap<String, SessionComplianceStats>,
) -> Result<(), String> {
    let payload = Json::obj(vec![
        (
            "sessions",
            Json::Array(map.values().map(|s| s.to_json()).collect()),
        ),
        ("version", Json::Int(1)),
    ])
    .to_pretty_string();
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp)
            .map_err(|e| format!("open {:?}: {}", tmp, e))?;
        f.write_all(payload.as_bytes())
            .map_err(|e| format!("write {:?}: {}", tmp, e))?;
        f.sync_all().map_err(|e| format!("sync {:?}: {}", tmp, e))?;
    }
    fs::rename(&tmp, path).map_err(|e| format!("rename {:?} -> {:?}: {}", tmp, path, e))?;
    Ok(())
}

/// Atomically record compliance counters for `session_id` (cross-process locked on disk).
pub fn record_session_compliance(
    db_dir: Option<&Path>,
    session_id: &str,
    agent: &str,
    git_branch: Option<&str>,
    delta: ComplianceDelta,
) -> Result<SessionComplianceStats, String> {
    let ts = now_ms();
    let sid = session_id.trim();
    if sid.is_empty() {
        return Err("session_id cannot be empty".to_string());
    }

    let apply = |map: &mut BTreeMap<String, SessionComplianceStats>| -> SessionComplianceStats {
        let entry = map.entry(sid.to_string()).or_insert_with(|| {
            SessionComplianceStats::new(
                sid,
                agent,
                git_branch.map(|s| s.to_string()),
                ts,
            )
        });
        entry.last_activity_ms = ts;
        if !agent.is_empty() && entry.agent == "unknown" {
            entry.agent = agent.to_string();
        }
        if entry.git_branch.is_none() {
            entry.git_branch = git_branch.map(|s| s.to_string());
        }
        entry.recalled_count = entry.recalled_count.saturating_add(delta.recalled_inc);
        entry.claims_written = entry.claims_written.saturating_add(delta.claims_written_inc);
        entry.stale_flags_seen = entry.stale_flags_seen.saturating_add(delta.stale_flags_inc);
        if delta.handoff_written {
            entry.handoff_written = true;
        }
        entry.clone()
    };

    if let Some(dir) = db_dir {
        let _lock = DbFileLock::exclusive(dir)?;
        let path = sessions_file(dir);
        let mut map = parse_sessions_file(&path)?;
        let updated = apply(&mut map);
        write_sessions_atomic(&path, &map)?;
        Ok(updated)
    } else {
        let mut map = mem_table()
            .lock()
            .map_err(|_| "in-memory sessions lock poisoned".to_string())?;
        Ok(apply(&mut map))
    }
}

/// Load all recorded per-session compliance counters sorted newest activity first.
pub fn list_session_compliance(db_dir: Option<&Path>) -> Result<Vec<SessionComplianceStats>, String> {
    let mut list: Vec<SessionComplianceStats> = if let Some(dir) = db_dir {
        let path = sessions_file(dir);
        if !path.exists() {
            return Ok(Vec::new());
        }
        let _lock = DbFileLock::shared(dir)?;
        parse_sessions_file(&path)?.into_values().collect()
    } else {
        let map = mem_table()
            .lock()
            .map_err(|_| "in-memory sessions lock poisoned".to_string())?;
        map.values().cloned().collect()
    };
    list.sort_by(|a, b| {
        b.last_activity_ms
            .cmp(&a.last_activity_ms)
            .then_with(|| a.session_id.cmp(&b.session_id))
    });
    Ok(list)
}

/// Look up compliance stats for a single `session_id`.
pub fn get_session_compliance(
    db_dir: Option<&Path>,
    session_id: &str,
) -> Result<Option<SessionComplianceStats>, String> {
    let all = list_session_compliance(db_dir)?;
    Ok(all.into_iter().find(|s| s.session_id == session_id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn session_compliance_persists_counters_and_detects_skipped_recall() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("witness_compliance_test_{}", nanos));
        fs::create_dir_all(&dir).unwrap();

        // Session A recalled first, saw 2 stale flags, wrote 3 claims, wrote handoff -> complete
        record_session_compliance(
            Some(&dir),
            "claude-run-1",
            "claude",
            Some("main"),
            ComplianceDelta {
                recalled_inc: 1,
                stale_flags_inc: 2,
                ..Default::default()
            },
        )
        .unwrap();
        let a = record_session_compliance(
            Some(&dir),
            "claude-run-1",
            "claude",
            Some("main"),
            ComplianceDelta {
                claims_written_inc: 3,
                handoff_written: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(a.compliant());
        assert_eq!(a.status(), "complete");
        assert_eq!(a.recalled_count, 1);
        assert_eq!(a.claims_written, 3);
        assert_eq!(a.stale_flags_seen, 2);
        assert!(a.handoff_written);

        // Session B skipped recall and wrote a claim -> immediately spotted as `skipped_recall`!
        let b = record_session_compliance(
            Some(&dir),
            "rogue-run-2",
            "codex",
            Some("feature/x"),
            ComplianceDelta {
                claims_written_inc: 1,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!b.compliant());
        assert_eq!(b.status(), "skipped_recall");

        let listed = list_session_compliance(Some(&dir)).unwrap();
        assert_eq!(listed.len(), 2);

        let _ = fs::remove_dir_all(&dir);
    }
}
