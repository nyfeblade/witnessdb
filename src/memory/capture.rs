//! Three-Layer Passive Event Capture, Automatic Distillation & Session-Agnostic Transfer.
//!
//! 1. **Layer 1 — Passive Event Capture (`witness capture`):**
//!    Hook target for `PostToolUse`, `PreCompact`, and `Stop` (plus CLI / fallback tailer).
//!    Stores ONLY compact structured events (pointers to Git `path` + `commit_sha` + `clause_hash`,
//!    exit codes, parsed test counts, bounded error tail & summary) — NEVER verbatim file reads or
//!    giant tool outputs. Runs `.witnessignore` + `guard::redact_secrets` pre-write on every event,
//!    writes strictly outside active recall indexes (`<db_dir>/events/events.ndjson` under `flock`),
//!    and enforces a rolling retention cap (default: 14 days OR 100 MB, oldest pruned by `witness gc`).
//! 2. **Layer 2 — Automatic Distillation (`distill_session_events`):**
//!    On `PreCompact` / `Stop`, distills durable findings from a session's captured events into
//!    the shared `project` store:
//!      - `direct` claims from edited clauses (re-anchored to `repo:<path>@<rev>` + clause SHA-256)
//!      - `empirical` claims from test pass/fail results (watching paths edited in the session)
//!      - `inferred` claims from summaries/transcripts
//!    Strictly enforces `source_trust` taint blocking (`external_untrusted` never auto-promotes to
//!    `project`), `0.72` Jaccard deduplication, and never silently overwrites `verified` or `declared`.
//! 3. **Layer 3 — Session-Agnostic Transfer (`build_recent_activity_digest`):**
//!    Treats `session_id` as provenance metadata (`origin_session`, `origin_agent`), never a silo
//!    wall, and emits a compact cross-harness recent activity digest (last N sessions across all
//!    agents: files changed, test pass/fail, open disputes) for `witness recall-packet`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use crate::engine::resolver::load_all_assertions;
use crate::engine::world::normalize_clause_for_hash;
use crate::engine::{ProposalInput, WitnessDB};
use crate::hash::ContentHash;
use crate::json::Json;
use crate::memory::compliance::{
    detect_git_branch_readonly, detect_git_repo_and_head_readonly, record_session_compliance,
    ComplianceDelta,
};
use crate::memory::glob::normalize_rel_path;
use crate::memory::guard::{redact_secrets, IgnoreMatcher};
use crate::memory::lifecycle::{extract_session_candidates, token_jaccard};
use crate::memory::topics::{
    normalize_topic_slug, DEFAULT_UNSORTED_HALF_LIFE_MS, DEFAULT_UNSORTED_TTL_MS,
    UNSORTED_DEFAULT_TTL_PROP, UNSORTED_TOPIC,
};
use crate::memory::types::{MemoryError, MemoryMeta};
use crate::model::{
    AgreementState, CommitLane, Confidentiality, EvidenceGrounding, EvidenceLevel, EvidenceType,
    FreshnessState, LifecycleState, MemoryTier, Polarity, Provenance, Role, SourceRef,
    SourceTrust, SourceType, Status, TriState, ValidWindow, Value,
};
use crate::storage::repo::now_ms;

#[cfg(unix)]
use std::os::unix::io::AsRawFd;

#[cfg(unix)]
extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
}

/// Default Layer 1 rolling age cap: 14 days in milliseconds.
pub const DEFAULT_EVENT_RETENTION_DAYS: u64 = 14;
pub const DEFAULT_EVENT_RETENTION_MS: u64 = DEFAULT_EVENT_RETENTION_DAYS * 24 * 60 * 60 * 1000;

/// Default Layer 1 rolling disk-size cap per repository: 100 MB.
pub const DEFAULT_EVENT_MAX_BYTES: u64 = 100 * 1024 * 1024;

/// Empirical test claim default TTL (7 days).
const DISTILLED_EMPIRICAL_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;

// Strict field bounds so Layer 1 NEVER bloats with verbatim file reads or giant tool output!
const MAX_COMMAND_CHARS: usize = 180;
const MAX_CLAUSE_EXCERPT_CHARS: usize = 220;
const MAX_ERROR_TAIL_CHARS: usize = 240;
const MAX_SUMMARY_CHARS: usize = 260;

// ============================================================================
// Layer 1: Compact Scrubbed Event Record & Rolling NDJSON Store
// ============================================================================

/// One compact, secret-scrubbed Layer 1 passive capture event.
/// Stored strictly outside Prolly/BM25 active recall indexes in `<db_dir>/events/events.ndjson`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedEvent {
    pub event_id: String,
    pub ts_ms: u64,
    pub hook_event: String,
    pub session_id: String,
    pub agent: String,
    pub git_branch: Option<String>,
    pub commit_sha: Option<String>,
    pub tool_name: Option<String>,
    pub path: Option<String>,
    pub clause_hash: Option<String>,
    pub clause_excerpt: Option<String>,
    pub action: String,
    pub exit_code: Option<i32>,
    pub test_passed: Option<u32>,
    pub test_failed: Option<u32>,
    pub test_ignored: Option<u32>,
    pub command: Option<String>,
    pub error_tail: Option<String>,
    pub summary: Option<String>,
    pub source_trust: SourceTrust,
    pub redacted: bool,
}

impl CapturedEvent {
    pub fn to_json(&self) -> Json {
        let mut fields = vec![
            ("action", Json::str(&self.action)),
            ("agent", Json::str(&self.agent)),
            ("event_id", Json::str(&self.event_id)),
            ("hook_event", Json::str(&self.hook_event)),
            ("redacted", Json::Bool(self.redacted)),
            ("session_id", Json::str(&self.session_id)),
            ("source_trust", self.source_trust.to_json()),
            ("ts_ms", Json::Int(self.ts_ms as i64)),
        ];
        if let Some(ref b) = self.git_branch {
            fields.push(("git_branch", Json::str(b)));
        }
        if let Some(ref c) = self.commit_sha {
            fields.push(("commit_sha", Json::str(c)));
        }
        if let Some(ref t) = self.tool_name {
            fields.push(("tool_name", Json::str(t)));
        }
        if let Some(ref p) = self.path {
            fields.push(("path", Json::str(p)));
        }
        if let Some(ref h) = self.clause_hash {
            fields.push(("clause_hash", Json::str(h)));
        }
        if let Some(ref ex) = self.clause_excerpt {
            fields.push(("clause_excerpt", Json::str(ex)));
        }
        if let Some(code) = self.exit_code {
            fields.push(("exit_code", Json::Int(code as i64)));
        }
        if let Some(n) = self.test_passed {
            fields.push(("test_passed", Json::Int(n as i64)));
        }
        if let Some(n) = self.test_failed {
            fields.push(("test_failed", Json::Int(n as i64)));
        }
        if let Some(n) = self.test_ignored {
            fields.push(("test_ignored", Json::Int(n as i64)));
        }
        if let Some(ref cmd) = self.command {
            fields.push(("command", Json::str(cmd)));
        }
        if let Some(ref err) = self.error_tail {
            fields.push(("error_tail", Json::str(err)));
        }
        if let Some(ref sum) = self.summary {
            fields.push(("summary", Json::str(sum)));
        }
        Json::obj(fields)
    }

    pub fn from_json(j: &Json) -> Result<Self, String> {
        let req = |k: &str| -> Result<String, String> {
            j.get(k)
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .ok_or_else(|| format!("missing field '{}'", k))
        };
        let opt = |k: &str| -> Option<String> {
            j.get(k)
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .filter(|s| !s.is_empty())
        };
        let opt_u32 = |k: &str| -> Option<u32> {
            j.get(k)
                .and_then(|v| v.as_i64())
                .filter(|&n| n >= 0)
                .map(|n| n as u32)
        };
        Ok(Self {
            event_id: req("event_id")?,
            ts_ms: j
                .get("ts_ms")
                .and_then(|v| v.as_i64())
                .filter(|&n| n >= 0)
                .map(|n| n as u64)
                .unwrap_or(0),
            hook_event: req("hook_event").unwrap_or_else(|_| "manual".to_string()),
            session_id: req("session_id")?,
            agent: req("agent").unwrap_or_else(|_| "agent".to_string()),
            git_branch: opt("git_branch"),
            commit_sha: opt("commit_sha"),
            tool_name: opt("tool_name"),
            path: opt("path"),
            clause_hash: opt("clause_hash"),
            clause_excerpt: opt("clause_excerpt"),
            action: req("action")?,
            exit_code: j.get("exit_code").and_then(|v| v.as_i64()).map(|n| n as i32),
            test_passed: opt_u32("test_passed"),
            test_failed: opt_u32("test_failed"),
            test_ignored: opt_u32("test_ignored"),
            command: opt("command"),
            error_tail: opt("error_tail"),
            summary: opt("summary"),
            source_trust: j
                .get("source_trust")
                .and_then(|v| v.as_str())
                .and_then(|s| SourceTrust::parse(s).ok())
                .unwrap_or(SourceTrust::RepoCode),
            redacted: j
                .get("redacted")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
        })
    }
}

/// Options for `witness capture` (CLI / hook target for `PostToolUse`, `PreCompact`, `Stop`).
#[derive(Clone, Debug)]
pub struct CaptureOptions {
    pub hook_event: String,
    pub session_id: Option<String>,
    pub agent: String,
    pub repo_dir: Option<PathBuf>,
    pub git_branch: Option<String>,
    pub tool_name: Option<String>,
    pub path: Option<String>,
    pub command: Option<String>,
    pub exit_code: Option<i32>,
    pub summary: Option<String>,
    pub source_trust: Option<SourceTrust>,
    pub auto_distill: bool,
    pub now_override_ms: Option<u64>,
}

impl Default for CaptureOptions {
    fn default() -> Self {
        Self {
            hook_event: "PostToolUse".to_string(),
            session_id: None,
            agent: "claude".to_string(),
            repo_dir: None,
            git_branch: None,
            tool_name: None,
            path: None,
            command: None,
            exit_code: None,
            summary: None,
            source_trust: None,
            auto_distill: true,
            now_override_ms: None,
        }
    }
}

/// Result returned by `capture_event_from_input` (`witness capture`).
#[derive(Clone, Debug)]
pub struct CaptureOutcome {
    pub captured: bool,
    pub blocked_by_ignore: bool,
    pub event: Option<CapturedEvent>,
    pub security_warnings: Vec<String>,
    pub distillation: Option<DistillReport>,
    pub event_log_bytes: u64,
}

impl CaptureOutcome {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("blocked_by_ignore", Json::Bool(self.blocked_by_ignore)),
            ("captured", Json::Bool(self.captured)),
            (
                "distillation",
                self.distillation
                    .as_ref()
                    .map(|d| d.to_json())
                    .unwrap_or(Json::Null),
            ),
            (
                "event",
                self.event
                    .as_ref()
                    .map(|e| e.to_json())
                    .unwrap_or(Json::Null),
            ),
            ("event_log_bytes", Json::Int(self.event_log_bytes as i64)),
            (
                "security_warnings",
                Json::Array(self.security_warnings.iter().map(Json::str).collect()),
            ),
        ])
    }
}

/// Summary report returned by `prune_captured_events` (invoked automatically by `witness gc`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EventPruneReport {
    pub scanned_events: usize,
    pub pruned_by_age: usize,
    pub pruned_by_size: usize,
    pub kept_events: usize,
    pub bytes_before: u64,
    pub bytes_after: u64,
    pub max_age_ms: u64,
    pub max_bytes: u64,
    pub dry_run: bool,
}

impl EventPruneReport {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("bytes_after", Json::Int(self.bytes_after as i64)),
            ("bytes_before", Json::Int(self.bytes_before as i64)),
            ("dry_run", Json::Bool(self.dry_run)),
            ("kept_events", Json::Int(self.kept_events as i64)),
            ("max_age_ms", Json::Int(self.max_age_ms as i64)),
            ("max_bytes", Json::Int(self.max_bytes as i64)),
            ("pruned_by_age", Json::Int(self.pruned_by_age as i64)),
            ("pruned_by_size", Json::Int(self.pruned_by_size as i64)),
            ("scanned_events", Json::Int(self.scanned_events as i64)),
        ])
    }
}

fn events_dir(db_dir: &Path) -> PathBuf {
    db_dir.join("events")
}

pub fn events_log_path(db_dir: &Path) -> PathBuf {
    events_dir(db_dir).join("events.ndjson")
}

fn events_lock_path(db_dir: &Path) -> PathBuf {
    events_dir(db_dir).join("LOCK")
}

fn distilled_state_path(db_dir: &Path) -> PathBuf {
    events_dir(db_dir).join("distilled.json")
}

#[cfg(unix)]
struct EventLockGuard {
    file: File,
}

#[cfg(unix)]
impl Drop for EventLockGuard {
    fn drop(&mut self) {
        const LOCK_UN: i32 = 8;
        unsafe {
            let _ = flock(self.file.as_raw_fd(), LOCK_UN);
        }
    }
}

#[cfg(unix)]
fn acquire_event_lock(db_dir: &Path, exclusive: bool) -> Result<EventLockGuard, String> {
    const LOCK_SH: i32 = 1;
    const LOCK_EX: i32 = 2;
    let dir = events_dir(db_dir);
    fs::create_dir_all(&dir).map_err(|e| format!("create events dir: {}", e))?;
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(events_lock_path(db_dir))
        .map_err(|e| format!("open events LOCK: {}", e))?;
    let op = if exclusive { LOCK_EX } else { LOCK_SH };
    let rc = unsafe { flock(file.as_raw_fd(), op) };
    if rc != 0 {
        return Err(format!(
            "flock events LOCK failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(EventLockGuard { file })
}

#[cfg(not(unix))]
struct EventLockGuard;

#[cfg(not(unix))]
fn acquire_event_lock(db_dir: &Path, _exclusive: bool) -> Result<EventLockGuard, String> {
    fs::create_dir_all(events_dir(db_dir)).map_err(|e| format!("create events dir: {}", e))?;
    Ok(EventLockGuard)
}

/// Append a single compact, scrubbed [`CapturedEvent`] to `<db_dir>/events/events.ndjson`.
/// Returns total log size in bytes after append.
pub fn append_captured_event(db_dir: &Path, event: &CapturedEvent) -> Result<u64, String> {
    let _lock = acquire_event_lock(db_dir, true)?;
    let log_path = events_log_path(db_dir);
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .map_err(|e| format!("open events.ndjson: {}", e))?;
    let line = event.to_json().to_compact_string();
    writeln!(f, "{}", line).map_err(|e| format!("append event: {}", e))?;
    f.flush().map_err(|e| format!("flush event: {}", e))?;
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    Ok(len)
}

/// Read all Layer 1 captured events from `<db_dir>/events/events.ndjson` (tolerating corrupt lines).
pub fn read_captured_events(db_dir: &Path) -> Result<Vec<CapturedEvent>, String> {
    let log_path = events_log_path(db_dir);
    if !log_path.exists() {
        return Ok(Vec::new());
    }
    let _lock = acquire_event_lock(db_dir, false)?;
    let f = File::open(&log_path).map_err(|e| format!("open events.ndjson: {}", e))?;
    let reader = BufReader::new(f);
    let mut out = Vec::new();
    for line in reader.lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(j) = Json::parse(trimmed) {
            if let Ok(ev) = CapturedEvent::from_json(&j) {
                out.push(ev);
            }
        }
    }
    Ok(out)
}

/// Current byte size of `<db_dir>/events/events.ndjson` (`0` if not present).
pub fn captured_events_bytes(db_dir: &Path) -> u64 {
    fs::metadata(events_log_path(db_dir))
        .map(|m| m.len())
        .unwrap_or(0)
}

/// Enforce Layer 1 rolling retention cap: drop events older than `max_age_ms` (default 14 days),
/// then drop oldest remaining events until total serialized size `<= max_bytes` (default 100 MB).
pub fn prune_captured_events(
    db_dir: &Path,
    max_age_ms: u64,
    max_bytes: u64,
    dry_run: bool,
    as_of_ms: Option<u64>,
) -> Result<EventPruneReport, String> {
    let log_path = events_log_path(db_dir);
    if !log_path.exists() {
        return Ok(EventPruneReport {
            max_age_ms,
            max_bytes,
            dry_run,
            ..Default::default()
        });
    }
    let _lock = acquire_event_lock(db_dir, true)?;
    let bytes_before = fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0);
    let eval_now = as_of_ms.unwrap_or_else(now_ms);
    let cutoff = eval_now.saturating_sub(max_age_ms);

    let f = File::open(&log_path).map_err(|e| format!("open events.ndjson: {}", e))?;
    let reader = BufReader::new(f);
    let mut parsed: Vec<(u64, String)> = Vec::new();
    for line in reader.lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(j) = Json::parse(trimmed) {
            if let Ok(ev) = CapturedEvent::from_json(&j) {
                parsed.push((ev.ts_ms, trimmed.to_string()));
            }
        }
    }
    let scanned_events = parsed.len();

    // 1. Prune by age (`ts_ms < eval_now - max_age_ms`)
    let mut after_age: Vec<(u64, String)> = Vec::with_capacity(parsed.len());
    let mut pruned_by_age = 0usize;
    for (ts, line) in parsed {
        if max_age_ms > 0 && ts < cutoff {
            pruned_by_age += 1;
        } else {
            after_age.push((ts, line));
        }
    }

    // Ensure chronological order so size pruning always drops the OLDEST events first.
    after_age.sort_by_key(|(ts, _)| *ts);

    // 2. Prune oldest by rolling byte cap (`bytes_after <= max_bytes`)
    let mut total_bytes: u64 = after_age.iter().map(|(_, l)| (l.len() + 1) as u64).sum();
    let mut start_idx = 0usize;
    let mut pruned_by_size = 0usize;
    while total_bytes > max_bytes && start_idx < after_age.len() {
        let line_bytes = (after_age[start_idx].1.len() + 1) as u64;
        total_bytes = total_bytes.saturating_sub(line_bytes);
        start_idx += 1;
        pruned_by_size += 1;
    }

    let kept = &after_age[start_idx..];
    let kept_events = kept.len();
    let bytes_after = total_bytes;

    if !dry_run && (pruned_by_age > 0 || pruned_by_size > 0) {
        let tmp_path = events_dir(db_dir).join(format!("events.ndjson.tmp.{}", std::process::id()));
        {
            let mut out = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp_path)
                .map_err(|e| format!("create temp events log: {}", e))?;
            for (_, line) in kept {
                writeln!(out, "{}", line).map_err(|e| format!("write temp events log: {}", e))?;
            }
            out.sync_all()
                .map_err(|e| format!("sync temp events log: {}", e))?;
        }
        fs::rename(&tmp_path, &log_path).map_err(|e| format!("replace events.ndjson: {}", e))?;
    }

    Ok(EventPruneReport {
        scanned_events,
        pruned_by_age,
        pruned_by_size,
        kept_events,
        bytes_before,
        bytes_after,
        max_age_ms,
        max_bytes,
        dry_run,
    })
}

/// Capture a compact, scrubbed Layer 1 event from hook stdin (Claude Code `PostToolUse`,
/// `PreCompact`, `Stop`, or fallback tailer / CLI args).
///
/// When `hook_event` is `PreCompact` or `Stop` and `opts.auto_distill` is true, automatically
/// triggers Layer 2 distillation into the shared project store!
pub fn capture_event_from_input(
    db: &mut WitnessDB,
    raw_stdin: &str,
    opts: &CaptureOptions,
) -> Result<CaptureOutcome, MemoryError> {
    let db_dir = db
        .repo()
        .root_dir()
        .map(|p| p.to_path_buf())
        .ok_or_else(|| {
            MemoryError::InvalidInput("witness capture requires an on-disk --db directory".into())
        })?;
    let ts = opts.now_override_ms.unwrap_or_else(now_ms);

    let trimmed = raw_stdin.trim();
    let parsed_json: Option<Json> = if trimmed.starts_with('{') && trimmed.ends_with('}') {
        Json::parse(trimmed).ok()
    } else {
        None
    };

    // Resolve repo root, branch, and HEAD commit sha strictly read-only!
    let json_cwd = parsed_json
        .as_ref()
        .and_then(|j| j.get("cwd"))
        .and_then(|v| v.as_str())
        .map(PathBuf::from);
    let hint_dir = opts
        .repo_dir
        .as_deref()
        .or(json_cwd.as_deref())
        .or(Some(db_dir.as_path()));
    let (detected_repo_root, commit_sha) = match detect_git_repo_and_head_readonly(hint_dir) {
        Some((r, sha)) => (Some(r), Some(sha)),
        None => (
            opts.repo_dir.clone().or(json_cwd.clone()),
            None,
        ),
    };
    let git_branch = opts
        .git_branch
        .clone()
        .or_else(|| detect_git_branch_readonly(detected_repo_root.as_deref().or(hint_dir)));

    let matcher = IgnoreMatcher::load_for_dir(detected_repo_root.as_deref().or(Some(db_dir.as_path())));

    let hook_event = parsed_json
        .as_ref()
        .and_then(|j| j.get("hook_event_name"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| opts.hook_event.clone());

    let session_id = opts
        .session_id
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            parsed_json
                .as_ref()
                .and_then(|j| j.get("session_id"))
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| format!("sess-{}", ts / 1000));

    let agent = parsed_json
        .as_ref()
        .and_then(|j| j.get("agent"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| opts.agent.clone());

    let tool_name = opts.tool_name.clone().or_else(|| {
        parsed_json
            .as_ref()
            .and_then(|j| j.get("tool_name"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    });

    let tool_input = parsed_json.as_ref().and_then(|j| j.get("tool_input"));
    let tool_response = parsed_json.as_ref().and_then(|j| j.get("tool_response"));

    let mut security_warnings: Vec<String> = Vec::new();
    let mut redacted = false;
    let mut scrub = |raw: &str, max_len: usize| -> String {
        let r = redact_secrets(raw);
        if r.had_secrets {
            redacted = true;
            security_warnings.extend(r.findings);
        }
        truncate_clean(&r.sanitized, max_len)
    };

    // Extract raw path from CLI option or tool_input (`file_path`, `path`, `target_file`).
    let raw_path = opts.path.clone().or_else(|| {
        tool_input.and_then(|ti| {
            ti.get("file_path")
                .or_else(|| ti.get("path"))
                .or_else(|| ti.get("target_file"))
                .or_else(|| ti.get("Path"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        })
    });
    let rel_path = raw_path
        .as_deref()
        .map(|p| relativize_path(p, detected_repo_root.as_deref()));

    // Enforce `.witnessignore` PRE-WRITE!
    if let Some(ref p) = rel_path {
        if let Some(pat) = matcher.matched_pattern(p) {
            security_warnings.push(format!(
                "blocked capture for ignored/secret path '{}' (.witnessignore rule '{}')",
                p, pat
            ));
            let bytes = captured_events_bytes(&db_dir);
            return Ok(CaptureOutcome {
                captured: false,
                blocked_by_ignore: true,
                event: None,
                security_warnings,
                distillation: None,
                event_log_bytes: bytes,
            });
        }
    }

    let raw_cmd = opts.command.clone().or_else(|| {
        tool_input.and_then(|ti| {
            ti.get("command")
                .or_else(|| ti.get("CommandLine"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        })
    });

    // Check if shell command references an ignored secret file path (e.g. `cat .env` / `cat id_rsa`)
    if let Some(ref cmd_s) = raw_cmd {
        for tok in cmd_s.split_whitespace() {
            let clean = tok.trim_matches(|c: char| matches!(c, '"' | '\'' | '`' | ';' | '|' | '&'));
            if (clean.contains('/') || clean.starts_with('.') || clean.ends_with(".pem") || clean.ends_with(".key"))
                && matcher.is_ignored(clean)
            {
                security_warnings.push(format!(
                    "blocked capture for command touching ignored path '{}' (.witnessignore)",
                    clean
                ));
                let bytes = captured_events_bytes(&db_dir);
                return Ok(CaptureOutcome {
                    captured: false,
                    blocked_by_ignore: true,
                    event: None,
                    security_warnings,
                    distillation: None,
                    event_log_bytes: bytes,
                });
            }
        }
    }

    // Determine source trust (`ExternalUntrusted` for web/external/PR/issue tools!)
    let source_trust = opts.source_trust.unwrap_or_else(|| {
        infer_tool_source_trust(
            tool_name.as_deref(),
            raw_cmd.as_deref(),
            rel_path.as_deref(),
            tool_input,
        )
    });

    // Extract exit_code and stdout/stderr (ephemerally in memory ONLY — never stored verbatim!)
    let exit_code = opts.exit_code.or_else(|| {
        tool_response.and_then(|tr| {
            tr.get("exit_code")
                .or_else(|| tr.get("exitCode"))
                .or_else(|| tr.get("code"))
                .and_then(|v| v.as_i64())
                .map(|n| n as i32)
        })
    });
    let tool_output_text = extract_tool_response_text(tool_response);
    let (test_passed, test_failed, test_ignored) = parse_test_counts(&tool_output_text);

    // Classify action & extract ONLY bounded structured fields (NEVER verbatim file reads!)
    let tool_low = tool_name.as_deref().unwrap_or("").to_ascii_lowercase();
    let hook_low = hook_event.to_ascii_lowercase();

    let mut clause_hash: Option<String> = None;
    let mut clause_excerpt: Option<String> = None;
    let mut error_tail: Option<String> = None;
    let mut summary: Option<String> = opts.summary.as_deref().map(|s| scrub(s, MAX_SUMMARY_CHARS));
    let command = raw_cmd.as_deref().map(|c| scrub(c, MAX_COMMAND_CHARS));

    let action = if hook_low == "precompact" || hook_low == "pre_compact" {
        if summary.is_none() {
            if let Some(ref j) = parsed_json {
                if let Some(s) = j
                    .get("last_assistant_message")
                    .or_else(|| j.get("summary"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    summary = Some(scrub(s, MAX_SUMMARY_CHARS));
                }
            }
        }
        "pre_compact".to_string()
    } else if hook_low == "stop" || hook_low == "sessionend" {
        if summary.is_none() {
            if let Some(ref j) = parsed_json {
                if let Some(s) = j
                    .get("last_assistant_message")
                    .or_else(|| j.get("summary"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    summary = Some(scrub(s, MAX_SUMMARY_CHARS));
                }
            }
        }
        "stop".to_string()
    } else if matches!(
        tool_low.as_str(),
        "edit" | "multiedit" | "edit_file" | "replace_file_content" | "write" | "write_file" | "notebookedit"
    ) {
        // Extract ONLY one compact edited clause + its SHA-256 hash — NEVER full file contents!
        let edited_snippet = tool_input.and_then(|ti| {
            ti.get("new_string")
                .or_else(|| ti.get("replacement"))
                .or_else(|| ti.get("Replacement"))
                .or_else(|| ti.get("content"))
                .or_else(|| ti.get("Content"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        });
        if let Some(ref snip) = edited_snippet {
            if let Some(best_clause) = pick_best_edited_clause(snip) {
                let scrubbed_clause = scrub(&best_clause, MAX_CLAUSE_EXCERPT_CHARS);
                if !scrubbed_clause.is_empty() {
                    let h = ContentHash::of(normalize_clause_for_hash(&scrubbed_clause).as_bytes())
                        .to_hex();
                    clause_hash = Some(h);
                    clause_excerpt = Some(scrubbed_clause);
                }
            }
        }
        if summary.is_none() {
            if let Some(ref p) = rel_path {
                summary = Some(scrub(&format!("edited {}", p), MAX_SUMMARY_CHARS));
            }
        }
        if tool_low.contains("write") {
            "file_write".to_string()
        } else {
            "file_edit".to_string()
        }
    } else if matches!(
        tool_low.as_str(),
        "read" | "read_file" | "view_file" | "grep" | "grep_search" | "glob" | "find" | "ls"
    ) {
        // NEVER store verbatim file reads or giant grep outputs — pointer only!
        if summary.is_none() {
            if let Some(ref p) = rel_path {
                summary = Some(scrub(&format!("read {}", p), MAX_SUMMARY_CHARS));
            } else {
                summary = Some(format!("{} query", tool_low));
            }
        }
        "file_read".to_string()
    } else if command.is_some()
        || test_passed.is_some()
        || test_failed.is_some()
        || matches!(tool_low.as_str(), "bash" | "shell" | "run_command" | "terminal")
    {
        let is_test = test_passed.is_some()
            || test_failed.is_some()
            || command
                .as_deref()
                .map(command_looks_like_test)
                .unwrap_or(false);
        let failed = exit_code.map(|c| c != 0).unwrap_or(false)
            || test_failed.map(|f| f > 0).unwrap_or(false);
        if failed && !tool_output_text.is_empty() {
            let tail = extract_short_error_tail(&tool_output_text);
            if !tail.is_empty() {
                error_tail = Some(scrub(&tail, MAX_ERROR_TAIL_CHARS));
            }
        }
        if summary.is_none() {
            let cmd_disp = command.as_deref().unwrap_or("command");
            let status_txt = if is_test {
                match (test_passed, test_failed) {
                    (Some(p), Some(f)) => format!(
                        "{}: {} passed, {} failed (exit={})",
                        cmd_disp,
                        p,
                        f,
                        exit_code.unwrap_or(if f > 0 { 1 } else { 0 })
                    ),
                    _ => format!(
                        "{} (exit={})",
                        cmd_disp,
                        exit_code.unwrap_or(0)
                    ),
                }
            } else {
                format!("{} (exit={})", cmd_disp, exit_code.unwrap_or(0))
            };
            summary = Some(scrub(&status_txt, MAX_SUMMARY_CHARS));
        }
        if is_test {
            "test_run".to_string()
        } else {
            "command".to_string()
        }
    } else {
        if summary.is_none() && !trimmed.is_empty() && parsed_json.is_none() {
            summary = Some(scrub(trimmed, MAX_SUMMARY_CHARS));
        }
        "summary".to_string()
    };

    let id_seed = format!(
        "{}|{}|{}|{}|{}|{}",
        ts,
        session_id,
        action,
        rel_path.as_deref().unwrap_or(""),
        command.as_deref().unwrap_or(""),
        summary.as_deref().unwrap_or("")
    );
    let event_id = format!("ev_{}_{}", ts, &ContentHash::of(id_seed.as_bytes()).to_hex()[..8]);

    let event = CapturedEvent {
        event_id,
        ts_ms: ts,
        hook_event: hook_event.clone(),
        session_id: session_id.clone(),
        agent: agent.clone(),
        git_branch: git_branch.clone(),
        commit_sha,
        tool_name,
        path: rel_path,
        clause_hash,
        clause_excerpt,
        action: action.clone(),
        exit_code,
        test_passed,
        test_failed,
        test_ignored,
        command,
        error_tail,
        summary,
        source_trust,
        redacted,
    };

    let event_log_bytes = append_captured_event(&db_dir, &event).map_err(MemoryError::Storage)?;

    // Layer 2 automatic distillation triggers automatically on `PreCompact` and `Stop`!
    let should_distill = opts.auto_distill
        && matches!(
            action.as_str(),
            "pre_compact" | "stop"
        );
    let distillation = if should_distill {
        let extra_text = if !trimmed.is_empty() {
            Some(trimmed)
        } else {
            opts.summary.as_deref()
        };
        let d_opts = DistillOptions {
            session_id: Some(session_id),
            agent: Some(agent),
            repo_dir: detected_repo_root,
            git_branch,
            extra_summary_stdin: extra_text.map(|s| s.to_string()),
        };
        Some(distill_session_events(db, &d_opts)?)
    } else {
        None
    };

    Ok(CaptureOutcome {
        captured: true,
        blocked_by_ignore: false,
        event: Some(event),
        security_warnings,
        distillation,
        event_log_bytes,
    })
}

// ============================================================================
// Layer 2: Automatic Distillation Into Shared `project` Memory
// ============================================================================

/// Options for Layer 2 automatic distillation (`distill_session_events`).
#[derive(Clone, Debug, Default)]
pub struct DistillOptions {
    /// Distill events for this `session_id` (or ALL undistilled sessions when `None`).
    pub session_id: Option<String>,
    pub agent: Option<String>,
    pub repo_dir: Option<PathBuf>,
    pub git_branch: Option<String>,
    /// Optional raw PreCompact / Stop stdin (Claude Code JSON hook payload or plain summary text).
    pub extra_summary_stdin: Option<String>,
}

/// One durable claim automatically distilled into the shared project store.
#[derive(Clone, Debug)]
pub struct DistilledClaimEntry {
    pub claim_id: String,
    pub evidence: String,
    pub evidence_type: String,
    pub topic: String,
    pub claim: String,
    pub origin_session: String,
    pub origin_agent: String,
}

impl DistilledClaimEntry {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("claim", Json::str(&self.claim)),
            ("claim_id", Json::str(&self.claim_id)),
            ("evidence", Json::str(&self.evidence)),
            ("evidence_type", Json::str(&self.evidence_type)),
            ("origin_agent", Json::str(&self.origin_agent)),
            ("origin_session", Json::str(&self.origin_session)),
            ("topic", Json::str(&self.topic)),
        ])
    }
}

/// Summary report emitted by Layer 2 automatic distillation.
#[derive(Clone, Debug, Default)]
pub struct DistillReport {
    pub sessions_distilled: Vec<String>,
    pub events_considered: usize,
    pub direct_claims: Vec<DistilledClaimEntry>,
    pub empirical_claims: Vec<DistilledClaimEntry>,
    pub inferred_claims: Vec<DistilledClaimEntry>,
    pub blocked_untrusted: Vec<String>,
    pub skipped_duplicates: Vec<String>,
    pub skipped_protected: Vec<String>,
    pub security_warnings: Vec<String>,
}

impl DistillReport {
    pub fn total_distilled(&self) -> usize {
        self.direct_claims.len() + self.empirical_claims.len() + self.inferred_claims.len()
    }

    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            (
                "blocked_untrusted",
                Json::Array(self.blocked_untrusted.iter().map(Json::str).collect()),
            ),
            (
                "direct_claims",
                Json::Array(self.direct_claims.iter().map(|c| c.to_json()).collect()),
            ),
            (
                "empirical_claims",
                Json::Array(self.empirical_claims.iter().map(|c| c.to_json()).collect()),
            ),
            ("events_considered", Json::Int(self.events_considered as i64)),
            (
                "inferred_claims",
                Json::Array(self.inferred_claims.iter().map(|c| c.to_json()).collect()),
            ),
            (
                "security_warnings",
                Json::Array(self.security_warnings.iter().map(Json::str).collect()),
            ),
            (
                "sessions_distilled",
                Json::Array(self.sessions_distilled.iter().map(Json::str).collect()),
            ),
            (
                "skipped_duplicates",
                Json::Array(self.skipped_duplicates.iter().map(Json::str).collect()),
            ),
            (
                "skipped_protected",
                Json::Array(self.skipped_protected.iter().map(Json::str).collect()),
            ),
            ("total_distilled", Json::Int(self.total_distilled() as i64)),
        ])
    }
}

fn load_distilled_ids(db_dir: &Path) -> HashSet<String> {
    let p = distilled_state_path(db_dir);
    let Ok(s) = fs::read_to_string(&p) else {
        return HashSet::new();
    };
    let Ok(j) = Json::parse(&s) else {
        return HashSet::new();
    };
    j.get("event_ids")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

fn save_distilled_ids(db_dir: &Path, ids: &HashSet<String>) -> Result<(), String> {
    let _lock = acquire_event_lock(db_dir, true)?;
    let mut sorted: Vec<&String> = ids.iter().collect();
    sorted.sort();
    // Bound persisted watermark list to most recent 20k IDs so metadata stays tiny too.
    let start = sorted.len().saturating_sub(20_000);
    let payload = Json::obj(vec![(
        "event_ids",
        Json::Array(sorted[start..].iter().map(|s| Json::str(*s)).collect()),
    )])
    .to_compact_string();
    let tmp = events_dir(db_dir).join(format!("distilled.json.tmp.{}", std::process::id()));
    fs::write(&tmp, payload.as_bytes()).map_err(|e| format!("write distilled watermark: {}", e))?;
    fs::rename(&tmp, distilled_state_path(db_dir))
        .map_err(|e| format!("rename distilled watermark: {}", e))?;
    Ok(())
}

/// Automatically distill durable findings from Layer 1 captured events into the shared
/// `project` memory store (`direct` from edited clauses, `empirical` from test pass/fail runs,
/// `inferred` from summaries), honoring `source_trust` taint blocking, `0.72` Jaccard dedupe,
/// and strict protection of existing `verified`/`declared` claims!
pub fn distill_session_events(
    db: &mut WitnessDB,
    opts: &DistillOptions,
) -> Result<DistillReport, MemoryError> {
    db.refresh_from_disk().map_err(MemoryError::Storage)?;
    let db_dir = db
        .repo()
        .root_dir()
        .map(|p| p.to_path_buf())
        .ok_or_else(|| {
            MemoryError::InvalidInput("distill requires an on-disk --db directory".into())
        })?;

    let all_events = read_captured_events(&db_dir).map_err(MemoryError::Storage)?;
    let mut distilled_ids = load_distilled_ids(&db_dir);

    let pending: Vec<CapturedEvent> = all_events
        .into_iter()
        .filter(|ev| {
            if distilled_ids.contains(&ev.event_id) {
                return false;
            }
            if let Some(ref sid) = opts.session_id {
                ev.session_id == *sid
            } else {
                true
            }
        })
        .collect();

    let repo_root = opts.repo_dir.clone().or_else(|| {
        detect_git_repo_and_head_readonly(Some(&db_dir)).map(|(r, _)| r)
    });
    let matcher = IgnoreMatcher::load_for_dir(repo_root.as_deref().or(Some(&db_dir)));

    let mut report = DistillReport {
        events_considered: pending.len(),
        ..Default::default()
    };

    // Snapshot existing active claims for 0.72 Jaccard dedupe & verified/declared protection!
    let eval_now = now_ms();
    let tree = db.current_tree().map_err(MemoryError::Storage)?;
    let existing_assertions = load_all_assertions(&tree).map_err(MemoryError::Storage)?;
    let mut active_claims: Vec<(String, String, EvidenceLevel, Option<String>)> = Vec::new();
    let mut protected_ea: HashSet<(String, String)> = HashSet::new();
    let mut existing_test_claims: HashMap<(String, String, String), String> = HashMap::new();
    for a in &existing_assertions {
        let st = a.effective_epistemic_state(eval_now);
        if st.lifecycle == LifecycleState::Active && a.status == Status::InEffect {
            active_claims.push((
                a.id.clone(),
                a.claim.clone(),
                st.evidence,
                a.git_branch.clone(),
            ));
            if matches!(st.evidence, EvidenceLevel::Verified | EvidenceLevel::Declared) {
                protected_ea.insert(a.logical_claim_key());
            }
            if a.entity.starts_with("test:") && a.attribute == "last_result" {
                existing_test_claims.insert(
                    (
                        a.entity.clone(),
                        a.attribute.clone(),
                        a.git_branch.clone().unwrap_or_default(),
                    ),
                    a.id.clone(),
                );
            }
        }
    }

    // Group pending events by session_id so watched globs from edits attach to that session's test runs!
    let mut by_session: BTreeMap<String, Vec<CapturedEvent>> = BTreeMap::new();
    for ev in &pending {
        by_session
            .entry(ev.session_id.clone())
            .or_default()
            .push(ev.clone());
    }
    if by_session.is_empty() {
        if let Some(ref sid) = opts.session_id {
            if opts.extra_summary_stdin.is_some() {
                by_session.insert(sid.clone(), Vec::new());
            }
        }
    }

    for (sid, sess_events) in by_session {
        report.sessions_distilled.push(sid.clone());
        let sess_agent = sess_events
            .last()
            .map(|e| e.agent.clone())
            .or_else(|| opts.agent.clone())
            .unwrap_or_else(|| "agent".to_string());
        let sess_branch = sess_events
            .iter()
            .rev()
            .find_map(|e| e.git_branch.clone())
            .or_else(|| opts.git_branch.clone());

        // Collect all repo paths touched in this session (for empirical test `watch_globs`!)
        let mut touched_paths: BTreeSet<String> = BTreeSet::new();
        for ev in &sess_events {
            if matches!(ev.action.as_str(), "file_edit" | "file_write") {
                if let Some(ref p) = ev.path {
                    if !matcher.is_ignored(p) {
                        touched_paths.insert(p.clone());
                    }
                }
            }
        }

        // --- (A) Distill `direct` claims from edited clauses ---
        // Keep the latest edit per `(path, clause_hash)` to avoid redundant churn in one session.
        let mut seen_edit_keys: HashSet<(String, String)> = HashSet::new();
        for ev in sess_events.iter().rev() {
            if !matches!(ev.action.as_str(), "file_edit" | "file_write") {
                continue;
            }
            if ev.source_trust == SourceTrust::ExternalUntrusted {
                report.blocked_untrusted.push(format!(
                    "{}: blocked untrusted edit event from auto-promoting to project",
                    ev.event_id
                ));
                continue;
            }
            let (Some(ref rel_path), Some(ref excerpt)) = (&ev.path, &ev.clause_excerpt) else {
                continue;
            };
            if matcher.is_ignored(rel_path) {
                report.security_warnings.push(format!(
                    "distill skipped ignored path '{}' (.witnessignore)",
                    rel_path
                ));
                continue;
            }
            let ch = ev.clause_hash.clone().unwrap_or_else(|| {
                ContentHash::of(normalize_clause_for_hash(excerpt).as_bytes()).to_hex()
            });
            if !seen_edit_keys.insert((rel_path.clone(), ch.clone())) {
                continue;
            }

            let red_ex = redact_secrets(excerpt);
            if red_ex.had_secrets {
                report.security_warnings.extend(red_ex.findings);
                // Never ground a verbatim quote containing secrets!
                continue;
            }
            let clean_excerpt = red_ex.sanitized;

            // Read the file on disk (read-only) to register immutable `repo:<path>@<rev>` source
            // and verify verbatim quote + clause SHA-256 anchor!
            let disk_file = repo_root
                .as_ref()
                .map(|r| r.join(rel_path))
                .filter(|p| p.is_file())
                .or_else(|| {
                    let direct = PathBuf::from(rel_path);
                    direct.is_file().then_some(direct)
                });
            let Some(file_path) = disk_file else {
                continue;
            };
            let Ok(raw_bytes) = fs::read(&file_path) else {
                continue;
            };
            let Ok(file_text) = std::str::from_utf8(&raw_bytes) else {
                continue;
            };
            if !file_text.contains(&clean_excerpt)
                && !normalize_clause_for_hash(file_text)
                    .contains(&normalize_clause_for_hash(&clean_excerpt))
            {
                continue;
            }

            let claim_text = format!("In {}: {}", rel_path, clean_excerpt);
            if is_jaccard_duplicate(&active_claims, &claim_text, sess_branch.as_deref()) {
                report.skipped_duplicates.push(claim_text);
                continue;
            }

            let body_hash_short = ContentHash::of(&raw_bytes).to_hex()[..10].to_string();
            let rev_token = match &ev.commit_sha {
                Some(sha) if !sha.is_empty() => format!("wt-{}-{}", &sha[..sha.len().min(7)], &body_hash_short[..6]),
                _ => format!("wt-{}", body_hash_short),
            };
            let Ok(sref) = SourceRef::repo(rel_path, rev_token) else {
                continue;
            };
            let src = match db.register_source_ref(
                &sref,
                rel_path,
                None,
                Some(SourceType::OfficialDoc),
                Some(sess_agent.clone()),
                None,
                Some(&raw_bytes),
                Confidentiality::public(),
                Role::Reviewer,
                &sess_agent,
            ) {
                Ok(s) => s,
                Err(_) => continue,
            };

            let topic = infer_topic_from_path(rel_path);
            let mut props = BTreeMap::from([
                ("origin_session".to_string(), Value::Str(sid.clone())),
                ("origin_agent".to_string(), Value::Str(sess_agent.clone())),
                ("distilled_from_event".to_string(), Value::Str(ev.event_id.clone())),
            ]);
            let (ttl_ms, half_life_ms) = if topic == UNSORTED_TOPIC {
                props.insert(UNSORTED_DEFAULT_TTL_PROP.to_string(), Value::Bool(true));
                (
                    Some(DEFAULT_UNSORTED_TTL_MS),
                    Some(DEFAULT_UNSORTED_HALF_LIFE_MS),
                )
            } else {
                (None, None)
            };
            let prop = ProposalInput {
                entity: format!("file:{}", rel_path),
                attribute: format!("clause_{}", &ch[..8]),
                value: Value::Str(clean_excerpt.clone()),
                polarity: Polarity::Positive,
                claim: claim_text.clone(),
                particulars: None,
                kind: "distilled_direct".to_string(),
                provenance: Provenance::Recorded,
                grounding: EvidenceGrounding::FullQuote {
                    quote: clean_excerpt.clone(),
                    source_line: format!("Source: [{}]", src.id),
                },
                source_ids: vec![src.id],
                source_date: None,
                source_timestamp: None,
                feature_version: None,
                valid_window: ValidWindow::default(),
                properties: props,
                key_spec: None,
                derived_from: Vec::new(),
                confidentiality: Confidentiality::public(),
                lane: CommitLane::Lane1Autonomous,
                hedged: TriState::AttestedFalse {
                    by: sess_agent.clone(),
                    at: "distill".to_string(),
                },
                approval_id: None,
            };
            let meta = MemoryMeta {
                evidence: Some(EvidenceLevel::Verified),
                freshness: Some(FreshnessState::Current),
                agreement: Some(AgreementState::Uncontested),
                lifecycle: Some(LifecycleState::Active),
                evidence_type: Some(EvidenceType::Direct),
                source_trust: Some(SourceTrust::RepoCode),
                watch_globs: Vec::new(),
                git_branch: ev.git_branch.clone().or_else(|| sess_branch.clone()),
                env: None,
                scope: Some("project".to_string()),
                tier: Some(MemoryTier::Durable),
                ttl_ms,
                half_life_ms,
                topic: Some(topic.clone()),
            };
            if let Ok(a) = db.commit_assertion_with_memory(prop, meta, Role::Reviewer, &sess_agent) {
                let effective_topic = a.effective_topic().to_string();
                active_claims.push((
                    a.id.clone(),
                    claim_text.clone(),
                    EvidenceLevel::Verified,
                    a.git_branch.clone(),
                ));
                report.direct_claims.push(DistilledClaimEntry {
                    claim_id: a.id,
                    evidence: "verified".to_string(),
                    evidence_type: "direct".to_string(),
                    topic: effective_topic,
                    claim: claim_text,
                    origin_session: sid.clone(),
                    origin_agent: sess_agent.clone(),
                });
            }
        }

        // --- (B) Distill `empirical` claims from test pass/fail runs ---
        // Keep the latest run per distinct test command in this session!
        let mut latest_test_by_cmd: BTreeMap<String, CapturedEvent> = BTreeMap::new();
        for ev in &sess_events {
            if ev.action == "test_run" {
                let key = ev
                    .command
                    .clone()
                    .unwrap_or_else(|| "test_suite".to_string());
                latest_test_by_cmd.insert(key, ev.clone());
            }
        }
        for (cmd_key, ev) in latest_test_by_cmd {
            if ev.source_trust == SourceTrust::ExternalUntrusted {
                report.blocked_untrusted.push(format!(
                    "{}: blocked untrusted test_run event from auto-promoting to project",
                    ev.event_id
                ));
                continue;
            }
            let failed = ev.exit_code.map(|c| c != 0).unwrap_or(false)
                || ev.test_failed.map(|f| f > 0).unwrap_or(false);
            let outcome_word = if failed { "FAILED" } else { "PASSED" };
            let counts_str = match (ev.test_passed, ev.test_failed) {
                (Some(p), Some(f)) => format!(" ({} passed, {} failed)", p, f),
                _ => String::new(),
            };
            let err_suffix = ev
                .error_tail
                .as_deref()
                .map(|e| format!(" — {}", truncate_clean(e, 120)))
                .unwrap_or_default();
            let run_summary = format!(
                "Test `{}` {}{}{}",
                cmd_key, outcome_word, counts_str, err_suffix
            );
            let red_sum = redact_secrets(&run_summary);
            if red_sum.had_secrets {
                report.security_warnings.extend(red_sum.findings);
            }
            let clean_summary = red_sum.sanitized;

            let cmd_slug = slugify_cmd(&cmd_key);
            let entity = format!("test:{}", cmd_slug);
            let attribute = "last_result".to_string();
            let branch_key = ev
                .git_branch
                .clone()
                .or_else(|| sess_branch.clone())
                .unwrap_or_default();

            let prior_id = existing_test_claims
                .get(&(entity.clone(), attribute.clone(), branch_key.clone()))
                .cloned();
            if prior_id.is_none()
                && is_jaccard_duplicate(&active_claims, &clean_summary, ev.git_branch.as_deref().or(sess_branch.as_deref()))
            {
                report.skipped_duplicates.push(clean_summary);
                continue;
            }

            let run_id = format!(
                "test-{}-{}",
                &ContentHash::of(sid.as_bytes()).to_hex()[..6],
                &ContentHash::of(format!("{}|{}", ev.event_id, clean_summary).as_bytes()).to_hex()[..8]
            );
            let Ok(run_ref) = SourceRef::run(&run_id) else {
                continue;
            };
            let src = match db.register_source_ref(
                &run_ref,
                &format!("test run: {}", cmd_key),
                None,
                Some(SourceType::OfficialDoc),
                Some(sess_agent.clone()),
                None,
                Some(clean_summary.as_bytes()),
                Confidentiality::public(),
                Role::Reviewer,
                &sess_agent,
            ) {
                Ok(s) => s,
                Err(_) => continue,
            };

            let watch_globs: Vec<String> = touched_paths.iter().cloned().collect();
            let props = BTreeMap::from([
                ("origin_session".to_string(), Value::Str(sid.clone())),
                ("origin_agent".to_string(), Value::Str(sess_agent.clone())),
                ("distilled_from_event".to_string(), Value::Str(ev.event_id.clone())),
                (
                    "exit_code".to_string(),
                    Value::Int(ev.exit_code.unwrap_or(if failed { 1 } else { 0 }) as i64),
                ),
            ]);
            let prop = ProposalInput {
                entity: entity.clone(),
                attribute: attribute.clone(),
                value: Value::Str(outcome_word.to_ascii_lowercase()),
                polarity: Polarity::Positive,
                claim: clean_summary.clone(),
                particulars: None,
                kind: "distilled_empirical".to_string(),
                provenance: Provenance::Recorded,
                grounding: EvidenceGrounding::FullQuote {
                    quote: clean_summary.clone(),
                    source_line: format!("Source: [{}]", src.id),
                },
                source_ids: vec![src.id],
                source_date: None,
                source_timestamp: None,
                feature_version: None,
                valid_window: ValidWindow::default(),
                properties: props,
                key_spec: None,
                derived_from: Vec::new(),
                confidentiality: Confidentiality::public(),
                lane: CommitLane::Lane1Autonomous,
                hedged: TriState::AttestedFalse {
                    by: sess_agent.clone(),
                    at: "distill".to_string(),
                },
                approval_id: None,
            };
            let meta = MemoryMeta {
                evidence: Some(EvidenceLevel::Verified),
                freshness: Some(FreshnessState::Current),
                agreement: Some(AgreementState::Uncontested),
                lifecycle: Some(LifecycleState::Active),
                evidence_type: Some(EvidenceType::Empirical),
                source_trust: Some(SourceTrust::RepoCode),
                watch_globs,
                git_branch: ev.git_branch.clone().or_else(|| sess_branch.clone()),
                env: None,
                scope: Some("project".to_string()),
                tier: Some(MemoryTier::Durable),
                ttl_ms: Some(DISTILLED_EMPIRICAL_TTL_MS),
                half_life_ms: Some(DISTILLED_EMPIRICAL_TTL_MS / 2),
                topic: Some("testing".to_string()),
            };
            if let Ok(a) = db.commit_assertion_with_memory(prop, meta, Role::Reviewer, &sess_agent) {
                if let Some(old_id) = prior_id {
                    if old_id != a.id {
                        let _ = db.maintain_replace(&old_id, &a.id, Role::Owner, &sess_agent);
                    }
                }
                existing_test_claims.insert((entity, attribute, branch_key), a.id.clone());
                active_claims.push((
                    a.id.clone(),
                    clean_summary.clone(),
                    EvidenceLevel::Verified,
                    a.git_branch.clone(),
                ));
                report.empirical_claims.push(DistilledClaimEntry {
                    claim_id: a.id,
                    evidence: "verified".to_string(),
                    evidence_type: "empirical".to_string(),
                    topic: "testing".to_string(),
                    claim: clean_summary,
                    origin_session: sid.clone(),
                    origin_agent: sess_agent.clone(),
                });
            }
        }

        // --- (C) Distill `inferred` claims from summaries & PreCompact/Stop transcripts ---
        let mut summary_inputs: Vec<(String, SourceTrust)> = Vec::new();
        for ev in &sess_events {
            if matches!(ev.action.as_str(), "pre_compact" | "stop" | "summary") {
                if let Some(ref s) = ev.summary {
                    summary_inputs.push((s.clone(), ev.source_trust));
                }
            }
        }
        if let Some(ref raw_extra) = opts.extra_summary_stdin {
            let (_, extracted) = extract_session_candidates(raw_extra, 12);
            for cand in extracted {
                summary_inputs.push((cand, SourceTrust::RepoCode));
            }
        }

        for (raw_cand, trust) in summary_inputs {
            if trust == SourceTrust::ExternalUntrusted {
                report.blocked_untrusted.push(format!(
                    "blocked external_untrusted summary from distilling to shared project memory: {}",
                    truncate_clean(&raw_cand, 80)
                ));
                continue;
            }
            // Block candidates citing ignored secret paths
            let mut hit_ignored = false;
            for tok in raw_cand.split_whitespace() {
                let clean_tok = tok.trim_matches(|c: char| matches!(c, '`' | '"' | '\'' | '(' | ')' | ',' | ';' | ':'));
                if (clean_tok.contains('/') || clean_tok.starts_with('.') || clean_tok.ends_with(".pem") || clean_tok.ends_with(".key"))
                    && matcher.is_ignored(clean_tok)
                {
                    report.security_warnings.push(format!(
                        "distill blocked summary referencing ignored path '{}'",
                        clean_tok
                    ));
                    hit_ignored = true;
                    break;
                }
            }
            if hit_ignored {
                continue;
            }

            let red = redact_secrets(&raw_cand);
            if red.had_secrets {
                report.security_warnings.extend(red.findings);
            }
            let cand_text = truncate_clean(&red.sanitized, MAX_SUMMARY_CHARS);
            if cand_text.len() < 12 {
                continue;
            }

            // NEVER silently overwrite verified or declared claims, and respect 0.72 Jaccard dedupe!
            if let Some(matched_ev) =
                matching_active_evidence(&active_claims, &cand_text, sess_branch.as_deref())
            {
                if matches!(matched_ev, EvidenceLevel::Verified | EvidenceLevel::Declared) {
                    report.skipped_protected.push(cand_text);
                } else {
                    report.skipped_duplicates.push(cand_text);
                }
                continue;
            }

            let h = ContentHash::of(cand_text.to_ascii_lowercase().as_bytes()).to_hex();
            let entity = "distilled:summary".to_string();
            let attribute = format!("note_{}", &h[..10]);
            if protected_ea.contains(&(entity.clone(), attribute.clone())) {
                report.skipped_protected.push(cand_text);
                continue;
            }

            let props = BTreeMap::from([
                ("origin_session".to_string(), Value::Str(sid.clone())),
                ("origin_agent".to_string(), Value::Str(sess_agent.clone())),
                (UNSORTED_DEFAULT_TTL_PROP.to_string(), Value::Bool(true)),
            ]);
            let prop = ProposalInput {
                entity,
                attribute,
                value: Value::Str(cand_text.clone()),
                polarity: Polarity::Positive,
                claim: cand_text.clone(),
                particulars: None,
                kind: "distilled_inferred".to_string(),
                provenance: Provenance::Reported,
                grounding: EvidenceGrounding::Axiomatic {
                    event_ref: format!("distill-summary:{}", sid),
                },
                source_ids: Vec::new(),
                source_date: None,
                source_timestamp: None,
                feature_version: None,
                valid_window: ValidWindow::default(),
                properties: props,
                key_spec: None,
                derived_from: Vec::new(),
                confidentiality: Confidentiality::public(),
                lane: CommitLane::Lane0Axiomatic,
                hedged: TriState::AttestedTrue {
                    by: sess_agent.clone(),
                    at: "distill".to_string(),
                },
                approval_id: None,
            };
            let meta = MemoryMeta {
                evidence: Some(EvidenceLevel::Inferred),
                freshness: Some(FreshnessState::Current),
                agreement: Some(AgreementState::Uncontested),
                lifecycle: Some(LifecycleState::Active),
                evidence_type: Some(EvidenceType::Direct),
                source_trust: Some(SourceTrust::RepoCode),
                watch_globs: Vec::new(),
                git_branch: sess_branch.clone(),
                env: None,
                scope: Some("project".to_string()),
                tier: Some(MemoryTier::SessionScratch),
                ttl_ms: Some(DEFAULT_UNSORTED_TTL_MS),
                half_life_ms: Some(DEFAULT_UNSORTED_HALF_LIFE_MS),
                topic: Some(UNSORTED_TOPIC.to_string()),
            };
            if let Ok(a) = db.commit_assertion_with_memory(prop, meta, Role::Owner, &sess_agent) {
                active_claims.push((
                    a.id.clone(),
                    cand_text.clone(),
                    EvidenceLevel::Inferred,
                    a.git_branch.clone(),
                ));
                report.inferred_claims.push(DistilledClaimEntry {
                    claim_id: a.id,
                    evidence: "inferred".to_string(),
                    evidence_type: "direct".to_string(),
                    topic: UNSORTED_TOPIC.to_string(),
                    claim: cand_text,
                    origin_session: sid.clone(),
                    origin_agent: sess_agent.clone(),
                });
            }
        }

        let _ = record_session_compliance(
            Some(&db_dir),
            &sid,
            &sess_agent,
            sess_branch.as_deref(),
            ComplianceDelta {
                claims_written_inc: report.total_distilled() as u64,
                handoff_written: true,
                ..Default::default()
            },
        );
    }

    // Mark considered events as distilled for idempotency!
    if !pending.is_empty() {
        for ev in &pending {
            distilled_ids.insert(ev.event_id.clone());
        }
        save_distilled_ids(&db_dir, &distilled_ids).map_err(MemoryError::Storage)?;
    }

    Ok(report)
}

// ============================================================================
// Layer 3: Session-Agnostic Cross-Harness Recent Activity Digest
// ============================================================================

/// Compact cross-harness activity summary for one recent session (Claude, Codex, Cursor, etc.).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionActivityDigest {
    pub session_id: String,
    pub agent: String,
    pub git_branch: Option<String>,
    pub last_ts_ms: u64,
    pub event_count: usize,
    pub files_changed: Vec<String>,
    pub tests_passed: u32,
    pub tests_failed: u32,
    pub test_status: String, // "pass" | "fail" | "none"
    pub last_error_tail: Option<String>,
    pub summary: Option<String>,
}

impl SessionActivityDigest {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("agent", Json::str(&self.agent)),
            ("event_count", Json::Int(self.event_count as i64)),
            (
                "files_changed",
                Json::Array(self.files_changed.iter().map(Json::str).collect()),
            ),
            (
                "git_branch",
                self.git_branch
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
            (
                "last_error_tail",
                self.last_error_tail
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
            ("last_ts_ms", Json::Int(self.last_ts_ms as i64)),
            ("session_id", Json::str(&self.session_id)),
            (
                "summary",
                self.summary
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
            ("test_status", Json::str(&self.test_status)),
            ("tests_failed", Json::Int(self.tests_failed as i64)),
            ("tests_passed", Json::Int(self.tests_passed as i64)),
        ])
    }

    /// Render a single ultra-compact line (~16–28 tokens) for `witness recall-packet`.
    pub fn format_compact_line(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if !self.files_changed.is_empty() {
            let preview: Vec<&str> = self.files_changed.iter().take(3).map(|s| s.as_str()).collect();
            let extra = if self.files_changed.len() > 3 {
                format!(" (+{})", self.files_changed.len() - 3)
            } else {
                String::new()
            };
            parts.push(format!("edited: {}{}", preview.join(", "), extra));
        }
        if self.test_status != "none" {
            if self.tests_passed > 0 || self.tests_failed > 0 {
                parts.push(format!(
                    "tests: {} ({}p/{}f)",
                    self.test_status.to_uppercase(),
                    self.tests_passed,
                    self.tests_failed
                ));
            } else {
                parts.push(format!("tests: {}", self.test_status.to_uppercase()));
            }
        }
        if let Some(ref err) = self.last_error_tail {
            parts.push(format!("err: {}", truncate_clean(err, 72)));
        } else if let Some(ref s) = self.summary {
            if parts.is_empty() {
                parts.push(truncate_clean(s, 110));
            }
        }
        if parts.is_empty() {
            parts.push(format!("{} event(s)", self.event_count));
        }
        let br = self
            .git_branch
            .as_deref()
            .map(|b| format!(" @{}", b))
            .unwrap_or_default();
        format!(
            "- [{}/{}{}] {}",
            self.agent,
            truncate_clean(&self.session_id, 20),
            br,
            parts.join(" | ")
        )
    }
}

/// Build a compact cross-harness digest of the last `max_sessions` sessions across ALL agents
/// (Claude, Codex, Cursor, Antigravity, etc.) from `<db_dir>/events/events.ndjson`.
pub fn build_recent_activity_digest(
    db_dir: Option<&Path>,
    max_sessions: usize,
) -> Result<Vec<SessionActivityDigest>, String> {
    let Some(dir) = db_dir else {
        return Ok(Vec::new());
    };
    let events = read_captured_events(dir)?;
    if events.is_empty() || max_sessions == 0 {
        return Ok(Vec::new());
    }

    let mut by_sess: HashMap<String, SessionActivityDigest> = HashMap::new();
    let mut files_per_sess: HashMap<String, BTreeSet<String>> = HashMap::new();

    for ev in events {
        let entry = by_sess
            .entry(ev.session_id.clone())
            .or_insert_with(|| SessionActivityDigest {
                session_id: ev.session_id.clone(),
                agent: ev.agent.clone(),
                git_branch: ev.git_branch.clone(),
                last_ts_ms: ev.ts_ms,
                event_count: 0,
                files_changed: Vec::new(),
                tests_passed: 0,
                tests_failed: 0,
                test_status: "none".to_string(),
                last_error_tail: None,
                summary: None,
            });
        entry.event_count += 1;
        if ev.ts_ms >= entry.last_ts_ms {
            entry.last_ts_ms = ev.ts_ms;
            if ev.git_branch.is_some() {
                entry.git_branch = ev.git_branch.clone();
            }
            if !ev.agent.is_empty() {
                entry.agent = ev.agent.clone();
            }
        }
        if matches!(ev.action.as_str(), "file_edit" | "file_write") {
            if let Some(ref p) = ev.path {
                files_per_sess
                    .entry(ev.session_id.clone())
                    .or_default()
                    .insert(p.clone());
            }
        }
        if ev.action == "test_run" {
            let failed = ev.exit_code.map(|c| c != 0).unwrap_or(false)
                || ev.test_failed.map(|f| f > 0).unwrap_or(false);
            entry.test_status = if failed {
                "fail".to_string()
            } else {
                "pass".to_string()
            };
            if let Some(p) = ev.test_passed {
                entry.tests_passed = p;
            }
            if let Some(f) = ev.test_failed {
                entry.tests_failed = f;
            }
            if failed {
                entry.last_error_tail = ev.error_tail.clone();
            } else {
                entry.last_error_tail = None;
            }
        }
        if matches!(ev.action.as_str(), "pre_compact" | "stop" | "summary") {
            if let Some(ref s) = ev.summary {
                entry.summary = Some(s.clone());
            }
        }
    }

    let mut list: Vec<SessionActivityDigest> = by_sess
        .into_iter()
        .map(|(sid, mut d)| {
            if let Some(fset) = files_per_sess.remove(&sid) {
                d.files_changed = fset.into_iter().take(6).collect();
            }
            d
        })
        .collect();
    list.sort_by(|a, b| {
        b.last_ts_ms
            .cmp(&a.last_ts_ms)
            .then_with(|| a.session_id.cmp(&b.session_id))
    });
    list.truncate(max_sessions);
    Ok(list)
}

// ============================================================================
// Pure-Rust Helpers (Test Parser, Clause Picker, Trust Inference, Truncation)
// ============================================================================

fn is_jaccard_duplicate(
    active: &[(String, String, EvidenceLevel, Option<String>)],
    cand: &str,
    branch: Option<&str>,
) -> bool {
    matching_active_evidence(active, cand, branch).is_some()
}

fn matching_active_evidence(
    active: &[(String, String, EvidenceLevel, Option<String>)],
    cand: &str,
    branch: Option<&str>,
) -> Option<EvidenceLevel> {
    let norm_cand = cand.trim().to_ascii_lowercase();
    let mut matched: Option<EvidenceLevel> = None;
    for (_, existing_claim, ev_lvl, existing_br) in active {
        if let (Some(wb), Some(cb)) = (branch, existing_br.as_deref()) {
            if !cb.is_empty() && cb != wb {
                continue;
            }
        }
        if existing_claim.trim().to_ascii_lowercase() == norm_cand
            || token_jaccard(cand, existing_claim) >= 0.72
        {
            // Preserve the highest protection level (`Declared` > `Verified` > `Inferred`).
            matched = match (matched, *ev_lvl) {
                (Some(EvidenceLevel::Declared), _) | (_, EvidenceLevel::Declared) => {
                    Some(EvidenceLevel::Declared)
                }
                (Some(EvidenceLevel::Verified), _) | (_, EvidenceLevel::Verified) => {
                    Some(EvidenceLevel::Verified)
                }
                _ => Some(EvidenceLevel::Inferred),
            };
        }
    }
    matched
}

fn infer_topic_from_path(rel_path: &str) -> String {
    let norm = normalize_rel_path(rel_path);
    let segs: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    if segs.len() >= 2 {
        let candidate = if matches!(segs[0], "src" | "lib" | "app" | "pkg" | "packages" | "internal")
            && segs.len() >= 3
        {
            segs[1]
        } else if !matches!(segs[0], "src" | "lib" | "app" | "tests" | "test") {
            segs[0]
        } else if segs.len() == 2 {
            // e.g. `src/auth.rs` -> `auth`
            segs[1].split('.').next().unwrap_or("")
        } else {
            ""
        };
        let slug = normalize_topic_slug(candidate);
        if !slug.is_empty() && !matches!(slug.as_str(), "mod" | "main" | "lib" | "index" | "utils") {
            return slug;
        }
    }
    UNSORTED_TOPIC.to_string()
}

fn slugify_cmd(cmd: &str) -> String {
    let parts: Vec<&str> = cmd.split_whitespace().take(3).collect();
    let slug = normalize_topic_slug(&parts.join("-"));
    if slug.is_empty() {
        "suite".to_string()
    } else {
        slug
    }
}

fn infer_tool_source_trust(
    tool_name: Option<&str>,
    command: Option<&str>,
    path: Option<&str>,
    tool_input: Option<&Json>,
) -> SourceTrust {
    let t = tool_name.unwrap_or("").to_ascii_lowercase();
    if t.contains("web")
        || t.contains("fetch")
        || t.contains("browser")
        || t.contains("http")
        || t.contains("slack")
        || t.contains("mail")
    {
        return SourceTrust::ExternalUntrusted;
    }
    if let Some(ti) = tool_input {
        if let Some(url) = ti.get("url").and_then(|v| v.as_str()) {
            if url.starts_with("http://") || url.starts_with("https://") {
                return SourceTrust::ExternalUntrusted;
            }
        }
    }
    if let Some(c) = command {
        let low = c.to_ascii_lowercase();
        if low.starts_with("curl ")
            || low.starts_with("wget ")
            || low.contains("gh issue")
            || low.contains("gh pr view")
            || low.contains("gh pr comment")
        {
            return SourceTrust::ExternalUntrusted;
        }
    }
    if let Some(p) = path {
        return SourceTrust::infer_from_ref(p, "");
    }
    SourceTrust::RepoCode
}

fn relativize_path(raw: &str, repo_root: Option<&Path>) -> String {
    let p = Path::new(raw.trim());
    if let Some(root) = repo_root {
        if let Ok(stripped) = p.strip_prefix(root) {
            return normalize_rel_path(&stripped.to_string_lossy());
        }
        if let (Ok(cp), Ok(cr)) = (fs::canonicalize(p), fs::canonicalize(root)) {
            if let Ok(stripped) = cp.strip_prefix(&cr) {
                return normalize_rel_path(&stripped.to_string_lossy());
            }
        }
    }
    normalize_rel_path(raw)
}

fn extract_tool_response_text(tool_response: Option<&Json>) -> String {
    let Some(tr) = tool_response else {
        return String::new();
    };
    match tr {
        Json::Str(s) => s.clone(),
        Json::Object(map) => {
            let mut parts = Vec::new();
            for key in ["stdout", "stderr", "output", "text", "error"] {
                if let Some(s) = map.get(key).and_then(|v| v.as_str()) {
                    if !s.trim().is_empty() {
                        parts.push(s.to_string());
                    }
                }
            }
            parts.join("\n")
        }
        _ => String::new(),
    }
}

fn command_looks_like_test(cmd: &str) -> bool {
    let low = cmd.to_ascii_lowercase();
    low.contains("cargo test")
        || low.contains("pytest")
        || low.contains("npm test")
        || low.contains("pnpm test")
        || low.contains("yarn test")
        || low.contains("vitest")
        || low.contains("jest")
        || low.contains("go test")
        || low.contains("unittest")
        || low.contains("node --test")
}

/// Deterministic zero-dependency test count parser (`cargo test`, `pytest`, `jest`, `vitest`, `go test`).
pub fn parse_test_counts(output: &str) -> (Option<u32>, Option<u32>, Option<u32>) {
    if output.trim().is_empty() {
        return (None, None, None);
    }
    let mut passed_sum = 0u32;
    let mut failed_sum = 0u32;
    let mut ignored_sum = 0u32;
    let mut found = false;

    for line in output.lines() {
        let low = line.to_ascii_lowercase();
        // Rust `cargo test`: `test result: ok. 12 passed; 0 failed; 1 ignored; ...`
        if low.contains("test result:") && (low.contains("passed") || low.contains("failed")) {
            if let Some(p) = extract_number_before(&low, "passed") {
                passed_sum = passed_sum.saturating_add(p);
                found = true;
            }
            if let Some(f) = extract_number_before(&low, "failed") {
                failed_sum = failed_sum.saturating_add(f);
                found = true;
            }
            if let Some(i) = extract_number_before(&low, "ignored") {
                ignored_sum = ignored_sum.saturating_add(i);
            }
            continue;
        }
        // Pytest / Jest / Vitest summary lines: e.g. `5 passed, 1 failed`, `Tests: 2 failed, 10 passed`
        if (low.contains(" passed") || low.contains(" failed"))
            && !low.contains("test result:")
            && (low.contains("====") || low.contains("tests:") || low.contains(" in ") || low.trim().ends_with("passed") || low.trim().ends_with("failed"))
        {
            if let Some(p) = extract_number_before(&low, "passed") {
                passed_sum = passed_sum.saturating_add(p);
                found = true;
            }
            if let Some(f) = extract_number_before(&low, "failed") {
                failed_sum = failed_sum.saturating_add(f);
                found = true;
            }
            if let Some(sk) = extract_number_before(&low, "skipped") {
                ignored_sum = ignored_sum.saturating_add(sk);
            }
        }
    }

    if found {
        (Some(passed_sum), Some(failed_sum), Some(ignored_sum))
    } else {
        (None, None, None)
    }
}

fn extract_number_before(line: &str, keyword: &str) -> Option<u32> {
    for (idx, _) in line.match_indices(keyword) {
        let after = &line[idx + keyword.len()..];
        if after.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) {
            continue;
        }
        let prefix = line[..idx].trim_end();
        if !prefix.bytes().last().is_some_and(|b| b.is_ascii_digit()) {
            continue;
        }
        let digit_start = prefix
            .rfind(|c: char| !c.is_ascii_digit())
            .map(|i| i + 1)
            .unwrap_or(0);
        if digit_start > 0 {
            let prev = prefix[..digit_start].chars().next_back();
            if prev.is_some_and(|c| c.is_ascii_alphabetic() || c == '_') {
                continue;
            }
        }
        if let Ok(n) = prefix[digit_start..].parse::<u32>() {
            return Some(n);
        }
    }
    None
}

fn extract_short_error_tail(output: &str) -> String {
    let mut interesting: Vec<&str> = Vec::new();
    for line in output.lines().rev() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let low = t.to_ascii_lowercase();
        if low.contains("error")
            || low.contains("failed")
            || low.contains("panic")
            || low.contains("assert")
            || low.contains("exception")
        {
            interesting.push(t);
            if interesting.len() >= 2 {
                break;
            }
        }
    }
    if interesting.is_empty() {
        for line in output.lines().rev() {
            let t = line.trim();
            if !t.is_empty() {
                interesting.push(t);
                if interesting.len() >= 2 {
                    break;
                }
            }
        }
    }
    interesting.reverse();
    truncate_clean(&interesting.join(" | "), MAX_ERROR_TAIL_CHARS)
}

fn pick_best_edited_clause(snippet: &str) -> Option<String> {
    let mut fallback: Option<String> = None;
    for raw_line in snippet.lines() {
        let t = raw_line.trim();
        if t.len() < 10
            || t == "{"
            || t == "}"
            || t == ");"
            || t.starts_with("//")
            || t.starts_with("use ")
            || t.starts_with("import ")
        {
            continue;
        }
        // Prefer meaningful declarations, constants, policies, or clear prose sentences!
        if t.starts_with("pub ")
            || t.starts_with("fn ")
            || t.starts_with("const ")
            || t.starts_with("export ")
            || t.starts_with("def ")
            || t.contains(':')
            || t.contains('=')
            || t.ends_with('.')
        {
            return Some(t.to_string());
        }
        if fallback.is_none() {
            fallback = Some(t.to_string());
        }
    }
    fallback
}

fn truncate_clean(s: &str, max_chars: usize) -> String {
    let collapsed: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= max_chars {
        return collapsed;
    }
    let keep = max_chars.saturating_sub(3);
    let mut out = String::new();
    for ch in collapsed.chars().take(keep) {
        out.push(ch);
    }
    out.push_str("...");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_count_parser_handles_cargo_and_pytest_summaries() {
        let cargo_out = "running 12 tests\ntest result: ok. 12 passed; 0 failed; 1 ignored; 0 measured\nrunning 3 tests\ntest result: FAILED. 2 passed; 1 failed; 0 ignored\n";
        assert_eq!(parse_test_counts(cargo_out), (Some(14), Some(1), Some(1)));

        let pytest_out = "================ 18 passed, 2 failed, 1 skipped in 1.42s ================";
        assert_eq!(parse_test_counts(pytest_out), (Some(18), Some(2), Some(1)));
    }
}
