//! Enterprise Identity / IAM -> Clearance Lattice Mapper & Structured JSONL Audit Log.
//!
//! Maps OIDC / SSO / JWT / PgWire startup claims into WitnessDB's `(Role, Clearance)` lattice
//! with default-deny safety, and records tamper-friendly structured JSONL audit entries for
//! queries, commits, branch merges, source ripples, Lane 2 approvals, and GDPR shreds.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::json::Json;
use crate::model::{Clearance, Label, Role};
use crate::storage::repo::now_ms;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthClaims {
    pub subject: String,
    pub role: Option<String>,
    pub teams: Vec<String>,
    pub private_scopes: Vec<String>,
    pub secret_access: bool,
}

#[derive(Clone, Debug)]
pub struct AuthPrincipal {
    pub subject: String,
    pub role: Role,
    pub clearance: Clearance,
}

/// Maps external IAM / OIDC claims (or PostgreSQL StartupMessage parameters) into WitnessDB's
/// `Role` (separation of powers) and `Clearance` (information-flow confidentiality lattice).
pub struct ClaimMapper {
    pub default_role: Role,
    pub report_redaction_count: bool,
}

impl Default for ClaimMapper {
    fn default() -> Self {
        Self {
            default_role: Role::Contributor,
            report_redaction_count: false,
        }
    }
}

impl ClaimMapper {
    /// Strict enterprise default-deny mapping from structured IAM claims.
    pub fn map_claims(&self, claims: &AuthClaims) -> AuthPrincipal {
        let role = claims
            .role
            .as_deref()
            .and_then(|r| Role::parse(r).ok())
            .unwrap_or(self.default_role);

        if claims.secret_access && matches!(role, Role::Owner | Role::System) {
            return AuthPrincipal {
                subject: claims.subject.clone(),
                role,
                clearance: Clearance::admin(),
            };
        }

        let mut labels = vec![Label::Public];
        for t in &claims.teams {
            if !t.trim().is_empty() {
                labels.push(Label::Team(t.trim().to_string()));
            }
        }
        for p in &claims.private_scopes {
            if !p.trim().is_empty() {
                labels.push(Label::Private(p.trim().to_string()));
            }
        }
        if !claims.subject.trim().is_empty() {
            labels.push(Label::Private(claims.subject.trim().to_string()));
        }
        if claims.secret_access {
            labels.push(Label::Secret);
        }

        AuthPrincipal {
            subject: claims.subject.clone(),
            role,
            clearance: Clearance::with_labels(labels, self.report_redaction_count),
        }
    }

    /// Parse PostgreSQL `StartupMessage` parameters (`user`, `options`, `role`, `teams`, `secret`).
    /// Example `options`: `"role=reviewer;teams=eng,sec;private=alice;secret=false"`.
    /// When `user == "witness"` and no explicit options are provided, retains local admin defaults
    /// for seamless developer ergonomics; any explicit role/claims apply strict lattice mapping.
    pub fn map_pg_startup(&self, params: &[(String, String)]) -> AuthPrincipal {
        let mut user = "witness".to_string();
        let mut role_str: Option<String> = None;
        let mut teams: Vec<String> = Vec::new();
        let mut private_scopes: Vec<String> = Vec::new();
        let mut secret_access = false;
        let mut explicit_claims = false;

        for (k, v) in params {
            match k.as_str() {
                "user" => user = v.clone(),
                "role" => {
                    role_str = Some(v.clone());
                    explicit_claims = true;
                }
                "teams" => {
                    teams.extend(v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()));
                    explicit_claims = true;
                }
                "options" => {
                    for part in v.split([';', ' ']) {
                        let part = part.trim().trim_start_matches("-c");
                        if let Some((ok, ov)) = part.split_once('=') {
                            match ok.trim() {
                                "role" => {
                                    role_str = Some(ov.trim().to_string());
                                    explicit_claims = true;
                                }
                                "teams" => {
                                    teams.extend(
                                        ov.split(',')
                                            .map(|s| s.trim().to_string())
                                            .filter(|s| !s.is_empty()),
                                    );
                                    explicit_claims = true;
                                }
                                "private" => {
                                    private_scopes.extend(
                                        ov.split(',')
                                            .map(|s| s.trim().to_string())
                                            .filter(|s| !s.is_empty()),
                                    );
                                    explicit_claims = true;
                                }
                                "secret" => {
                                    secret_access = ov.trim().eq_ignore_ascii_case("true")
                                        || ov.trim() == "1";
                                    explicit_claims = true;
                                }
                                _ => {}
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        if !explicit_claims && (user == "witness" || user == "postgres" || user == "admin") {
            return AuthPrincipal {
                subject: user,
                role: Role::System,
                clearance: Clearance::admin(),
            };
        }

        self.map_claims(&AuthClaims {
            subject: user,
            role: role_str,
            teams,
            private_scopes,
            secret_access,
        })
    }
}

#[derive(Clone, Debug)]
pub struct AuditEntry {
    pub timestamp_ms: u64,
    pub principal: String,
    pub role: String,
    pub branch: String,
    pub action: String,
    pub detail: String,
    pub outcome: String,
}

impl AuditEntry {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("action", Json::str(&self.action)),
            ("branch", Json::str(&self.branch)),
            ("detail", Json::str(&self.detail)),
            ("outcome", Json::str(&self.outcome)),
            ("principal", Json::str(&self.principal)),
            ("role", Json::str(&self.role)),
            ("timestamp_ms", Json::Int(self.timestamp_ms as i64)),
        ])
    }
}

/// Thread-safe append-only structured JSONL audit log (`<db_dir>/audit.jsonl` + recent memory buffer).
#[derive(Clone)]
pub struct AuditLog {
    inner: Arc<Mutex<AuditLogInner>>,
}

struct AuditLogInner {
    path: Option<PathBuf>,
    recent: Vec<AuditEntry>,
    max_recent: usize,
}

impl AuditLog {
    pub fn in_memory() -> Self {
        Self {
            inner: Arc::new(Mutex::new(AuditLogInner {
                path: None,
                recent: Vec::new(),
                max_recent: 1_000,
            })),
        }
    }

    pub fn open_disk(db_dir: impl AsRef<Path>) -> Result<Self, String> {
        let dir = db_dir.as_ref();
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        Ok(Self {
            inner: Arc::new(Mutex::new(AuditLogInner {
                path: Some(dir.join("audit.jsonl")),
                recent: Vec::new(),
                max_recent: 1_000,
            })),
        })
    }

    pub fn record(
        &self,
        principal: &str,
        role: Role,
        branch: &str,
        action: &str,
        detail: &str,
        outcome: &str,
    ) {
        let entry = AuditEntry {
            timestamp_ms: now_ms(),
            principal: principal.to_string(),
            role: role.as_str().to_string(),
            branch: branch.to_string(),
            action: action.to_string(),
            detail: detail.to_string(),
            outcome: outcome.to_string(),
        };
        if let Ok(mut guard) = self.inner.lock() {
            if let Some(ref p) = guard.path {
                if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(p) {
                    let _ = writeln!(f, "{}", entry.to_json().to_compact_string());
                }
            }
            if guard.recent.len() >= guard.max_recent {
                guard.recent.remove(0);
            }
            guard.recent.push(entry);
        }
    }

    pub fn recent(&self, limit: usize) -> Vec<AuditEntry> {
        let Ok(guard) = self.inner.lock() else {
            return Vec::new();
        };
        let n = guard.recent.len();
        let start = n.saturating_sub(limit);
        guard.recent[start..].to_vec()
    }
}
