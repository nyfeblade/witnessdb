//! Locked Canonical `SourceArtifact` ID Convention (`SourceRef`).
//!
//! Ensures every `SourceArtifact` and `ProofWitness` citation points cleanly and unambiguously
//! back to the exact file snapshot, architecture decision record, execution run, or evaluation:
//!
//! - `repo:<path>@<commit>` — exact file path at a specific commit / content ref
//! - `adr:<id>`             — Architecture Decision Record identifier
//! - `run:<id>`             — agent / CI / harness execution run identifier
//! - `eval:<id>`            — evaluation or benchmark run identifier

use std::fmt;

use crate::hash::ContentHash;
use crate::json::Json;
use crate::model::SourceType;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SourceRef {
    RepoFile { path: String, commit: String },
    Adr(String),
    Run(String),
    Eval(String),
}

impl SourceRef {
    /// Construct a validated `repo:<path>@<commit>` reference.
    pub fn repo(path: impl AsRef<str>, commit: impl AsRef<str>) -> Result<Self, String> {
        let raw_path = path.as_ref().trim();
        let norm_path = raw_path
            .strip_prefix("./")
            .unwrap_or(raw_path)
            .trim_start_matches('/');
        if norm_path.is_empty() {
            return Err("repo SourceRef path cannot be empty".to_string());
        }
        if norm_path.contains("..")
            || norm_path.contains('@')
            || norm_path.contains('\0')
            || norm_path.chars().any(|c| c.is_whitespace())
        {
            return Err(format!(
                "invalid repo SourceRef path '{}': must be relative without '..', '@', or whitespace",
                raw_path
            ));
        }

        let commit = commit.as_ref().trim();
        validate_token("repo commit", commit)?;
        Ok(SourceRef::RepoFile {
            path: norm_path.to_string(),
            commit: commit.to_string(),
        })
    }

    /// Construct a validated `adr:<id>` reference.
    pub fn adr(id: impl AsRef<str>) -> Result<Self, String> {
        let id = id.as_ref().trim();
        validate_token("adr id", id)?;
        Ok(SourceRef::Adr(id.to_string()))
    }

    /// Construct a validated `run:<id>` reference.
    pub fn run(id: impl AsRef<str>) -> Result<Self, String> {
        let id = id.as_ref().trim();
        validate_token("run id", id)?;
        Ok(SourceRef::Run(id.to_string()))
    }

    /// Construct a validated `eval:<id>` reference.
    pub fn eval(id: impl AsRef<str>) -> Result<Self, String> {
        let id = id.as_ref().trim();
        validate_token("eval id", id)?;
        Ok(SourceRef::Eval(id.to_string()))
    }

    /// Strictly parse a canonical source ID (`repo:path@commit`, `adr:id`, `run:id`, `eval:id`).
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if let Some(rest) = s.strip_prefix("repo:") {
            let (path, commit) = rest.rsplit_once('@').ok_or_else(|| {
                format!(
                    "repo SourceRef '{}' must include '@<commit>' (expected repo:<path>@<commit>)",
                    s
                )
            })?;
            Self::repo(path, commit)
        } else if let Some(id) = s.strip_prefix("adr:") {
            Self::adr(id)
        } else if let Some(id) = s.strip_prefix("run:") {
            Self::run(id)
        } else if let Some(id) = s.strip_prefix("eval:") {
            Self::eval(id)
        } else {
            Err(format!(
                "invalid canonical SourceRef '{}': expected repo:<path>@<commit>, adr:<id>, run:<id>, or eval:<id>",
                s
            ))
        }
    }

    pub fn scheme(&self) -> &'static str {
        match self {
            SourceRef::RepoFile { .. } => "repo",
            SourceRef::Adr(_) => "adr",
            SourceRef::Run(_) => "run",
            SourceRef::Eval(_) => "eval",
        }
    }

    pub fn as_canonical_id(&self) -> String {
        match self {
            SourceRef::RepoFile { path, commit } => format!("repo:{}@{}", path, commit),
            SourceRef::Adr(id) => format!("adr:{}", id),
            SourceRef::Run(id) => format!("run:{}", id),
            SourceRef::Eval(id) => format!("eval:{}", id),
        }
    }

    pub fn default_source_type(&self) -> SourceType {
        match self {
            SourceRef::RepoFile { .. } => SourceType::OfficialDoc,
            SourceRef::Adr(_) => SourceType::OfficialDoc,
            SourceRef::Run(_) => SourceType::InternalEvent,
            SourceRef::Eval(_) => SourceType::InternalEvent,
        }
    }

    pub fn default_url(&self) -> String {
        format!("witness://{}", self.as_canonical_id())
    }
}

impl fmt::Display for SourceRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.as_canonical_id())
    }
}

/// Resolved source metadata attached to a `ProofWitness` so callers immediately get both
/// the canonical `SourceRef` ID (`repo:path@commit`, `adr:id`, `run:id`, `eval:id`) and its
/// cryptographic CAS `content_hash`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedSourceRef {
    pub id: String,
    pub scheme: String,
    pub canonical: Option<SourceRef>,
    pub name: String,
    pub url: String,
    pub content_hash: ContentHash,
}

impl ResolvedSourceRef {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("content_hash", Json::str(self.content_hash.to_hex())),
            ("id", Json::str(&self.id)),
            ("name", Json::str(&self.name)),
            ("scheme", Json::str(&self.scheme)),
            ("url", Json::str(&self.url)),
        ])
    }
}

fn validate_token(kind: &str, tok: &str) -> Result<(), String> {
    if tok.is_empty() {
        return Err(format!("{} cannot be empty", kind));
    }
    if !tok
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))
        || tok.contains("..")
    {
        return Err(format!(
            "invalid {} '{}': allowed characters are [A-Za-z0-9._/-] without '..'",
            kind, tok
        ));
    }
    Ok(())
}
