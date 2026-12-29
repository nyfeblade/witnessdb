//! Cryptographic Forensic Audit Certificates ("What did the AI believe on Tuesday, and which
//! exact verbatim quote backed it?").
//!
//! Resolves any historical commit (by commit hash prefix OR `as_of_tx_ms` wall-clock timestamp)
//! and valid-time date, runs the 5-stage deterministic epistemic resolver on that immutable Prolly
//! snapshot, re-verifies every cited quote byte-for-byte against its content-addressed CAS blob
//! (accounting for GDPR crypto-shredded subjects), and seals the bundle with a SHA-256 certificate hash.

use std::collections::BTreeMap;

use crate::crypto::{DecryptedPayload, SubjectKeyStore};
use crate::engine::commit::load_source;
use crate::engine::resolver::{load_assertion, resolve, QueryContext};
use crate::hash::ContentHash;
use crate::json::Json;
use crate::model::{Clearance, ResolvedSourceRef, SourceRef, Status, Value, Verdict};
use crate::storage::Repo;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuoteVerificationStatus {
    VerifiedVerbatim,
    AxiomaticNoQuote,
    RedactedGdprShredded,
    QuoteMissingOrMismatch,
    SourceBlobUnavailable,
}

impl QuoteVerificationStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            QuoteVerificationStatus::VerifiedVerbatim => "verified_verbatim",
            QuoteVerificationStatus::AxiomaticNoQuote => "axiomatic_no_quote",
            QuoteVerificationStatus::RedactedGdprShredded => "redacted_gdpr_shredded",
            QuoteVerificationStatus::QuoteMissingOrMismatch => "quote_missing_or_mismatch",
            QuoteVerificationStatus::SourceBlobUnavailable => "source_blob_unavailable",
        }
    }
}

#[derive(Clone, Debug)]
pub struct AuditedEvidenceItem {
    pub assertion_id: String,
    pub author: String,
    pub lane: String,
    pub status: Status,
    pub approval_id: Option<String>,
    pub source_date: Option<String>,
    pub verified_date: Option<String>,
    pub quote: Option<String>,
    pub quote_verification: QuoteVerificationStatus,
    pub source_refs: Vec<ResolvedSourceRef>,
}

impl AuditedEvidenceItem {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            (
                "approval_id",
                self.approval_id
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
            ("assertion_id", Json::str(&self.assertion_id)),
            ("author", Json::str(&self.author)),
            ("lane", Json::str(&self.lane)),
            (
                "quote",
                self.quote
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
            (
                "quote_verification",
                Json::str(self.quote_verification.as_str()),
            ),
            (
                "source_date",
                self.source_date
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
            (
                "source_refs",
                Json::Array(self.source_refs.iter().map(|s| s.to_json()).collect()),
            ),
            ("status", Json::str(self.status.as_str())),
            (
                "verified_date",
                self.verified_date
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
        ])
    }
}

#[derive(Clone, Debug)]
pub struct ForensicAuditCertificate {
    pub branch: String,
    pub commit_hash: ContentHash,
    pub tree_root: ContentHash,
    pub commit_timestamp_ms: u64,
    pub entity: String,
    pub attribute: String,
    pub valid_as_of_date: String,
    pub verdict: Verdict,
    pub values: Vec<Value>,
    pub cited_evidence: Vec<AuditedEvidenceItem>,
    pub resolution_trace: Vec<String>,
    pub certificate_hash: ContentHash,
}

impl ForensicAuditCertificate {
    pub fn canonical_body_json(&self) -> Json {
        Json::obj(vec![
            ("attribute", Json::str(&self.attribute)),
            ("branch", Json::str(&self.branch)),
            (
                "cited_evidence",
                Json::Array(self.cited_evidence.iter().map(|c| c.to_json()).collect()),
            ),
            ("commit_hash", Json::str(self.commit_hash.to_hex())),
            ("commit_timestamp_ms", Json::Int(self.commit_timestamp_ms as i64)),
            ("entity", Json::str(&self.entity)),
            (
                "resolution_trace",
                Json::Array(self.resolution_trace.iter().map(Json::str).collect()),
            ),
            ("tree_root", Json::str(self.tree_root.to_hex())),
            ("valid_as_of_date", Json::str(&self.valid_as_of_date)),
            ("values", Json::Array(self.values.iter().map(|v| v.to_json()).collect())),
            ("verdict", Json::str(self.verdict.as_str())),
        ])
    }

    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("body", self.canonical_body_json()),
            ("certificate_hash", Json::str(self.certificate_hash.to_hex())),
        ])
    }

    /// Independently re-hash the canonical JSON body to verify tamper-evidence.
    pub fn verify_seal(&self) -> bool {
        ContentHash::of(self.canonical_body_json().to_compact_string().as_bytes())
            == self.certificate_hash
    }
}

/// Produce a tamper-evident Forensic Audit Certificate for `(entity, attribute)` at:
/// - a specific commit hash prefix (`commit_prefix`), OR
/// - a historical wall-clock `as_of_tx_ms` timestamp (walking the branch commit log), OR
/// - the branch HEAD if both are `None`,
/// evaluated at bi-temporal `valid_date` with live CAS quote re-verification!
pub fn build_forensic_audit_certificate(
    repo: &Repo,
    keystore: &SubjectKeyStore,
    branch: &str,
    commit_prefix: Option<&str>,
    as_of_tx_ms: Option<u64>,
    entity: &str,
    attribute: &str,
    valid_date: Option<&str>,
    clearance: &Clearance,
) -> Result<ForensicAuditCertificate, String> {
    let target_commit_hash = if let Some(prefix) = commit_prefix {
        if prefix.len() == 64 {
            ContentHash::from_hex(prefix)?
        } else {
            let log = repo.log(branch, 10_000)?;
            log.into_iter()
                .find(|(h, _)| h.to_hex().starts_with(prefix))
                .map(|(h, _)| h)
                .ok_or_else(|| format!("commit prefix '{}' not found on branch '{}'", prefix, branch))?
        }
    } else if let Some(ts_ms) = as_of_tx_ms {
        let log = repo.log(branch, 10_000)?;
        log.into_iter()
            .find(|(_, c)| c.timestamp_ms <= ts_ms)
            .map(|(h, _)| h)
            .ok_or_else(|| {
                format!(
                    "no commit on branch '{}' at or before timestamp {}",
                    branch, ts_ms
                )
            })?
    } else {
        repo.branch_head(branch)?
    };

    let commit = repo.load_commit(&target_commit_hash)?;
    let tree = repo.tree_for_commit(&target_commit_hash)?;
    let valid_str = valid_date.unwrap_or("2026-12-28").to_string();

    let ctx = QueryContext {
        as_of_date: valid_str.clone(),
        today: valid_str.clone(),
        clearance: clearance.clone(),
        include_evidence: true,
        ..QueryContext::default()
    };
    let empty = BTreeMap::new();
    let res = resolve(&tree, entity, attribute, None, &empty, &ctx)?;

    let mut cited_evidence = Vec::new();
    for cited in res.cited.iter().chain(res.disputed_sides.iter()) {
        let full_a = load_assertion(&tree, &cited.id)?;
        let (author, lane, approval_id) = match &full_a {
            Some(a) => (
                a.author.clone(),
                a.lane.as_str().to_string(),
                a.approval_id.clone(),
            ),
            None => ("unknown".to_string(), "unknown".to_string(), None),
        };

        let mut source_refs = Vec::new();
        let mut any_verified = false;
        let mut any_redacted = false;
        let mut any_blob = false;

        for sid in &cited.source_ids {
            if let Some(src) = load_source(&tree, sid)? {
                let parsed = SourceRef::parse(&src.id).ok();
                let scheme = parsed
                    .as_ref()
                    .map(|r| r.scheme().to_string())
                    .unwrap_or_else(|| "legacy".to_string());
                if !src.content_hash.is_zero() {
                    if let Ok(raw_blob) = repo.cas().get(&src.content_hash) {
                        any_blob = true;
                        match keystore.decrypt_bytes(&raw_blob)? {
                            DecryptedPayload::Plaintext(plain) => {
                                if let Some(ref q) = cited.quote {
                                    if std::str::from_utf8(&plain)
                                        .map(|s| s.contains(q.as_str()))
                                        .unwrap_or(false)
                                    {
                                        any_verified = true;
                                    }
                                }
                            }
                            DecryptedPayload::Redacted { .. } => {
                                any_redacted = true;
                            }
                        }
                    }
                }
                source_refs.push(ResolvedSourceRef {
                    id: src.id,
                    scheme,
                    canonical: parsed,
                    name: src.name,
                    url: src.url,
                    content_hash: src.content_hash,
                });
            }
        }

        let quote_verification = if cited.quote.is_none() {
            QuoteVerificationStatus::AxiomaticNoQuote
        } else if any_verified {
            QuoteVerificationStatus::VerifiedVerbatim
        } else if any_redacted {
            QuoteVerificationStatus::RedactedGdprShredded
        } else if any_blob {
            QuoteVerificationStatus::QuoteMissingOrMismatch
        } else {
            QuoteVerificationStatus::SourceBlobUnavailable
        };

        let rendered_quote = if quote_verification == QuoteVerificationStatus::RedactedGdprShredded
        {
            Some("[REDACTED: GDPR crypto-shredded]".to_string())
        } else {
            cited.quote.clone()
        };

        cited_evidence.push(AuditedEvidenceItem {
            assertion_id: cited.id.clone(),
            author,
            lane,
            status: cited.status,
            approval_id,
            source_date: cited.source_date.clone(),
            verified_date: cited.verified_date.clone(),
            quote: rendered_quote,
            quote_verification,
            source_refs,
        });
    }

    let mut cert = ForensicAuditCertificate {
        branch: branch.to_string(),
        commit_hash: target_commit_hash,
        tree_root: commit.tree_root,
        commit_timestamp_ms: commit.timestamp_ms,
        entity: entity.to_string(),
        attribute: attribute.to_string(),
        valid_as_of_date: valid_str,
        verdict: res.verdict,
        values: res.values,
        cited_evidence,
        resolution_trace: res.resolution_trace,
        certificate_hash: ContentHash::ZERO,
    };
    cert.certificate_hash = ContentHash::of(cert.canonical_body_json().to_compact_string().as_bytes());
    Ok(cert)
}
