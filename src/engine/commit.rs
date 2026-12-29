//! Multi-Lane Commit Kernel & Separation of Powers Enforcement.
//!
//! Structural guarantees enforced at commit time (0% rule-break rate by construction):
//! - Append-only lifecycle (never delete assertions).
//! - Lane 0 (Axiomatic): microsecond operational commits for System/Owner.
//! - Lane 1 (Autonomous): policy/invariant-checked commits with per-key MergePolicy collision handling.
//! - Lane 2 (Governed): strict Contributor / Reviewer / Maintainer capability separation.
//! - Verbatim quote verification against content-addressed SourceArtifact blobs.
//! - Confidentiality lattice flow check (derived/sourced assertions cannot downgrade labels).
//! - Causal approval timestamp check (`approved_at_ms <= committed_at_ms`).
//! - Source-rank conflict gate (rejects false conflict links on loose lower-rank paraphrases).

use std::collections::BTreeMap;
use std::fmt;

use crate::crypto::{DecryptedPayload, SubjectKeyStore};
use crate::json::Json;
use crate::model::{
    ApprovalRecord, Assertion, Clock4, CommitLane, Confidentiality, EvidenceGrounding, KeySpec,
    Polarity, Provenance, Role, SourceArtifact, Status, TriState, ValidWindow, Value,
};
use crate::storage::{CasStore, ProllyTree};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitError {
    RoleViolation {
        role: Role,
        action: String,
        detail: String,
    },
    InvariantViolation(String),
    ConfidentialityLeak {
        required: String,
        attempted: String,
    },
    QuoteVerificationFailed(String),
    InsufficientProvenance {
        required: String,
        got: String,
    },
    ApprovalRequired(String),
    FalseConflict {
        reason: String,
    },
    NotFound(String),
    Storage(String),
}

impl fmt::Display for CommitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CommitError::RoleViolation {
                role,
                action,
                detail,
            } => write!(
                f,
                "ROLE_VIOLATION [{} cannot {}]: {}",
                role.as_str(),
                action,
                detail
            ),
            CommitError::InvariantViolation(s) => write!(f, "INVARIANT_VIOLATION: {}", s),
            CommitError::ConfidentialityLeak {
                required,
                attempted,
            } => write!(
                f,
                "CONFIDENTIALITY_LEAK: inputs require [{}], cannot downgrade into [{}]",
                required, attempted
            ),
            CommitError::QuoteVerificationFailed(s) => {
                write!(f, "QUOTE_VERIFICATION_FAILED: {}", s)
            }
            CommitError::InsufficientProvenance { required, got } => write!(
                f,
                "INSUFFICIENT_PROVENANCE: kind requires >= {}, got {}",
                required, got
            ),
            CommitError::ApprovalRequired(s) => write!(f, "APPROVAL_REQUIRED: {}", s),
            CommitError::FalseConflict { reason } => write!(f, "FALSE_CONFLICT: {}", reason),
            CommitError::NotFound(s) => write!(f, "NOT_FOUND: {}", s),
            CommitError::Storage(s) => write!(f, "STORAGE_ERROR: {}", s),
        }
    }
}

impl From<String> for CommitError {
    fn from(s: String) -> Self {
        CommitError::Storage(s)
    }
}

#[derive(Clone, Debug)]
pub struct ProposalInput {
    pub entity: String,
    pub attribute: String,
    pub value: Value,
    pub polarity: Polarity,
    pub claim: String,
    pub particulars: Option<String>,
    pub kind: String,
    pub provenance: Provenance,
    pub grounding: EvidenceGrounding,
    pub source_ids: Vec<String>,
    pub source_date: Option<String>,
    pub source_timestamp: Option<String>,
    pub feature_version: Option<String>,
    pub valid_window: ValidWindow,
    pub properties: BTreeMap<String, Value>,
    pub key_spec: Option<String>,
    pub derived_from: Vec<String>,
    pub confidentiality: Confidentiality,
    pub lane: CommitLane,
    pub hedged: TriState,
    pub approval_id: Option<String>,
}

impl ProposalInput {
    pub fn axiomatic(
        entity: impl Into<String>,
        attribute: impl Into<String>,
        value: Value,
        event_ref: impl Into<String>,
    ) -> Self {
        let e = entity.into();
        let a = attribute.into();
        let claim = format!("{} {} is {}.", e, a, value);
        Self {
            entity: e,
            attribute: a,
            value,
            polarity: Polarity::Positive,
            claim,
            particulars: None,
            kind: "operational".to_string(),
            provenance: Provenance::Axiomatic,
            grounding: EvidenceGrounding::Axiomatic {
                event_ref: event_ref.into(),
            },
            source_ids: Vec::new(),
            source_date: None,
            source_timestamp: None,
            feature_version: None,
            valid_window: ValidWindow::default(),
            properties: BTreeMap::new(),
            key_spec: None,
            derived_from: Vec::new(),
            confidentiality: Confidentiality::public(),
            lane: CommitLane::Lane0Axiomatic,
            hedged: TriState::AttestedFalse {
                by: "system".to_string(),
                at: "axiomatic".to_string(),
            },
            approval_id: None,
        }
    }
}

pub fn load_source(tree: &ProllyTree, id: &str) -> Result<Option<SourceArtifact>, String> {
    let key = format!("src/{}", id);
    match tree.get(key.as_bytes())? {
        None => Ok(None),
        Some(bytes) => {
            let s = std::str::from_utf8(&bytes).map_err(|e| e.to_string())?;
            Ok(Some(SourceArtifact::from_json(&Json::parse(s)?)?))
        }
    }
}

pub fn load_key_spec(tree: &ProllyTree, name: &str) -> Result<Option<KeySpec>, String> {
    let key = format!("keyspec/{}", name);
    match tree.get(key.as_bytes())? {
        None => Ok(None),
        Some(bytes) => {
            let s = std::str::from_utf8(&bytes).map_err(|e| e.to_string())?;
            Ok(Some(KeySpec::from_json(&Json::parse(s)?)?))
        }
    }
}

pub fn load_approval(tree: &ProllyTree, id: &str) -> Result<Option<ApprovalRecord>, String> {
    let key = format!("appr/{}", id);
    match tree.get(key.as_bytes())? {
        None => Ok(None),
        Some(bytes) => {
            let s = std::str::from_utf8(&bytes).map_err(|e| e.to_string())?;
            Ok(Some(ApprovalRecord::from_json(&Json::parse(s)?)?))
        }
    }
}

/// Validate a new assertion proposal/commit against role capabilities, evidence grounding,
/// verbatim quote backing, confidentiality lattice flow, provenance thresholds, and approvals.
pub fn validate_new_assertion(
    tree: &ProllyTree,
    cas: &CasStore,
    input: &ProposalInput,
    role: Role,
    tx_time_ms: u64,
) -> Result<Status, CommitError> {
    validate_new_assertion_with_keystore(tree, cas, None, input, role, tx_time_ms)
}

/// Same as `validate_new_assertion`, plus transparent decryption of `WDB_ENV1:` GDPR-encrypted
/// CAS source blobs using `keystore` during verbatim quote verification.
pub fn validate_new_assertion_with_keystore(
    tree: &ProllyTree,
    cas: &CasStore,
    keystore: Option<&SubjectKeyStore>,
    input: &ProposalInput,
    role: Role,
    tx_time_ms: u64,
) -> Result<Status, CommitError> {
    if input.entity.trim().is_empty() || input.attribute.trim().is_empty() {
        return Err(CommitError::InvariantViolation(
            "entity and attribute cannot be empty".to_string(),
        ));
    }

    // 1. Role & Lane capability check
    let target_status = match input.lane {
        CommitLane::Lane0Axiomatic => {
            if !matches!(role, Role::System | Role::Owner) {
                return Err(CommitError::RoleViolation {
                    role,
                    action: "commit on Lane0Axiomatic".to_string(),
                    detail: "only System or Owner may issue axiomatic operational commits"
                        .to_string(),
                });
            }
            if !matches!(input.grounding, EvidenceGrounding::Axiomatic { .. }) {
                return Err(CommitError::InvariantViolation(
                    "Lane0Axiomatic requires EvidenceGrounding::Axiomatic".to_string(),
                ));
            }
            Status::InEffect
        }
        CommitLane::Lane1Autonomous => {
            if role == Role::Maintainer {
                return Err(CommitError::RoleViolation {
                    role,
                    action: "author assertion content".to_string(),
                    detail: "Maintainer owns topology & verification, never assertion content"
                        .to_string(),
                });
            }
            if role == Role::Contributor && !input.hedged.is_unattested() {
                return Err(CommitError::RoleViolation {
                    role,
                    action: "set hedged attestation".to_string(),
                    detail: "Contributor cannot set hedged; only Reviewer attests hedges"
                        .to_string(),
                });
            }
            Status::InEffect
        }
        CommitLane::Lane2Governed => {
            match role {
                Role::Maintainer => {
                    return Err(CommitError::RoleViolation {
                        role,
                        action: "author assertion content".to_string(),
                        detail: "Maintainer cannot create or edit assertion content".to_string(),
                    });
                }
                Role::Contributor => {
                    if !input.hedged.is_unattested() {
                        return Err(CommitError::RoleViolation {
                            role,
                            action: "set hedged".to_string(),
                            detail: "Contributor never sets hedged; Reviewer checks the source"
                                .to_string(),
                        });
                    }
                    // Governed claim discipline: concise <= 25 words when non-empty.
                    if word_count(&input.claim) > 25 {
                        return Err(CommitError::InvariantViolation(format!(
                            "Lane2Governed claim exceeds 25-word limit ({} words)",
                            word_count(&input.claim)
                        )));
                    }
                    Status::Proposed
                }
                Role::Reviewer | Role::Owner | Role::System => {
                    if word_count(&input.claim) > 25 {
                        return Err(CommitError::InvariantViolation(format!(
                            "Lane2Governed claim exceeds 25-word limit ({} words)",
                            word_count(&input.claim)
                        )));
                    }
                    Status::Proposed
                }
            }
        }
    };

    // 2. Source existence & Confidentiality lattice flow check
    let mut required_conf = Confidentiality::public();
    let mut linked_sources = Vec::new();
    if !matches!(input.grounding, EvidenceGrounding::Axiomatic { .. }) {
        if input.source_ids.is_empty() && input.derived_from.is_empty() {
            return Err(CommitError::InvariantViolation(
                "non-axiomatic assertion must link at least one existing source_id or derived_from parent"
                    .to_string(),
            ));
        }
        for sid in &input.source_ids {
            let src = load_source(tree, sid)?
                .ok_or_else(|| CommitError::NotFound(format!("invented source '{}'", sid)))?;
            required_conf = required_conf.join(&src.confidentiality);
            linked_sources.push(src);
        }
    }

    // Causal parent lineage confidentiality join
    for parent_id in &input.derived_from {
        let key = format!("a/{}", parent_id);
        let bytes = tree.get(key.as_bytes())?.ok_or_else(|| {
            CommitError::NotFound(format!("derived_from parent '{}' not found", parent_id))
        })?;
        let s = std::str::from_utf8(&bytes).map_err(|e| e.to_string())?;
        let parent = Assertion::from_json(&Json::parse(s)?)?;
        required_conf = required_conf.join(&parent.confidentiality);
    }

    if !required_conf.flows_to(&input.confidentiality) {
        return Err(CommitError::ConfidentialityLeak {
            required: required_conf.to_string(),
            attempted: input.confidentiality.to_string(),
        });
    }

    // 3. Verbatim Quote Verification against stored CAS SourceArtifact text!
    if let EvidenceGrounding::FullQuote { quote, .. }
    | EvidenceGrounding::PartialQuote { quote, .. } = &input.grounding
    {
        if quote.trim().is_empty() {
            return Err(CommitError::QuoteVerificationFailed(
                "quote text cannot be empty when grounding is FullQuote/PartialQuote".to_string(),
            ));
        }
        // If any linked source has raw text stored in CAS, verify verbatim substring (word-normalized)!
        let mut blobs_checked = 0usize;
        let mut matched = false;
        for src in &linked_sources {
            if !src.content_hash.is_zero() && cas.has(&src.content_hash) {
                blobs_checked += 1;
                if let Ok(bytes) = cas.get(&src.content_hash) {
                    let resolved_bytes = if bytes.starts_with(b"WDB_ENV1:") {
                        if let Some(ks) = keystore {
                            match ks.decrypt_bytes(&bytes).map_err(CommitError::Storage)? {
                                DecryptedPayload::Plaintext(pt) => pt,
                                DecryptedPayload::Redacted { subject, .. } => {
                                    return Err(CommitError::QuoteVerificationFailed(format!(
                                        "cannot cite GDPR crypto-shredded source '{}' (subject '{}')",
                                        src.id, subject
                                    )));
                                }
                            }
                        } else {
                            bytes
                        }
                    } else {
                        bytes
                    };
                    if let Ok(text) = std::str::from_utf8(&resolved_bytes) {
                        if quote_matches_source(quote, text) {
                            matched = true;
                            break;
                        }
                    }
                }
            }
        }
        if blobs_checked > 0 && !matched {
            return Err(CommitError::QuoteVerificationFailed(format!(
                "quote {:?} was not found verbatim in linked source artifacts {:?}",
                quote, input.source_ids
            )));
        }
    }

    // 4. KeySpec validation: minimum provenance & owner approval causal timestamp check
    if let Some(ref ks_name) = input.key_spec {
        let ks = load_key_spec(tree, ks_name)?
            .ok_or_else(|| CommitError::NotFound(format!("key_spec '{}' not registered", ks_name)))?;
        if target_status == Status::InEffect && input.provenance < ks.min_provenance {
            return Err(CommitError::InsufficientProvenance {
                required: ks.min_provenance.as_str().to_string(),
                got: input.provenance.as_str().to_string(),
            });
        }
        if target_status == Status::InEffect && ks.requires_owner_approval {
            verify_owner_approval(tree, input.approval_id.as_deref(), tx_time_ms)?;
        }
    }

    Ok(target_status)
}

pub fn verify_owner_approval(
    tree: &ProllyTree,
    approval_id: Option<&str>,
    edit_time_ms: u64,
) -> Result<(), CommitError> {
    let id = approval_id.ok_or_else(|| {
        CommitError::ApprovalRequired(
            "this kind requires a recorded owner approval_id before commit".to_string(),
        )
    })?;
    let appr = load_approval(tree, id)?.ok_or_else(|| {
        CommitError::ApprovalRequired(format!("approval record '{}' not found", id))
    })?;
    if appr.approved_at_ms > edit_time_ms {
        return Err(CommitError::ApprovalRequired(format!(
            "causal approval violation: edit time {} precedes approval time {}",
            edit_time_ms, appr.approved_at_ms
        )));
    }
    Ok(())
}

/// Check Reviewer accept transition (`Proposed -> InEffect`) with provenance + approval checks.
pub fn validate_reviewer_accept(
    tree: &ProllyTree,
    assertion: &Assertion,
    role: Role,
    approval_id: Option<&str>,
    now_ms: u64,
) -> Result<(), CommitError> {
    if !matches!(role, Role::Reviewer | Role::Owner | Role::System) {
        return Err(CommitError::RoleViolation {
            role,
            action: "accept proposed assertion".to_string(),
            detail: "only Reviewer (or Owner/System) may accept proposed rows into InEffect"
                .to_string(),
        });
    }
    if assertion.status != Status::Proposed {
        return Err(CommitError::InvariantViolation(format!(
            "cannot accept row {} with status {} (expected proposed)",
            assertion.id,
            assertion.status.as_str()
        )));
    }
    if let Some(ref ks_name) = assertion.key_spec {
        if let Some(ks) = load_key_spec(tree, ks_name)? {
            if assertion.provenance < ks.min_provenance {
                return Err(CommitError::InsufficientProvenance {
                    required: ks.min_provenance.as_str().to_string(),
                    got: assertion.provenance.as_str().to_string(),
                });
            }
            if ks.requires_owner_approval {
                let effective_appr = approval_id.or(assertion.approval_id.as_deref());
                verify_owner_approval(tree, effective_appr, now_ms)?;
            }
        }
    }
    Ok(())
}

/// Validate Maintainer linking replacement (`old -> Replaced`, `old.replaced_by <-> new.replaces`).
pub fn validate_maintainer_replacement(
    old_row: &Assertion,
    new_row: &Assertion,
    role: Role,
) -> Result<(), CommitError> {
    if !matches!(role, Role::Maintainer | Role::Owner | Role::System) {
        return Err(CommitError::RoleViolation {
            role,
            action: "write replacement links".to_string(),
            detail: "only Maintainer may write replacement links (Reviewer never writes them)"
                .to_string(),
        });
    }
    if old_row.id == new_row.id {
        return Err(CommitError::InvariantViolation(
            "a row cannot replace itself".to_string(),
        ));
    }
    if new_row.status != Status::InEffect {
        return Err(CommitError::InvariantViolation(format!(
            "replacing row {} must already be accepted (InEffect) by Reviewer before Maintainer links replacement (got {})",
            new_row.id,
            new_row.status.as_str()
        )));
    }
    if old_row.status == Status::Rejected || old_row.status == Status::Proposed {
        return Err(CommitError::InvariantViolation(format!(
            "cannot replace row {} with status {} (only InEffect rows are superseded)",
            old_row.id,
            old_row.status.as_str()
        )));
    }
    Ok(())
}

/// Validate Maintainer linking symmetric conflict edges (`A <-> B`), rejecting loose paraphrases
/// where a lower-rank source merely echoes a higher-rank source with the same value/polarity!
pub fn validate_maintainer_conflict(
    tree: &ProllyTree,
    row_a: &Assertion,
    row_b: &Assertion,
    role: Role,
) -> Result<(), CommitError> {
    if !matches!(role, Role::Maintainer | Role::Owner | Role::System) {
        return Err(CommitError::RoleViolation {
            role,
            action: "write conflict link".to_string(),
            detail: "only Maintainer may link conflicts".to_string(),
        });
    }
    if row_a.id == row_b.id {
        return Err(CommitError::InvariantViolation(
            "a row cannot conflict with itself".to_string(),
        ));
    }
    if row_a.status != Status::InEffect || row_b.status != Status::InEffect {
        return Err(CommitError::InvariantViolation(
            "conflict links apply only between two InEffect rows".to_string(),
        ));
    }
    // Reject false conflict links when claims belong to distinct Git branches, environments,
    // or non-overlapping validity windows (`branch_diff`, `env_diff`, `historical_diff`)!
    let conflict_class = crate::model::classify_conflict(row_a, row_b);
    if conflict_class != crate::model::ConflictClass::Contradiction {
        return Err(CommitError::FalseConflict {
            reason: format!(
                "rows {} and {} are classified as '{}' (not a true contradiction)",
                row_a.id,
                row_b.id,
                conflict_class.as_str()
            ),
        });
    }
    // Check Canonbase false-conflict rule: if two rows agree on value & polarity and one source
    // strictly outranks the other, it's a loose paraphrase (wording fix for Reviewer), NOT a conflict!
    let rank_a = max_source_rank(tree, &row_a.source_ids)?;
    let rank_b = max_source_rank(tree, &row_b.source_ids)?;
    if row_a.entity == row_b.entity
        && row_a.attribute == row_b.attribute
        && row_a.polarity == row_b.polarity
        && row_a.value.equals_loose(&row_b.value)
        && rank_a != rank_b
    {
        return Err(CommitError::FalseConflict {
            reason: format!(
                "rows {} (source rank {}) and {} (source rank {}) state the same value; lower-rank loose paraphrase is a wording fix, not a conflict",
                row_a.id, rank_a, row_b.id, rank_b
            ),
        });
    }
    Ok(())
}

/// Validate Maintainer setting `verified_date` (ONLY on InEffect rows, ONLY by Maintainer).
pub fn validate_maintainer_verify(row: &Assertion, role: Role) -> Result<(), CommitError> {
    if !matches!(role, Role::Maintainer | Role::Owner | Role::System) {
        return Err(CommitError::RoleViolation {
            role,
            action: "write verified_date".to_string(),
            detail: "only Maintainer writes verified_date (after row is InEffect)".to_string(),
        });
    }
    if row.status != Status::InEffect {
        return Err(CommitError::InvariantViolation(format!(
            "cannot verify row {} with status {} (must be InEffect)",
            row.id,
            row.status.as_str()
        )));
    }
    Ok(())
}

fn max_source_rank(tree: &ProllyTree, source_ids: &[String]) -> Result<u8, String> {
    let mut best = 0u8;
    for sid in source_ids {
        if let Some(src) = load_source(tree, sid)? {
            best = best.max(src.source_type.rank());
        }
    }
    Ok(best)
}

fn word_count(s: &str) -> usize {
    s.split_whitespace().count()
}

/// Normalize words (strip HTML tags, punctuation, case) and check whether `quote`
/// appears in order (supporting `...` elisions per Canonbase page-body rule).
pub fn quote_matches_source(quote: &str, source_text: &str) -> bool {
    let src_words = normalize_words(source_text);
    if src_words.is_empty() {
        return false;
    }
    // Split quote on "..." elisions; every non-empty segment must match in order.
    let segments: Vec<Vec<String>> = quote
        .split("...")
        .map(normalize_words)
        .filter(|w| !w.is_empty())
        .collect();
    if segments.is_empty() {
        return false;
    }
    let mut search_from = 0usize;
    for seg in segments {
        if let Some(pos) = find_subslice(&src_words[search_from..], &seg) {
            search_from += pos + seg.len();
        } else {
            return false;
        }
    }
    true
}

fn normalize_words(text: &str) -> Vec<String> {
    // Strip basic HTML tags <...> first
    let mut stripped = String::with_capacity(text.len());
    let mut in_tag = false;
    for ch in text.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                stripped.push(' ');
            }
            _ if !in_tag => stripped.push(ch),
            _ => {}
        }
    }
    stripped
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(|w| w.to_ascii_lowercase())
        .collect()
}

fn find_subslice(haystack: &[String], needle: &[String]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Build an Assertion struct from a validated ProposalInput.
pub fn build_assertion(
    id: String,
    input: ProposalInput,
    status: Status,
    author: String,
    tx_time_ms: u64,
) -> Assertion {
    Assertion {
        id,
        entity: input.entity,
        attribute: input.attribute,
        value: input.value,
        polarity: input.polarity,
        claim: input.claim,
        particulars: input.particulars,
        kind: input.kind,
        status,
        hedged: input.hedged,
        provenance: input.provenance,
        grounding: input.grounding,
        source_ids: input.source_ids,
        source_timestamp: input.source_timestamp,
        feature_version: input.feature_version,
        clocks: Clock4 {
            source_date: input.source_date,
            valid_window: input.valid_window,
            verified_date: None, // Never written on creation; only Maintainer verifies later!
            tx_time_ms,
        },
        properties: input.properties,
        key_spec: input.key_spec,
        replaces: Vec::new(),
        replaced_by: Vec::new(),
        conflicts_with: Vec::new(),
        related_to: Vec::new(),
        derived_from: input.derived_from,
        premise_tainted: None,
        clause_anchor: None,
        needs_recheck: None,
        recheck_resolution: None,
        evidence_level: None,
        freshness: None,
        agreement: None,
        lifecycle: None,
        evidence_type: None,
        source_trust: None,
        watch_globs: Vec::new(),
        git_branch: None,
        env: None,
        memory_scope: None,
        memory_tier: None,
        last_verified_ms: None,
        ttl_ms: None,
        half_life_ms: None,
        topic: None,
        confidentiality: input.confidentiality,
        author,
        lane: input.lane,
        approval_id: input.approval_id,
        reject_reason: None,
        merged_into: None,
    }
}

/// Extract and hash the governing sentence/clause around an assertion's quote from its linked
/// non-encrypted CAS `SourceArtifact` so future `SUPERSEDE SOURCE` calls catch qualifier flips
/// (e.g., `"All customers..."` -> `"Enterprise customers..."`) even when the quote substring remains!
pub fn compute_clause_anchor_for_assertion(
    tree: &ProllyTree,
    cas: &CasStore,
    assertion: &Assertion,
) -> Option<crate::model::ClauseAnchor> {
    let quote = assertion.grounding.quote_text()?;
    if quote.trim().is_empty() {
        return None;
    }
    for sid in &assertion.source_ids {
        let Ok(Some(src)) = load_source(tree, sid) else {
            continue;
        };
        if src.content_hash.is_zero() || !cas.has(&src.content_hash) {
            continue;
        }
        let Ok(bytes) = cas.get(&src.content_hash) else {
            continue;
        };
        // Never copy plaintext out of GDPR-encrypted envelopes into unencrypted Assertion JSON.
        if bytes.starts_with(b"WDB_ENV1:") {
            continue;
        }
        let Ok(text) = std::str::from_utf8(&bytes) else {
            continue;
        };
        if let Some((clause_text, clause_hash)) =
            crate::engine::world::extract_governing_clause(text, quote, None)
        {
            return Some(crate::model::ClauseAnchor {
                source_id: sid.clone(),
                clause_text,
                clause_hash,
            });
        }
    }
    None
}
