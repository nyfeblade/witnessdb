//! First-class Memory-State Engine data structures (v2 Spec Lock):
//! - 4-axis orthogonal epistemic state (`evidence`, `freshness`, `agreement`, `lifecycle`)
//! - 5 explicit `evidence_type` classes (`direct`, `derived`, `structural`, `empirical`, `declared`)
//! - Read-only `git_branch` & `env` context tagging with 4-way `ConflictClass`
//! - 5-bucket token-budgeted recall (`pinned`, `verified`, `historical`, `disputes`, `session`)
//!   with explainable `RecallReceipt`
//! - Upward promotion reports

use std::collections::BTreeMap;
use std::fmt;

use crate::engine::CommitError;
use crate::hash::ContentHash;
use crate::json::Json;
use crate::model::{
    AgreementState, ClauseAnchor, Clearance, CommitLane, Confidentiality, EpistemicState,
    EvidenceGrounding, EvidenceLevel, EvidenceType, FreshnessState, LifecycleState, MemoryTier,
    MountAccess, Polarity, Provenance, RecheckPending, ScopeKind, SourceTrust, TriState,
    ValidWindow, Value,
};

/// Derive a deterministic 16-hex cryptographic `store_id` (`wdb_<hex>`) from a DB's 128-bit
/// Prolly `hash_seed` (`[u64; 2]`).
pub fn store_id_from_seed(seed: [u64; 2]) -> String {
    let mut bytes = [0u8; 16];
    bytes[0..8].copy_from_slice(&seed[0].to_le_bytes());
    bytes[8..16].copy_from_slice(&seed[1].to_le_bytes());
    let hex = ContentHash::of(&bytes).to_hex();
    format!("wdb_{}", &hex[..16])
}

#[derive(Clone, Debug)]
pub enum MemoryError {
    ReadOnlyMount {
        mount_id: String,
        scope: ScopeKind,
        action: String,
    },
    NotFound(String),
    NotPromotable {
        claim_id: String,
        state: EpistemicState,
    },
    UntrustedSourceBlocked {
        claim_id: String,
        reason: String,
    },
    InvalidPromotionDirection {
        from_scope: ScopeKind,
        to_scope: ScopeKind,
    },
    InvalidInput(String),
    Commit(CommitError),
    Storage(String),
}

impl fmt::Display for MemoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MemoryError::ReadOnlyMount {
                mount_id,
                scope,
                action,
            } => write!(
                f,
                "READ_ONLY_MOUNT: cannot {} on mount '{}' ({}, access=R)",
                action,
                mount_id,
                scope.as_str()
            ),
            MemoryError::NotFound(s) => write!(f, "MEMORY_NOT_FOUND: {}", s),
            MemoryError::NotPromotable { claim_id, state } => write!(
                f,
                "PROMOTION_DENIED: claim '{}' has state (evidence={}, freshness={}, agreement={}, lifecycle={}); only active, current, uncontested verified/declared claims may be promoted",
                claim_id,
                state.evidence.as_str(),
                state.freshness.as_str(),
                state.agreement.as_str(),
                state.lifecycle.as_str()
            ),
            MemoryError::UntrustedSourceBlocked { claim_id, reason } => write!(
                f,
                "UNTRUSTED_SOURCE_BLOCKED: claim '{}' cannot auto-promote ({})",
                claim_id, reason
            ),
            MemoryError::InvalidPromotionDirection {
                from_scope,
                to_scope,
            } => write!(
                f,
                "INVALID_PROMOTION: cannot promote from '{}' to '{}' (promotion moves upward toward broader scopes: session -> agent -> subproject -> project -> global)",
                from_scope.as_str(),
                to_scope.as_str()
            ),
            MemoryError::InvalidInput(s) => write!(f, "INVALID_MEMORY_INPUT: {}", s),
            MemoryError::Commit(e) => write!(f, "{}", e),
            MemoryError::Storage(s) => write!(f, "STORAGE_ERROR: {}", s),
        }
    }
}

impl From<CommitError> for MemoryError {
    fn from(e: CommitError) -> Self {
        MemoryError::Commit(e)
    }
}

impl From<String> for MemoryError {
    fn from(s: String) -> Self {
        MemoryError::Storage(s)
    }
}

/// Optional native Memory-State 4-axis + context metadata attached when committing an assertion.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MemoryMeta {
    pub evidence: Option<EvidenceLevel>,
    pub freshness: Option<FreshnessState>,
    pub agreement: Option<AgreementState>,
    pub lifecycle: Option<LifecycleState>,
    pub evidence_type: Option<EvidenceType>,
    pub source_trust: Option<SourceTrust>,
    pub watch_globs: Vec<String>,
    pub git_branch: Option<String>,
    pub env: Option<String>,
    pub scope: Option<String>,
    pub tier: Option<MemoryTier>,
    pub ttl_ms: Option<u64>,
    pub half_life_ms: Option<u64>,
    /// Optional lightweight free-form topic slug (normalized lowercase kebab-case, or `unsorted`).
    pub topic: Option<String>,
}

/// High-level input for committing a first-class claim into the Memory-State Engine.
#[derive(Clone, Debug)]
pub struct MemoryClaimInput {
    pub entity: String,
    pub attribute: String,
    pub value: Value,
    pub claim: String,
    pub scope: Option<String>,
    pub tier: MemoryTier,
    pub evidence: Option<EvidenceLevel>,
    pub evidence_type: EvidenceType,
    pub source_trust: Option<SourceTrust>,
    pub watch_globs: Vec<String>,
    pub git_branch: Option<String>,
    pub env: Option<String>,
    pub source_ids: Vec<String>,
    pub quote: Option<String>,
    pub derived_from: Vec<String>,
    pub lane: CommitLane,
    pub ttl_ms: Option<u64>,
    pub half_life_ms: Option<u64>,
    pub topic: Option<String>,
    pub confidentiality: Confidentiality,
    pub properties: BTreeMap<String, Value>,
}

impl MemoryClaimInput {
    /// `direct`: grounded verified claim backed by a canonical `SourceRef` + verbatim clause quote.
    pub fn grounded(
        entity: impl Into<String>,
        attribute: impl Into<String>,
        value: Value,
        claim: impl Into<String>,
        source_id: impl Into<String>,
        quote: impl Into<String>,
    ) -> Self {
        Self {
            entity: entity.into(),
            attribute: attribute.into(),
            value,
            claim: claim.into(),
            scope: None,
            tier: MemoryTier::Durable,
            evidence: Some(EvidenceLevel::Verified),
            evidence_type: EvidenceType::Direct,
            source_trust: None,
            watch_globs: Vec::new(),
            git_branch: None,
            env: None,
            source_ids: vec![source_id.into()],
            quote: Some(quote.into()),
            derived_from: Vec::new(),
            lane: CommitLane::Lane1Autonomous,
            ttl_ms: None,
            half_life_ms: None,
            topic: None,
            confidentiality: Confidentiality::public(),
            properties: BTreeMap::new(),
        }
    }

    /// `derived`: claim inferred from one or more parent claims (`stale` when any parent goes stale).
    pub fn derived(
        entity: impl Into<String>,
        attribute: impl Into<String>,
        value: Value,
        claim: impl Into<String>,
        parents: Vec<String>,
    ) -> Self {
        Self {
            entity: entity.into(),
            attribute: attribute.into(),
            value,
            claim: claim.into(),
            scope: None,
            tier: MemoryTier::Durable,
            evidence: Some(EvidenceLevel::Inferred),
            evidence_type: EvidenceType::Derived,
            source_trust: None,
            watch_globs: Vec::new(),
            git_branch: None,
            env: None,
            source_ids: Vec::new(),
            quote: None,
            derived_from: parents,
            lane: CommitLane::Lane0Axiomatic,
            ttl_ms: None,
            half_life_ms: None,
            topic: None,
            confidentiality: Confidentiality::public(),
            properties: BTreeMap::new(),
        }
    }

    /// `structural`: claim tied to watched file/directory globs (e.g. `src/store/**`).
    pub fn structural(
        entity: impl Into<String>,
        attribute: impl Into<String>,
        value: Value,
        claim: impl Into<String>,
        watch_globs: Vec<String>,
    ) -> Self {
        Self {
            entity: entity.into(),
            attribute: attribute.into(),
            value,
            claim: claim.into(),
            scope: None,
            tier: MemoryTier::Durable,
            evidence: Some(EvidenceLevel::Verified),
            evidence_type: EvidenceType::Structural,
            source_trust: None,
            watch_globs,
            git_branch: None,
            env: None,
            source_ids: Vec::new(),
            quote: None,
            derived_from: Vec::new(),
            lane: CommitLane::Lane0Axiomatic,
            ttl_ms: None,
            half_life_ms: None,
            topic: None,
            confidentiality: Confidentiality::public(),
            properties: BTreeMap::new(),
        }
    }

    /// `empirical`: claim backed by a test/command run (`run:<id>` / `eval:<id>`) + watched code globs + optional TTL.
    pub fn empirical(
        entity: impl Into<String>,
        attribute: impl Into<String>,
        value: Value,
        claim: impl Into<String>,
        run_source_id: impl Into<String>,
        quote: impl Into<String>,
        watch_globs: Vec<String>,
        ttl_ms: Option<u64>,
    ) -> Self {
        Self {
            entity: entity.into(),
            attribute: attribute.into(),
            value,
            claim: claim.into(),
            scope: None,
            tier: MemoryTier::Durable,
            evidence: Some(EvidenceLevel::Verified),
            evidence_type: EvidenceType::Empirical,
            source_trust: None,
            watch_globs,
            git_branch: None,
            env: None,
            source_ids: vec![run_source_id.into()],
            quote: Some(quote.into()),
            derived_from: Vec::new(),
            lane: CommitLane::Lane1Autonomous,
            ttl_ms,
            half_life_ms: None,
            topic: None,
            confidentiality: Confidentiality::public(),
            properties: BTreeMap::new(),
        }
    }

    /// `declared`: human-established invariant (pinned; immune to Git/source/TTL drift).
    pub fn declared_rule(
        entity: impl Into<String>,
        attribute: impl Into<String>,
        value: Value,
        claim: impl Into<String>,
        source_id: Option<String>,
        quote: Option<String>,
    ) -> Self {
        let has_src = source_id.is_some();
        Self {
            entity: entity.into(),
            attribute: attribute.into(),
            value,
            claim: claim.into(),
            scope: None,
            tier: MemoryTier::Pinned,
            evidence: Some(EvidenceLevel::Declared),
            evidence_type: EvidenceType::Declared,
            source_trust: Some(SourceTrust::HumanDeclared),
            watch_globs: Vec::new(),
            git_branch: None,
            env: None,
            source_ids: source_id.into_iter().collect(),
            quote,
            derived_from: Vec::new(),
            lane: if has_src {
                CommitLane::Lane1Autonomous
            } else {
                CommitLane::Lane0Axiomatic
            },
            ttl_ms: None,
            half_life_ms: None,
            topic: None,
            confidentiality: Confidentiality::public(),
            properties: BTreeMap::new(),
        }
    }

    /// Alias kept for ergonomic pinned-rule construction.
    pub fn pinned_rule(
        entity: impl Into<String>,
        attribute: impl Into<String>,
        value: Value,
        claim: impl Into<String>,
        source_id: Option<String>,
        quote: Option<String>,
    ) -> Self {
        Self::declared_rule(entity, attribute, value, claim, source_id, quote)
    }

    /// Ephemeral session scratch note with optional TTL / half-life decay.
    pub fn session_scratch(
        entity: impl Into<String>,
        attribute: impl Into<String>,
        value: Value,
        claim: impl Into<String>,
        ttl_ms: Option<u64>,
        half_life_ms: Option<u64>,
    ) -> Self {
        Self {
            entity: entity.into(),
            attribute: attribute.into(),
            value,
            claim: claim.into(),
            scope: Some("session".to_string()),
            tier: MemoryTier::SessionScratch,
            evidence: Some(EvidenceLevel::Inferred),
            evidence_type: EvidenceType::Direct,
            source_trust: None,
            watch_globs: Vec::new(),
            git_branch: None,
            env: None,
            source_ids: Vec::new(),
            quote: None,
            derived_from: Vec::new(),
            lane: CommitLane::Lane0Axiomatic,
            ttl_ms,
            half_life_ms,
            topic: None,
            confidentiality: Confidentiality::public(),
            properties: BTreeMap::new(),
        }
    }

    pub fn with_scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }

    pub fn with_tier(mut self, tier: MemoryTier) -> Self {
        self.tier = tier;
        self
    }

    pub fn with_evidence(mut self, evidence: EvidenceLevel) -> Self {
        self.evidence = Some(evidence);
        self
    }

    pub fn with_evidence_type(mut self, evidence_type: EvidenceType) -> Self {
        self.evidence_type = evidence_type;
        self
    }

    pub fn with_source_trust(mut self, source_trust: SourceTrust) -> Self {
        self.source_trust = Some(source_trust);
        self
    }

    pub fn with_watch_globs(mut self, globs: Vec<String>) -> Self {
        self.watch_globs = globs;
        self
    }

    pub fn with_git_branch(mut self, branch: impl Into<String>) -> Self {
        self.git_branch = Some(branch.into());
        self
    }

    pub fn with_env(mut self, env: impl Into<String>) -> Self {
        self.env = Some(env.into());
        self
    }

    pub fn with_derived_from(mut self, parents: Vec<String>) -> Self {
        self.derived_from = parents;
        self
    }

    pub fn with_decay(mut self, ttl_ms: Option<u64>, half_life_ms: Option<u64>) -> Self {
        self.ttl_ms = ttl_ms;
        self.half_life_ms = half_life_ms;
        self
    }

    pub fn with_lane(mut self, lane: CommitLane) -> Self {
        self.lane = lane;
        self
    }

    pub fn with_topic(mut self, topic: impl Into<String>) -> Self {
        self.topic = Some(topic.into());
        self
    }

    pub fn into_proposal_and_meta(self) -> (crate::engine::ProposalInput, MemoryMeta) {
        let grounding = match (&self.quote, self.lane) {
            (Some(q), _) if !q.trim().is_empty() => EvidenceGrounding::FullQuote {
                quote: q.clone(),
                source_line: format!("Source: {:?}", self.source_ids),
            },
            (_, CommitLane::Lane0Axiomatic) => EvidenceGrounding::Axiomatic {
                event_ref: format!(
                    "memory:{}:{}",
                    self.evidence_type.as_str(),
                    self.scope.as_deref().unwrap_or("default")
                ),
            },
            _ => EvidenceGrounding::NoQuoteYet,
        };
        let provenance = match (&self.quote, self.lane) {
            (Some(q), _) if !q.trim().is_empty() => Provenance::Recorded,
            (_, CommitLane::Lane0Axiomatic) => Provenance::Axiomatic,
            _ => Provenance::Reported,
        };
        let hedged = if self.lane == CommitLane::Lane0Axiomatic {
            TriState::AttestedFalse {
                by: "system".to_string(),
                at: "memory".to_string(),
            }
        } else {
            TriState::Unattested
        };
        let meta = MemoryMeta {
            evidence: self.evidence,
            freshness: Some(FreshnessState::Current),
            agreement: Some(AgreementState::Uncontested),
            lifecycle: Some(LifecycleState::Active),
            evidence_type: Some(self.evidence_type),
            source_trust: self.source_trust,
            watch_globs: self.watch_globs,
            git_branch: self.git_branch,
            env: self.env,
            scope: self.scope,
            tier: Some(self.tier),
            ttl_ms: self.ttl_ms,
            half_life_ms: self.half_life_ms,
            topic: self.topic,
        };
        let proposal = crate::engine::ProposalInput {
            entity: self.entity,
            attribute: self.attribute,
            value: self.value,
            polarity: Polarity::Positive,
            claim: self.claim,
            particulars: None,
            kind: "memory".to_string(),
            provenance,
            grounding,
            source_ids: self.source_ids,
            source_date: None,
            source_timestamp: None,
            feature_version: None,
            valid_window: ValidWindow::default(),
            properties: self.properties,
            key_spec: None,
            derived_from: self.derived_from,
            confidentiality: self.confidentiality,
            lane: self.lane,
            hedged,
            approval_id: None,
        };
        (proposal, meta)
    }
}

/// Summary of one mounted DB in the active layered scope stack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountInfo {
    pub id: String,
    pub label: String,
    pub scope: ScopeKind,
    pub access: MountAccess,
    pub branch: String,
    pub db_path: String,
    pub store_id: String,
    pub priority: u8,
}

impl MountInfo {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("access", self.access.to_json()),
            ("branch", Json::str(&self.branch)),
            ("db_path", Json::str(&self.db_path)),
            ("id", Json::str(&self.id)),
            ("label", Json::str(&self.label)),
            ("priority", Json::Int(self.priority as i64)),
            ("scope", self.scope.to_json()),
            ("store_id", Json::str(&self.store_id)),
        ])
    }
}

/// Reference to a lower-priority parent claim overridden by a higher-priority scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverriddenClaimRef {
    pub mount_id: String,
    pub scope: ScopeKind,
    pub owning_db: String,
    pub claim_id: String,
    pub epistemic_state: EpistemicState,
    pub claim: String,
}

impl OverriddenClaimRef {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("claim", Json::str(&self.claim)),
            ("claim_id", Json::str(&self.claim_id)),
            ("epistemic_state", self.epistemic_state.to_json()),
            ("mount_id", Json::str(&self.mount_id)),
            ("owning_db", Json::str(&self.owning_db)),
            ("scope", self.scope.to_json()),
        ])
    }
}

/// First-class 4-axis claim entry returned by token-budgeted `recall`.
#[derive(Clone, Debug)]
pub struct RecalledClaim {
    pub id: String,
    pub entity: String,
    pub attribute: String,
    pub value: Value,
    pub claim: String,
    pub evidence: EvidenceLevel,
    pub freshness: FreshnessState,
    pub agreement: AgreementState,
    pub lifecycle: LifecycleState,
    pub evidence_type: EvidenceType,
    pub grounding_status: String,
    pub source_trust: SourceTrust,
    pub watch_globs: Vec<String>,
    pub git_branch: Option<String>,
    pub env: Option<String>,
    pub topic: String,
    pub bucket: String,
    pub selection_reason: String,
    pub tier: MemoryTier,
    pub owning_mount: String,
    pub owning_scope: ScopeKind,
    pub owning_db: String,
    pub owning_store_id: String,
    pub owning_branch: String,
    pub owning_access: MountAccess,
    pub overrides_parent: bool,
    pub overridden_claims: Vec<OverriddenClaimRef>,
    pub created_at_ms: u64,
    pub last_verified_ms: Option<u64>,
    pub ttl_ms: Option<u64>,
    pub half_life_ms: Option<u64>,
    pub decay_factor: f64,
    pub score: f64,
    pub tokens: usize,
    pub quote: Option<String>,
    pub source_ids: Vec<String>,
    pub clause_anchor: Option<ClauseAnchor>,
    pub needs_recheck: Option<RecheckPending>,
    pub premise_tainted: Option<String>,
}

impl RecalledClaim {
    pub fn epistemic_state(&self) -> EpistemicState {
        EpistemicState {
            evidence: self.evidence,
            freshness: self.freshness,
            agreement: self.agreement,
            lifecycle: self.lifecycle,
        }
    }

    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("agreement", self.agreement.to_json()),
            ("attribute", Json::str(&self.attribute)),
            ("bucket", Json::str(&self.bucket)),
            ("claim", Json::str(&self.claim)),
            (
                "clause_anchor",
                self.clause_anchor
                    .as_ref()
                    .map(|c| c.to_json())
                    .unwrap_or(Json::Null),
            ),
            ("created_at_ms", Json::Int(self.created_at_ms as i64)),
            ("decay_factor", Json::Float(self.decay_factor)),
            ("entity", Json::str(&self.entity)),
            (
                "env",
                self.env.as_deref().map(Json::str).unwrap_or(Json::Null),
            ),
            ("evidence", self.evidence.to_json()),
            ("evidence_type", self.evidence_type.to_json()),
            ("freshness", self.freshness.to_json()),
            ("grounding_status", Json::str(&self.grounding_status)),
            ("source_trust", self.source_trust.to_json()),
            (
                "git_branch",
                self.git_branch
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
            (
                "half_life_ms",
                self.half_life_ms
                    .map(|v| Json::Int(v as i64))
                    .unwrap_or(Json::Null),
            ),
            ("id", Json::str(&self.id)),
            (
                "last_verified_ms",
                self.last_verified_ms
                    .map(|v| Json::Int(v as i64))
                    .unwrap_or(Json::Null),
            ),
            ("lifecycle", self.lifecycle.to_json()),
            (
                "needs_recheck",
                self.needs_recheck
                    .as_ref()
                    .map(|r| r.to_json())
                    .unwrap_or(Json::Null),
            ),
            (
                "overridden_claims",
                Json::Array(
                    self.overridden_claims
                        .iter()
                        .map(|o| o.to_json())
                        .collect(),
                ),
            ),
            ("overrides_parent", Json::Bool(self.overrides_parent)),
            ("owning_access", self.owning_access.to_json()),
            ("owning_branch", Json::str(&self.owning_branch)),
            ("owning_db", Json::str(&self.owning_db)),
            ("owning_mount", Json::str(&self.owning_mount)),
            ("owning_scope", self.owning_scope.to_json()),
            ("owning_store_id", Json::str(&self.owning_store_id)),
            (
                "premise_tainted",
                self.premise_tainted
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
            (
                "quote",
                self.quote
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
            ("score", Json::Float(self.score)),
            ("selection_reason", Json::str(&self.selection_reason)),
            (
                "source_ids",
                Json::Array(self.source_ids.iter().map(Json::str).collect()),
            ),
            ("tier", self.tier.to_json()),
            ("tokens", Json::Int(self.tokens as i64)),
            ("topic", Json::str(&self.topic)),
            (
                "ttl_ms",
                self.ttl_ms
                    .map(|v| Json::Int(v as i64))
                    .unwrap_or(Json::Null),
            ),
            ("value", self.value.to_json()),
            (
                "watch_globs",
                Json::Array(self.watch_globs.iter().map(Json::str).collect()),
            ),
        ])
    }
}

/// First-class 1-hop relationship edge kinds packed during `recall`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EdgeRelation {
    DependsOn,
    Supersedes,
    Contradicts,
    SourcedFrom,
}

impl EdgeRelation {
    pub fn as_str(&self) -> &'static str {
        match self {
            EdgeRelation::DependsOn => "depends_on",
            EdgeRelation::Supersedes => "supersedes",
            EdgeRelation::Contradicts => "contradicts",
            EdgeRelation::SourcedFrom => "sourced_from",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecalledEdge {
    pub from_id: String,
    pub to_id: String,
    pub relation: EdgeRelation,
    pub owning_mount: String,
    pub owning_scope: ScopeKind,
    pub summary: String,
    pub tokens: usize,
}

impl RecalledEdge {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("from_id", Json::str(&self.from_id)),
            ("owning_mount", Json::str(&self.owning_mount)),
            ("owning_scope", self.owning_scope.to_json()),
            ("relation", Json::str(self.relation.as_str())),
            ("summary", Json::str(&self.summary)),
            ("to_id", Json::str(&self.to_id)),
            ("tokens", Json::Int(self.tokens as i64)),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecalledWarning {
    pub claim_id: String,
    pub owning_mount: String,
    pub owning_scope: ScopeKind,
    pub kind: String,
    pub minimal_diff: Option<String>,
    pub message: String,
    pub tokens: usize,
}

impl RecalledWarning {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("claim_id", Json::str(&self.claim_id)),
            ("kind", Json::str(&self.kind)),
            ("message", Json::str(&self.message)),
            (
                "minimal_diff",
                self.minimal_diff
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
            ("owning_mount", Json::str(&self.owning_mount)),
            ("owning_scope", self.owning_scope.to_json()),
            ("tokens", Json::Int(self.tokens as i64)),
        ])
    }
}

/// Per-bucket token & item counter inside `RecallReceipt`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BucketStats {
    pub count: usize,
    pub tokens: usize,
}

impl BucketStats {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("count", Json::Int(self.count as i64)),
            ("tokens", Json::Int(self.tokens as i64)),
        ])
    }
}

/// Five accounting buckets inside `RECALL ... FIT <N> TOKENS`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecallBuckets {
    pub pinned: BucketStats,
    pub verified: BucketStats,
    pub historical: BucketStats,
    pub disputes: BucketStats,
    pub session: BucketStats,
}

impl RecallBuckets {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("disputes", self.disputes.to_json()),
            ("historical", self.historical.to_json()),
            ("pinned", self.pinned.to_json()),
            ("session", self.session.to_json()),
            ("verified", self.verified.to_json()),
        ])
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OmittedReasons {
    pub over_budget: usize,
    pub shadowed_by_scope: usize,
    pub branch_or_env_diff: usize,
}

impl OmittedReasons {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("branch_or_env_diff", Json::Int(self.branch_or_env_diff as i64)),
            ("over_budget", Json::Int(self.over_budget as i64)),
            ("shadowed_by_scope", Json::Int(self.shadowed_by_scope as i64)),
        ])
    }
}

/// Audit entry explaining a stale/expired claim excluded from trusted `verified` recall truth.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaleExcludedEntry {
    pub claim_id: String,
    pub owning_mount: String,
    pub owning_scope: ScopeKind,
    pub evidence_type: EvidenceType,
    pub freshness: FreshnessState,
    pub reason: String,
}

impl StaleExcludedEntry {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("claim_id", Json::str(&self.claim_id)),
            ("evidence_type", self.evidence_type.to_json()),
            ("freshness", self.freshness.to_json()),
            ("owning_mount", Json::str(&self.owning_mount)),
            ("owning_scope", self.owning_scope.to_json()),
            ("reason", Json::str(&self.reason)),
        ])
    }
}

/// Concise explanation of why a key claim was packed into the recall window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectionReason {
    pub claim_id: String,
    pub bucket: String,
    pub why: String,
}

impl SelectionReason {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("bucket", Json::str(&self.bucket)),
            ("claim_id", Json::str(&self.claim_id)),
            ("why", Json::str(&self.why)),
        ])
    }
}

/// Compact, explainable token-budget accounting receipt emitted on every `RECALL`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecallReceipt {
    pub token_budget: usize,
    pub tokens_used: usize,
    pub tokens_remaining: usize,
    pub buckets: RecallBuckets,
    pub claims_considered: usize,
    pub claims_included: usize,
    pub claims_omitted: usize,
    pub omitted_reasons: OmittedReasons,
    pub stale_excluded_count: usize,
    pub stale_excluded: Vec<StaleExcludedEntry>,
    pub pinned_total: usize,
    pub pinned_omitted: usize,
    pub pinned_omitted_ids: Vec<String>,
    pub selection_reasons: Vec<SelectionReason>,
    pub summary_line: String,
}

impl RecallReceipt {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("buckets", self.buckets.to_json()),
            ("claims_considered", Json::Int(self.claims_considered as i64)),
            ("claims_included", Json::Int(self.claims_included as i64)),
            ("claims_omitted", Json::Int(self.claims_omitted as i64)),
            ("omitted_reasons", self.omitted_reasons.to_json()),
            ("pinned_omitted", Json::Int(self.pinned_omitted as i64)),
            (
                "pinned_omitted_ids",
                Json::Array(self.pinned_omitted_ids.iter().map(Json::str).collect()),
            ),
            ("pinned_total", Json::Int(self.pinned_total as i64)),
            (
                "selection_reasons",
                Json::Array(self.selection_reasons.iter().map(|s| s.to_json()).collect()),
            ),
            (
                "stale_excluded",
                Json::Array(self.stale_excluded.iter().map(|s| s.to_json()).collect()),
            ),
            (
                "stale_excluded_count",
                Json::Int(self.stale_excluded_count as i64),
            ),
            ("summary_line", Json::str(&self.summary_line)),
            ("token_budget", Json::Int(self.token_budget as i64)),
            ("tokens_remaining", Json::Int(self.tokens_remaining as i64)),
            ("tokens_used", Json::Int(self.tokens_used as i64)),
        ])
    }
}

/// High-level token-budgeted recall query parameters.
#[derive(Clone, Debug)]
pub struct RecallRequest {
    pub query: String,
    pub hop_depth: usize,
    pub token_budget: usize,
    pub include_shadowed: bool,
    pub as_of_ms: Option<u64>,
    pub filter_scopes: Vec<ScopeKind>,
    /// Optional free-form topic slug filter(s) (e.g. `["auth"]`, `["unsorted"]`). Empty = all topics.
    pub filter_topics: Vec<String>,
    /// Optional active Git branch context (e.g. `main` or `feature/auth`).
    pub git_branch: Option<String>,
    /// Optional active runtime environment context (e.g. `prod`, `staging`).
    pub env: Option<String>,
    pub clearance: Clearance,
}

impl RecallRequest {
    pub fn new(query: impl Into<String>, token_budget: usize) -> Self {
        Self {
            query: query.into(),
            hop_depth: 1,
            token_budget: token_budget.max(1),
            include_shadowed: false,
            as_of_ms: None,
            filter_scopes: Vec::new(),
            filter_topics: Vec::new(),
            git_branch: None,
            env: None,
            clearance: Clearance::admin(),
        }
    }

    pub fn with_hop_depth(mut self, hops: usize) -> Self {
        self.hop_depth = hops;
        self
    }

    pub fn with_as_of_ms(mut self, now_ms: u64) -> Self {
        self.as_of_ms = Some(now_ms);
        self
    }

    pub fn with_scopes(mut self, scopes: Vec<ScopeKind>) -> Self {
        self.filter_scopes = scopes;
        self
    }

    pub fn with_topic(mut self, topic: impl Into<String>) -> Self {
        self.filter_topics.push(topic.into());
        self
    }

    pub fn with_topics(mut self, topics: Vec<String>) -> Self {
        self.filter_topics = topics;
        self
    }

    pub fn with_git_branch(mut self, branch: impl Into<String>) -> Self {
        self.git_branch = Some(branch.into());
        self
    }

    pub fn with_env(mut self, env: impl Into<String>) -> Self {
        self.env = Some(env.into());
        self
    }

    pub fn with_clearance(mut self, clearance: Clearance) -> Self {
        self.clearance = clearance;
        self
    }
}

/// Complete token-budgeted recall pack + explainable receipt returned across all surfaces.
#[derive(Clone, Debug)]
pub struct RecallResult {
    pub query: String,
    pub token_budget: usize,
    pub tokens_used: usize,
    pub truncated: bool,
    pub dropped_count: usize,
    pub elapsed_us: u64,
    pub mounts: Vec<MountInfo>,
    pub pinned_rules: Vec<RecalledClaim>,
    pub claims: Vec<RecalledClaim>,
    pub disputed_claims: Vec<RecalledClaim>,
    pub session_claims: Vec<RecalledClaim>,
    pub edges: Vec<RecalledEdge>,
    pub warnings: Vec<RecalledWarning>,
    pub receipt: RecallReceipt,
    pub packed_context: String,
}

impl RecallResult {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            (
                "claims",
                Json::Array(self.claims.iter().map(|c| c.to_json()).collect()),
            ),
            (
                "disputed_claims",
                Json::Array(self.disputed_claims.iter().map(|c| c.to_json()).collect()),
            ),
            ("dropped_count", Json::Int(self.dropped_count as i64)),
            (
                "edges",
                Json::Array(self.edges.iter().map(|e| e.to_json()).collect()),
            ),
            ("elapsed_us", Json::Int(self.elapsed_us as i64)),
            (
                "mounts",
                Json::Array(self.mounts.iter().map(|m| m.to_json()).collect()),
            ),
            ("packed_context", Json::str(&self.packed_context)),
            (
                "pinned_rules",
                Json::Array(self.pinned_rules.iter().map(|c| c.to_json()).collect()),
            ),
            ("query", Json::str(&self.query)),
            ("receipt", self.receipt.to_json()),
            (
                "session_claims",
                Json::Array(self.session_claims.iter().map(|c| c.to_json()).collect()),
            ),
            ("token_budget", Json::Int(self.token_budget as i64)),
            ("tokens_used", Json::Int(self.tokens_used as i64)),
            ("truncated", Json::Bool(self.truncated)),
            (
                "warnings",
                Json::Array(self.warnings.iter().map(|w| w.to_json()).collect()),
            ),
        ])
    }
}

/// Result of promoting a verified claim upward to a broader scope (`session -> project`, etc.).
#[derive(Clone, Debug)]
pub struct PromoteReport {
    pub source_mount: String,
    pub source_scope: ScopeKind,
    pub source_claim_id: String,
    pub target_mount: String,
    pub target_scope: ScopeKind,
    pub target_claim_id: String,
    pub copied_sources: Vec<String>,
    pub upgraded_tier: MemoryTier,
    pub epistemic_state: EpistemicState,
    pub evidence_type: EvidenceType,
    pub clause_hash: Option<String>,
    pub last_verified_ms: u64,
}

impl PromoteReport {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            (
                "clause_hash",
                self.clause_hash
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
            (
                "copied_sources",
                Json::Array(self.copied_sources.iter().map(Json::str).collect()),
            ),
            ("epistemic_state", self.epistemic_state.to_json()),
            ("evidence_type", self.evidence_type.to_json()),
            ("last_verified_ms", Json::Int(self.last_verified_ms as i64)),
            ("source_claim_id", Json::str(&self.source_claim_id)),
            ("source_mount", Json::str(&self.source_mount)),
            ("source_scope", self.source_scope.to_json()),
            ("target_claim_id", Json::str(&self.target_claim_id)),
            ("target_mount", Json::str(&self.target_mount)),
            ("target_scope", self.target_scope.to_json()),
            ("upgraded_tier", self.upgraded_tier.to_json()),
        ])
    }
}

/// One claim left behind during an ephemeral `session` batch exit commit (expires via TTL lease).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionExitSkipped {
    pub claim_id: String,
    pub reason: String,
}

impl SessionExitSkipped {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("claim_id", Json::str(&self.claim_id)),
            ("reason", Json::str(&self.reason)),
        ])
    }
}

/// Report from a batch exit commit of an ephemeral `session` scope (e.g., Swarm worker exit).
///
/// Verified, current claims promote cleanly upward to the target writable scope; unpromoted
/// scratch notes stay inside the session scope and expire automatically via their TTL lease.
#[derive(Clone, Debug)]
pub struct SessionExitReport {
    pub session_mount: String,
    pub target_mount: String,
    pub target_scope: ScopeKind,
    pub lease_ttl_ms: Option<u64>,
    pub promoted: Vec<PromoteReport>,
    pub skipped: Vec<SessionExitSkipped>,
}

impl SessionExitReport {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            (
                "lease_ttl_ms",
                self.lease_ttl_ms
                    .map(|v| Json::Int(v as i64))
                    .unwrap_or(Json::Null),
            ),
            (
                "promoted",
                Json::Array(self.promoted.iter().map(|p| p.to_json()).collect()),
            ),
            ("promoted_count", Json::Int(self.promoted.len() as i64)),
            ("session_mount", Json::str(&self.session_mount)),
            (
                "skipped",
                Json::Array(self.skipped.iter().map(|s| s.to_json()).collect()),
            ),
            ("skipped_count", Json::Int(self.skipped.len() as i64)),
            ("target_mount", Json::str(&self.target_mount)),
            ("target_scope", self.target_scope.to_json()),
        ])
    }
}
