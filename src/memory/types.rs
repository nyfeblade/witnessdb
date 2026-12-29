//! First-class Memory-State Engine data structures:
//! - Claims with epistemic state (`verified`, `inferred`, `disputed`, `stale`, `superseded`)
//! - Decay & retention tiers (`pinned`, `durable`, `session_scratch`, `ttl_ms`, `half_life_ms`)
//! - Layered mount metadata & non-mutating parent override reports
//! - Token-budgeted recall requests, ranked packs, 1-hop relationship edges, and warnings
//! - Upward promotion reports

use std::collections::BTreeMap;
use std::fmt;

use crate::engine::CommitError;
use crate::hash::ContentHash;
use crate::json::Json;

/// Derive a deterministic 16-hex cryptographic `store_id` (`wdb_<hex>`) from a DB's 128-bit
/// Prolly `hash_seed` (`[u64; 2]`).
pub fn store_id_from_seed(seed: [u64; 2]) -> String {
    let mut bytes = [0u8; 16];
    bytes[0..8].copy_from_slice(&seed[0].to_le_bytes());
    bytes[8..16].copy_from_slice(&seed[1].to_le_bytes());
    let hex = ContentHash::of(&bytes).to_hex();
    format!("wdb_{}", &hex[..16])
}
use crate::model::{
    ClaimState, ClauseAnchor, Clearance, CommitLane, Confidentiality, EvidenceGrounding,
    MemoryTier, MountAccess, Polarity, Provenance, RecheckPending, ScopeKind, TriState,
    ValidWindow, Value,
};

#[derive(Clone, Debug)]
pub enum MemoryError {
    ReadOnlyMount {
        mount_id: String,
        scope: ScopeKind,
        action: String,
    },
    NotFound(String),
    NotVerifiedForPromotion {
        claim_id: String,
        state: ClaimState,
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
            MemoryError::NotVerifiedForPromotion { claim_id, state } => write!(
                f,
                "PROMOTION_DENIED: claim '{}' has epistemic state '{}' (only 'verified' claims may be promoted upward)",
                claim_id,
                state.as_str()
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

/// Optional native Memory-State metadata attached when committing an assertion.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MemoryMeta {
    pub claim_state: Option<ClaimState>,
    pub scope: Option<String>,
    pub tier: Option<MemoryTier>,
    pub ttl_ms: Option<u64>,
    pub half_life_ms: Option<u64>,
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
    pub claim_state: Option<ClaimState>,
    pub source_ids: Vec<String>,
    pub quote: Option<String>,
    pub derived_from: Vec<String>,
    pub lane: CommitLane,
    pub ttl_ms: Option<u64>,
    pub half_life_ms: Option<u64>,
    pub confidentiality: Confidentiality,
    pub properties: BTreeMap<String, Value>,
}

impl MemoryClaimInput {
    /// Grounded verified claim backed by a canonical `SourceRef` and verbatim `quote`.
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
            claim_state: Some(ClaimState::Verified),
            source_ids: vec![source_id.into()],
            quote: Some(quote.into()),
            derived_from: Vec::new(),
            lane: CommitLane::Lane1Autonomous,
            ttl_ms: None,
            half_life_ms: None,
            confidentiality: Confidentiality::public(),
            properties: BTreeMap::new(),
        }
    }

    /// High-priority pinned rule (never decays; prioritized in token-budgeted recall).
    pub fn pinned_rule(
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
            claim_state: Some(ClaimState::Verified),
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
            confidentiality: Confidentiality::public(),
            properties: BTreeMap::new(),
        }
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
            claim_state: Some(ClaimState::Inferred),
            source_ids: Vec::new(),
            quote: None,
            derived_from: Vec::new(),
            lane: CommitLane::Lane0Axiomatic,
            ttl_ms,
            half_life_ms,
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

    pub fn with_state(mut self, state: ClaimState) -> Self {
        self.claim_state = Some(state);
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

    pub fn into_proposal_and_meta(self) -> (crate::engine::ProposalInput, MemoryMeta) {
        let grounding = match (&self.quote, self.lane) {
            (Some(q), _) if !q.trim().is_empty() => EvidenceGrounding::FullQuote {
                quote: q.clone(),
                source_line: format!("Source: {:?}", self.source_ids),
            },
            (_, CommitLane::Lane0Axiomatic) => EvidenceGrounding::Axiomatic {
                event_ref: format!(
                    "memory:{}",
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
            claim_state: self.claim_state,
            scope: self.scope,
            tier: Some(self.tier),
            ttl_ms: self.ttl_ms,
            half_life_ms: self.half_life_ms,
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
    pub claim_state: ClaimState,
    pub claim: String,
}

impl OverriddenClaimRef {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("claim", Json::str(&self.claim)),
            ("claim_id", Json::str(&self.claim_id)),
            ("claim_state", self.claim_state.to_json()),
            ("mount_id", Json::str(&self.mount_id)),
            ("owning_db", Json::str(&self.owning_db)),
            ("scope", self.scope.to_json()),
        ])
    }
}

/// First-class claim entry returned by token-budgeted `recall`.
#[derive(Clone, Debug)]
pub struct RecalledClaim {
    pub id: String,
    pub entity: String,
    pub attribute: String,
    pub value: Value,
    pub claim: String,
    pub claim_state: ClaimState,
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
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("attribute", Json::str(&self.attribute)),
            ("claim", Json::str(&self.claim)),
            ("claim_state", self.claim_state.to_json()),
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
            (
                "source_ids",
                Json::Array(self.source_ids.iter().map(Json::str).collect()),
            ),
            ("tier", self.tier.to_json()),
            ("tokens", Json::Int(self.tokens as i64)),
            (
                "ttl_ms",
                self.ttl_ms
                    .map(|v| Json::Int(v as i64))
                    .unwrap_or(Json::Null),
            ),
            ("value", self.value.to_json()),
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

/// High-level token-budgeted recall query parameters.
#[derive(Clone, Debug)]
pub struct RecallRequest {
    pub query: String,
    pub hop_depth: usize,
    pub token_budget: usize,
    pub include_shadowed: bool,
    pub as_of_ms: Option<u64>,
    pub filter_scopes: Vec<ScopeKind>,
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

    pub fn with_clearance(mut self, clearance: Clearance) -> Self {
        self.clearance = clearance;
        self
    }
}

/// Complete token-budgeted recall pack returned by Rust, SQL, CLI, MCP, and TypeScript SDK.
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
    pub edges: Vec<RecalledEdge>,
    pub warnings: Vec<RecalledWarning>,
    pub packed_context: String,
}

impl RecallResult {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            (
                "claims",
                Json::Array(self.claims.iter().map(|c| c.to_json()).collect()),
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
    pub claim_state: ClaimState,
    pub clause_hash: Option<String>,
    pub last_verified_ms: u64,
}

impl PromoteReport {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("claim_state", self.claim_state.to_json()),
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
