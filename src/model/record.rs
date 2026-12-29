//! Canonical database records stored inside the unified Prolly Tree.

use std::collections::BTreeMap;

use crate::hash::ContentHash;
use crate::json::Json;
use crate::model::lattice::Confidentiality;
use crate::model::types::{
    AgreementState, Clock4, CommitLane, ConflictClass, EpistemicState, EvidenceGrounding,
    EvidenceLevel, EvidenceType, FreshnessState, LifecycleState, MemoryTier, MergePolicy, Polarity,
    Provenance, SourceTrust, SourceType, Status, TriState, Value, Verdict,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClauseAnchor {
    pub source_id: String,
    pub clause_text: String,
    pub clause_hash: ContentHash,
}

impl ClauseAnchor {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("clause_hash", Json::str(self.clause_hash.to_hex())),
            ("clause_text", Json::str(&self.clause_text)),
            ("source_id", Json::str(&self.source_id)),
        ])
    }

    pub fn from_json(j: &Json) -> Result<Self, String> {
        Ok(Self {
            source_id: req_str(j, "source_id")?,
            clause_text: req_str(j, "clause_text")?,
            clause_hash: ContentHash::from_hex(&req_str(j, "clause_hash")?)?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecheckPending {
    pub old_source_id: String,
    pub new_source_id: String,
    pub old_clause: String,
    pub new_clause: String,
    pub minimal_diff: String,
    pub reason: String,
}

impl RecheckPending {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("minimal_diff", Json::str(&self.minimal_diff)),
            ("new_clause", Json::str(&self.new_clause)),
            ("new_source_id", Json::str(&self.new_source_id)),
            ("old_clause", Json::str(&self.old_clause)),
            ("old_source_id", Json::str(&self.old_source_id)),
            ("reason", Json::str(&self.reason)),
        ])
    }

    pub fn from_json(j: &Json) -> Result<Self, String> {
        Ok(Self {
            old_source_id: req_str(j, "old_source_id")?,
            new_source_id: req_str(j, "new_source_id")?,
            old_clause: req_str(j, "old_clause")?,
            new_clause: req_str(j, "new_clause")?,
            minimal_diff: req_str(j, "minimal_diff")?,
            reason: req_str(j, "reason")?,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecheckVerdict {
    StillBacked,
    Refuted,
    Disputed,
}

impl RecheckVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            RecheckVerdict::StillBacked => "still_backed",
            RecheckVerdict::Refuted => "refuted",
            RecheckVerdict::Disputed => "disputed",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "still_backed" => Ok(RecheckVerdict::StillBacked),
            "refuted" => Ok(RecheckVerdict::Refuted),
            "disputed" => Ok(RecheckVerdict::Disputed),
            other => Err(format!(
                "invalid recheck verdict '{}': expected still_backed, refuted, or disputed",
                other
            )),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Assertion {
    pub id: String,
    pub entity: String,
    pub attribute: String,
    pub value: Value,
    pub polarity: Polarity,
    pub claim: String,
    pub particulars: Option<String>,
    pub kind: String,
    pub status: Status,
    pub hedged: TriState,
    pub provenance: Provenance,
    pub grounding: EvidenceGrounding,
    pub source_ids: Vec<String>,
    pub source_timestamp: Option<String>,
    pub feature_version: Option<String>,
    pub clocks: Clock4,
    pub properties: BTreeMap<String, Value>,
    pub key_spec: Option<String>,
    pub replaces: Vec<String>,
    pub replaced_by: Vec<String>,
    pub conflicts_with: Vec<String>,
    pub related_to: Vec<String>,
    /// Causal read-set lineage (upstream assertions this assertion was derived from).
    pub derived_from: Vec<String>,
    /// Automatically populated by Causal Truth Maintenance when an upstream premise flips.
    pub premise_tainted: Option<String>,
    /// Optional governing sentence/clause hash captured around the quote at commit time.
    pub clause_anchor: Option<ClauseAnchor>,
    /// Populated when a source update preserves the verbatim quote substring but alters its
    /// governing sentence/clause context (never silently treated as `still_backed`).
    pub needs_recheck: Option<RecheckPending>,
    /// Audit note recording how a `needs_recheck` flag was resolved via `RESOLVE RECHECK`.
    pub recheck_resolution: Option<String>,
    /// Native Memory-State Engine (Axis 1): `inferred | verified | declared`.
    pub evidence_level: Option<EvidenceLevel>,
    /// Native Memory-State Engine (Axis 2): `current | stale | expired`.
    pub freshness: Option<FreshnessState>,
    /// Native Memory-State Engine (Axis 3): `uncontested | disputed | resolved`.
    pub agreement: Option<AgreementState>,
    /// Native Memory-State Engine (Axis 4): `active | superseded | archived`.
    pub lifecycle: Option<LifecycleState>,
    /// Native Memory-State Engine: explicit invalidation class (`direct | derived | structural | empirical | declared`).
    pub evidence_type: Option<EvidenceType>,
    /// Source trust classification (`repo_code | human_declared | external_untrusted`) for prompt-injection defense.
    pub source_trust: Option<SourceTrust>,
    /// Native Memory-State Engine: watched file/directory globs (used by `structural` and `empirical` claims).
    pub watch_globs: Vec<String>,
    /// Read-only Git branch tag (e.g. `main`, `feature/auth`) for branch-aware conflict classification.
    pub git_branch: Option<String>,
    /// Read-only runtime/environment tag (e.g. `prod`, `staging`, `dev`, `ci`).
    pub env: Option<String>,
    /// Native Memory-State Engine: owning scope identifier (e.g. `global`, `project:artery`, `session:run-1`).
    pub memory_scope: Option<String>,
    /// Native Memory-State Engine: retention/ranking tier (`pinned`, `durable`, `session_scratch`).
    pub memory_tier: Option<MemoryTier>,
    /// Native Memory-State Engine: epoch-ms timestamp when this claim was last verified against its source.
    pub last_verified_ms: Option<u64>,
    /// Native Memory-State Engine: optional TTL in milliseconds after which non-declared claims expire.
    pub ttl_ms: Option<u64>,
    /// Native Memory-State Engine: optional exponential ranking half-life in milliseconds.
    pub half_life_ms: Option<u64>,
    /// Optional lightweight free-form topic slug (e.g. `auth`, `locking`, `build-quirks`, or `unsorted`).
    pub topic: Option<String>,
    pub confidentiality: Confidentiality,
    pub author: String,
    pub lane: CommitLane,
    pub approval_id: Option<String>,
    pub reject_reason: Option<String>,
    pub merged_into: Option<String>,
}

impl Assertion {
    pub fn to_json(&self) -> Json {
        let mut props = BTreeMap::new();
        for (k, v) in &self.properties {
            props.insert(k.clone(), v.to_json());
        }
        let mut fields = vec![
            (
                "approval_id",
                self.approval_id
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
            ("attribute", Json::str(&self.attribute)),
            ("author", Json::str(&self.author)),
            ("claim", Json::str(&self.claim)),
            ("clocks", self.clocks.to_json()),
            ("confidentiality", self.confidentiality.to_json()),
            (
                "conflicts_with",
                Json::Array(self.conflicts_with.iter().map(Json::str).collect()),
            ),
            (
                "derived_from",
                Json::Array(self.derived_from.iter().map(Json::str).collect()),
            ),
            ("entity", Json::str(&self.entity)),
            (
                "feature_version",
                self.feature_version
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
            ("grounding", self.grounding.to_json()),
            ("hedged", self.hedged.to_json()),
            ("id", Json::str(&self.id)),
            (
                "key_spec",
                self.key_spec
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
            ("kind", Json::str(&self.kind)),
            ("lane", Json::str(self.lane.as_str())),
            (
                "merged_into",
                self.merged_into
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
            (
                "particulars",
                self.particulars
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
            ("polarity", Json::str(self.polarity.as_str())),
            (
                "premise_tainted",
                self.premise_tainted
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
            ("properties", Json::Object(props)),
            ("provenance", Json::str(self.provenance.as_str())),
            (
                "reject_reason",
                self.reject_reason
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
            (
                "related_to",
                Json::Array(self.related_to.iter().map(Json::str).collect()),
            ),
            (
                "replaced_by",
                Json::Array(self.replaced_by.iter().map(Json::str).collect()),
            ),
            (
                "replaces",
                Json::Array(self.replaces.iter().map(Json::str).collect()),
            ),
            (
                "source_ids",
                Json::Array(self.source_ids.iter().map(Json::str).collect()),
            ),
            (
                "source_timestamp",
                self.source_timestamp
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
            ("status", Json::str(self.status.as_str())),
            ("value", self.value.to_json()),
        ];
        // Backward-compatible optional fields: omitted when None so existing snapshots keep exact bytes!
        if let Some(ref ca) = self.clause_anchor {
            fields.push(("clause_anchor", ca.to_json()));
        }
        if let Some(ref nr) = self.needs_recheck {
            fields.push(("needs_recheck", nr.to_json()));
        }
        if let Some(ref rr) = self.recheck_resolution {
            fields.push(("recheck_resolution", Json::str(rr)));
        }
        if let Some(ev) = self.evidence_level {
            fields.push(("evidence_level", ev.to_json()));
        }
        if let Some(fr) = self.freshness {
            fields.push(("freshness", fr.to_json()));
        }
        if let Some(ag) = self.agreement {
            fields.push(("agreement", ag.to_json()));
        }
        if let Some(lc) = self.lifecycle {
            fields.push(("lifecycle", lc.to_json()));
        }
        if let Some(et) = self.evidence_type {
            fields.push(("evidence_type", et.to_json()));
        }
        if let Some(st) = self.source_trust {
            fields.push(("source_trust", st.to_json()));
        }
        if !self.watch_globs.is_empty() {
            fields.push((
                "watch_globs",
                Json::Array(self.watch_globs.iter().map(Json::str).collect()),
            ));
        }
        if let Some(ref gb) = self.git_branch {
            fields.push(("git_branch", Json::str(gb)));
        }
        if let Some(ref env) = self.env {
            fields.push(("env", Json::str(env)));
        }
        if let Some(ref ms) = self.memory_scope {
            fields.push(("memory_scope", Json::str(ms)));
        }
        if let Some(mt) = self.memory_tier {
            fields.push(("memory_tier", mt.to_json()));
        }
        if let Some(lv) = self.last_verified_ms {
            fields.push(("last_verified_ms", Json::Int(lv as i64)));
        }
        if let Some(ttl) = self.ttl_ms {
            fields.push(("ttl_ms", Json::Int(ttl as i64)));
        }
        if let Some(hl) = self.half_life_ms {
            fields.push(("half_life_ms", Json::Int(hl as i64)));
        }
        if let Some(ref topic) = self.topic {
            fields.push(("topic", Json::str(topic)));
        }
        Json::obj(fields)
    }

    pub fn from_json(j: &Json) -> Result<Self, String> {
        let mut properties = BTreeMap::new();
        if let Some(obj) = j.get("properties").and_then(|v| v.as_object()) {
            for (k, v) in obj {
                properties.insert(k.clone(), Value::from_json(v)?);
            }
        }
        // Backward compatibility with legacy flat `claim_state` JSON from earlier snapshots.
        let legacy_cs = j.get("claim_state").and_then(|v| v.as_str());
        let mut evidence_level = j
            .get("evidence_level")
            .and_then(|v| v.as_str())
            .map(EvidenceLevel::parse)
            .transpose()?;
        let mut freshness = j
            .get("freshness")
            .and_then(|v| v.as_str())
            .map(FreshnessState::parse)
            .transpose()?;
        let mut agreement = j
            .get("agreement")
            .and_then(|v| v.as_str())
            .map(AgreementState::parse)
            .transpose()?;
        let mut lifecycle = j
            .get("lifecycle")
            .and_then(|v| v.as_str())
            .map(LifecycleState::parse)
            .transpose()?;
        if let Some(lcs) = legacy_cs {
            match lcs {
                "verified" => {
                    evidence_level.get_or_insert(EvidenceLevel::Verified);
                }
                "inferred" => {
                    evidence_level.get_or_insert(EvidenceLevel::Inferred);
                }
                "stale" => {
                    freshness.get_or_insert(FreshnessState::Stale);
                }
                "disputed" => {
                    agreement.get_or_insert(AgreementState::Disputed);
                }
                "superseded" => {
                    lifecycle.get_or_insert(LifecycleState::Superseded);
                }
                _ => {}
            }
        }
        Ok(Self {
            id: req_str(j, "id")?,
            entity: req_str(j, "entity")?,
            attribute: req_str(j, "attribute")?,
            value: Value::from_json(j.get("value").unwrap_or(&Json::Null))?,
            polarity: Polarity::parse(j.get("polarity").and_then(|v| v.as_str()).unwrap_or("positive"))?,
            claim: j.get("claim").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            particulars: opt_str(j, "particulars"),
            kind: j.get("kind").and_then(|v| v.as_str()).unwrap_or("fact").to_string(),
            status: Status::parse(req_str(j, "status")?.as_str())?,
            hedged: j
                .get("hedged")
                .map(TriState::from_json)
                .transpose()?
                .unwrap_or(TriState::Unattested),
            provenance: Provenance::parse(
                j.get("provenance")
                    .and_then(|v| v.as_str())
                    .unwrap_or("recorded"),
            )?,
            grounding: j
                .get("grounding")
                .map(EvidenceGrounding::from_json)
                .transpose()?
                .unwrap_or(EvidenceGrounding::NoQuoteYet),
            source_ids: str_vec(j, "source_ids"),
            source_timestamp: opt_str(j, "source_timestamp"),
            feature_version: opt_str(j, "feature_version"),
            clocks: j.get("clocks").map(Clock4::from_json).unwrap_or_default(),
            properties,
            key_spec: opt_str(j, "key_spec"),
            replaces: str_vec(j, "replaces"),
            replaced_by: str_vec(j, "replaced_by"),
            conflicts_with: str_vec(j, "conflicts_with"),
            related_to: str_vec(j, "related_to"),
            derived_from: str_vec(j, "derived_from"),
            premise_tainted: opt_str(j, "premise_tainted"),
            clause_anchor: j
                .get("clause_anchor")
                .filter(|v| !matches!(v, Json::Null))
                .map(ClauseAnchor::from_json)
                .transpose()?,
            needs_recheck: j
                .get("needs_recheck")
                .filter(|v| !matches!(v, Json::Null))
                .map(RecheckPending::from_json)
                .transpose()?,
            recheck_resolution: opt_str(j, "recheck_resolution"),
            evidence_level,
            freshness,
            agreement,
            lifecycle,
            evidence_type: j
                .get("evidence_type")
                .and_then(|v| v.as_str())
                .map(EvidenceType::parse)
                .transpose()?,
            source_trust: j
                .get("source_trust")
                .and_then(|v| v.as_str())
                .map(SourceTrust::parse)
                .transpose()?,
            watch_globs: str_vec(j, "watch_globs"),
            git_branch: opt_str(j, "git_branch"),
            env: opt_str(j, "env"),
            memory_scope: opt_str(j, "memory_scope"),
            memory_tier: j
                .get("memory_tier")
                .and_then(|v| v.as_str())
                .map(MemoryTier::parse)
                .transpose()?,
            last_verified_ms: j
                .get("last_verified_ms")
                .and_then(|v| v.as_i64())
                .filter(|&n| n >= 0)
                .map(|n| n as u64),
            ttl_ms: j
                .get("ttl_ms")
                .and_then(|v| v.as_i64())
                .filter(|&n| n >= 0)
                .map(|n| n as u64),
            half_life_ms: j
                .get("half_life_ms")
                .and_then(|v| v.as_i64())
                .filter(|&n| n >= 0)
                .map(|n| n as u64),
            topic: opt_str(j, "topic"),
            confidentiality: j
                .get("confidentiality")
                .map(Confidentiality::from_json)
                .transpose()?
                .unwrap_or_else(Confidentiality::public),
            author: j.get("author").and_then(|v| v.as_str()).unwrap_or("system").to_string(),
            lane: CommitLane::parse(
                j.get("lane")
                    .and_then(|v| v.as_str())
                    .unwrap_or("lane1_autonomous"),
            )?,
            approval_id: opt_str(j, "approval_id"),
            reject_reason: opt_str(j, "reject_reason"),
            merged_into: opt_str(j, "merged_into"),
        })
    }

    pub fn proposition_tuple_key(&self) -> String {
        format!(
            "{}\0{}\0{}\0{}",
            self.entity,
            self.attribute,
            self.polarity.as_str(),
            self.value.canonical_key()
        )
    }

    /// Logical claim key `(entity, attribute)` used for cross-scope priority overrides.
    pub fn logical_claim_key(&self) -> (String, String) {
        (
            self.entity.to_ascii_lowercase(),
            self.attribute.to_ascii_lowercase(),
        )
    }

    /// Effective free-form topic slug (defaults quietly to `"unsorted"` when omitted).
    pub fn effective_topic(&self) -> &str {
        self.topic
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("unsorted")
    }

    /// Effective evidence grounding class (`direct | derived | structural | empirical | declared`).
    pub fn effective_evidence_type(&self) -> EvidenceType {
        if let Some(et) = self.evidence_type {
            return et;
        }
        if self.evidence_level == Some(EvidenceLevel::Declared) {
            return EvidenceType::Declared;
        }
        if !self.watch_globs.is_empty() {
            if self
                .source_ids
                .iter()
                .any(|s| s.starts_with("run:") || s.starts_with("eval:"))
            {
                return EvidenceType::Empirical;
            }
            return EvidenceType::Structural;
        }
        if self
            .source_ids
            .iter()
            .any(|s| s.starts_with("run:") || s.starts_with("eval:"))
        {
            return EvidenceType::Empirical;
        }
        if !self.derived_from.is_empty() && self.grounding.quote_text().is_none() {
            return EvidenceType::Derived;
        }
        if self.grounding.quote_text().is_some() || !self.source_ids.is_empty() {
            return EvidenceType::Direct;
        }
        if self.lane == CommitLane::Lane0Axiomatic && self.memory_tier == Some(MemoryTier::Pinned) {
            return EvidenceType::Declared;
        }
        EvidenceType::Direct
    }

    /// Effective source trust tier (`repo_code`, `human_declared`, or `external_untrusted`).
    pub fn effective_source_trust(&self) -> SourceTrust {
        if let Some(st) = self.source_trust {
            return st;
        }
        if self.source_ids.iter().any(|sid| {
            SourceTrust::infer_from_ref(sid, "") == SourceTrust::ExternalUntrusted
        }) {
            return SourceTrust::ExternalUntrusted;
        }
        if self.effective_evidence_type() == EvidenceType::Declared
            || self.evidence_level == Some(EvidenceLevel::Declared)
        {
            return SourceTrust::HumanDeclared;
        }
        SourceTrust::RepoCode
    }

    /// True if this claim has an explicit `ttl_ms` that has elapsed at `now_ms`.
    /// Declared human invariants (`EvidenceType::Declared` / `EvidenceLevel::Declared`) NEVER expire!
    pub fn is_ttl_expired(&self, now_ms: u64) -> bool {
        if self.effective_evidence_type() == EvidenceType::Declared
            || self.evidence_level == Some(EvidenceLevel::Declared)
        {
            return false;
        }
        let Some(ttl) = self.ttl_ms else {
            return false;
        };
        let anchor = self.last_verified_ms.unwrap_or(self.clocks.tx_time_ms);
        now_ms.saturating_sub(anchor) > ttl
    }

    /// First-class 4-axis orthogonal epistemic state machine at `now_ms`.
    /// Every axis evaluates independently so a claim can simultaneously be
    /// `verified` + `stale` + `disputed` + `active` without losing signal!
    pub fn effective_epistemic_state(&self, now_ms: u64) -> EpistemicState {
        let ev_type = self.effective_evidence_type();

        // Axis 1: evidence (`inferred | verified | declared`)
        let evidence = if let Some(ev) = self.evidence_level {
            ev
        } else if ev_type == EvidenceType::Declared {
            EvidenceLevel::Declared
        } else if self.status == Status::Proposed
            || (!self.derived_from.is_empty() && self.grounding.quote_text().is_none())
            || matches!(self.grounding, EvidenceGrounding::NoQuoteYet)
        {
            EvidenceLevel::Inferred
        } else {
            EvidenceLevel::Verified
        };

        // Axis 2: freshness (`current | stale | expired`)
        // Declared human invariants remain `current` unless explicitly archived/superseded.
        let freshness = if ev_type == EvidenceType::Declared || evidence == EvidenceLevel::Declared
        {
            FreshnessState::Current
        } else if self.is_ttl_expired(now_ms) || self.freshness == Some(FreshnessState::Expired) {
            FreshnessState::Expired
        } else if self.needs_recheck.is_some()
            || self.freshness == Some(FreshnessState::Stale)
            || (self.premise_tainted.is_some()
                && !self
                    .premise_tainted
                    .as_deref()
                    .unwrap_or("")
                    .starts_with("disputed on recheck"))
        {
            FreshnessState::Stale
        } else {
            FreshnessState::Current
        };

        // Axis 3: agreement (`uncontested | disputed | resolved`)
        let agreement = if !self.conflicts_with.is_empty()
            || self.agreement == Some(AgreementState::Disputed)
        {
            AgreementState::Disputed
        } else if let Some(ag) = self.agreement {
            ag
        } else if self.recheck_resolution.is_some() {
            AgreementState::Resolved
        } else {
            AgreementState::Uncontested
        };

        // Axis 4: lifecycle (`active | superseded | archived`)
        // Status::Replaced / non-empty replaced_by always dominates `Active` unless already `Archived`.
        let lifecycle = if self.lifecycle == Some(LifecycleState::Archived) {
            LifecycleState::Archived
        } else if self.status == Status::Replaced || !self.replaced_by.is_empty() {
            LifecycleState::Superseded
        } else if let Some(lc) = self.lifecycle {
            lc
        } else if self.status == Status::Rejected {
            // Refuted on recheck -> superseded; explicit deletion -> archived.
            if self
                .recheck_resolution
                .as_deref()
                .map(|r| r.starts_with("refuted"))
                .unwrap_or(false)
            {
                LifecycleState::Superseded
            } else {
                LifecycleState::Archived
            }
        } else {
            LifecycleState::Active
        };

        EpistemicState {
            evidence,
            freshness,
            agreement,
            lifecycle,
        }
    }

    /// Effective retention tier (`Pinned`, `Durable`, or `SessionScratch`).
    pub fn effective_tier(&self) -> MemoryTier {
        if let Some(tier) = self.memory_tier {
            return tier;
        }
        if self.effective_evidence_type() == EvidenceType::Declared
            || self.evidence_level == Some(EvidenceLevel::Declared)
        {
            return MemoryTier::Pinned;
        }
        if let Some(ref scope) = self.memory_scope {
            if scope.to_ascii_lowercase().starts_with("session") {
                return MemoryTier::SessionScratch;
            }
        }
        MemoryTier::Durable
    }

    /// Effective last-verified timestamp in epoch-ms.
    pub fn effective_last_verified_ms(&self) -> Option<u64> {
        if let Some(ts) = self.last_verified_ms {
            return Some(ts);
        }
        if self.status == Status::InEffect
            && (self.grounding.quote_text().is_some() || self.lane == CommitLane::Lane0Axiomatic)
        {
            return Some(self.clocks.tx_time_ms);
        }
        None
    }

    /// Deterministic exponential ranking decay factor in `(0.0, 1.0]` at `now_ms`.
    /// - `Pinned` rules and `Declared` invariants NEVER decay (`1.0`).
    /// - `SessionScratch` decays with `half_life_ms` (default 6h = `21_600_000 ms`).
    /// - `Durable` decays only when an explicit `half_life_ms` is configured.
    /// - Expired TTL claims drop to `0.15`.
    pub fn decay_factor(&self, now_ms: u64) -> f64 {
        const DEFAULT_SESSION_HALF_LIFE_MS: f64 = 6.0 * 3600.0 * 1000.0;
        if self.effective_evidence_type() == EvidenceType::Declared
            || self.evidence_level == Some(EvidenceLevel::Declared)
        {
            return 1.0;
        }
        let tier = self.effective_tier();
        if tier == MemoryTier::Pinned {
            return 1.0;
        }
        if self.is_ttl_expired(now_ms) {
            return 0.15;
        }
        let hl = match (tier, self.half_life_ms) {
            (_, Some(h)) if h > 0 => Some(h as f64),
            (MemoryTier::SessionScratch, None) => Some(DEFAULT_SESSION_HALF_LIFE_MS),
            _ => None,
        };
        let Some(half_life) = hl else {
            return 1.0;
        };
        let anchor = self.last_verified_ms.unwrap_or(self.clocks.tx_time_ms);
        let age_ms = now_ms.saturating_sub(anchor) as f64;
        if age_ms <= 0.0 {
            return 1.0;
        }
        0.5_f64.powf(age_ms / half_life).clamp(0.05, 1.0)
    }
}

/// 4-way conflict classification between two assertions on the same logical subject:
/// - `HistoricalDiff`: explicit replacement/supersession OR disjoint validity windows
/// - `BranchDiff`: distinct non-empty `git_branch` tags (e.g. `feature/auth` vs `main`)
/// - `EnvDiff`: distinct non-empty `env` tags (e.g. `staging` vs `prod`)
/// - `Contradiction`: true epistemic conflict in overlapping branch, env, and time context
pub fn classify_conflict(a: &Assertion, b: &Assertion) -> ConflictClass {
    // 1. Historical difference (supersession chain or disjoint validity windows)
    if a.replaces.contains(&b.id)
        || b.replaces.contains(&a.id)
        || a.replaced_by.contains(&b.id)
        || b.replaced_by.contains(&a.id)
        || a.status == Status::Replaced
        || b.status == Status::Replaced
        || valid_windows_disjoint(&a.clocks.valid_window, &b.clocks.valid_window)
    {
        return ConflictClass::HistoricalDiff;
    }

    // 2. Branch difference (`feature/auth` vs `main` -> never a fake dispute!)
    if let (Some(ba), Some(bb)) = (
        a.git_branch.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        b.git_branch.as_deref().map(str::trim).filter(|s| !s.is_empty()),
    ) {
        if ba != bb {
            return ConflictClass::BranchDiff;
        }
    }

    // 3. Environment difference (`staging` vs `prod` -> never a fake dispute!)
    if let (Some(ea), Some(eb)) = (
        a.env.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        b.env.as_deref().map(str::trim).filter(|s| !s.is_empty()),
    ) {
        if !ea.eq_ignore_ascii_case(eb) {
            return ConflictClass::EnvDiff;
        }
    }

    ConflictClass::Contradiction
}

fn valid_windows_disjoint(
    a: &crate::model::types::ValidWindow,
    b: &crate::model::types::ValidWindow,
) -> bool {
    if let (Some(a_to), Some(b_from)) = (a.end.as_deref(), b.start.as_deref()) {
        if a_to < b_from {
            return true;
        }
    }
    if let (Some(b_to), Some(a_from)) = (b.end.as_deref(), a.start.as_deref()) {
        if b_to < a_from {
            return true;
        }
    }
    false
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceArtifact {
    pub id: String,
    pub name: String,
    pub url: String,
    pub source_type: SourceType,
    pub creator: Option<String>,
    pub source_date: Option<String>,
    pub content_hash: ContentHash,
    pub confidentiality: Confidentiality,
    pub notes: Option<String>,
    pub source_trust: Option<SourceTrust>,
}

impl SourceArtifact {
    pub fn effective_source_trust(&self) -> SourceTrust {
        self.source_trust
            .unwrap_or_else(|| SourceTrust::infer_from_ref(&self.id, &self.url))
    }

    pub fn to_json(&self) -> Json {
        let mut fields = vec![
            ("confidentiality", self.confidentiality.to_json()),
            ("content_hash", Json::str(self.content_hash.to_hex())),
            (
                "creator",
                self.creator.as_deref().map(Json::str).unwrap_or(Json::Null),
            ),
            ("id", Json::str(&self.id)),
            ("name", Json::str(&self.name)),
            (
                "notes",
                self.notes.as_deref().map(Json::str).unwrap_or(Json::Null),
            ),
            (
                "source_date",
                self.source_date
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
            ("source_type", Json::str(self.source_type.as_str())),
            ("url", Json::str(&self.url)),
        ];
        if let Some(st) = self.source_trust {
            fields.push(("source_trust", st.to_json()));
        }
        Json::obj(fields)
    }

    pub fn from_json(j: &Json) -> Result<Self, String> {
        let content_hash = ContentHash::from_hex(
            j.get("content_hash")
                .and_then(|v| v.as_str())
                .unwrap_or(&ContentHash::ZERO.to_hex()),
        )?;
        Ok(Self {
            id: req_str(j, "id")?,
            name: req_str(j, "name")?,
            url: j.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            source_type: SourceType::parse(
                j.get("source_type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("official_doc"),
            )?,
            creator: opt_str(j, "creator"),
            source_date: opt_str(j, "source_date"),
            content_hash,
            confidentiality: j
                .get("confidentiality")
                .map(Confidentiality::from_json)
                .transpose()?
                .unwrap_or_else(Confidentiality::public),
            notes: opt_str(j, "notes"),
            source_trust: j
                .get("source_trust")
                .and_then(|v| v.as_str())
                .map(SourceTrust::parse)
                .transpose()?,
        })
    }
}

/// Explicit, scoped, NON-TRANSITIVE precedence rule (never a trust float).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrecedenceRule {
    pub id: String,
    pub winner_source_id: String,
    pub loser_source_id: String,
    /// Strict scope: must match entity and/or attribute, or explicit `whole_database = true`.
    pub scope_entity: Option<String>,
    pub scope_attr: Option<String>,
    pub whole_database: bool,
    pub status: Status,
    pub hedged: TriState,
    pub source_ids: Vec<String>,
    pub rationale: String,
}

impl PrecedenceRule {
    pub fn applies_to(&self, entity: &str, attr: &str) -> bool {
        if self.status != Status::InEffect || self.hedged.is_true() {
            return false;
        }
        if self.whole_database {
            return true;
        }
        if self.scope_entity.is_none() && self.scope_attr.is_none() {
            // Canonbase rule: an unscoped precedence row settles nothing!
            return false;
        }
        if let Some(ref se) = self.scope_entity {
            if se != entity {
                return false;
            }
        }
        if let Some(ref sa) = self.scope_attr {
            if sa != attr {
                return false;
            }
        }
        true
    }

    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("hedged", self.hedged.to_json()),
            ("id", Json::str(&self.id)),
            ("loser_source_id", Json::str(&self.loser_source_id)),
            ("rationale", Json::str(&self.rationale)),
            (
                "scope_attr",
                self.scope_attr
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
            (
                "scope_entity",
                self.scope_entity
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
            (
                "source_ids",
                Json::Array(self.source_ids.iter().map(Json::str).collect()),
            ),
            ("status", Json::str(self.status.as_str())),
            ("whole_database", Json::Bool(self.whole_database)),
            ("winner_source_id", Json::str(&self.winner_source_id)),
        ])
    }

    pub fn from_json(j: &Json) -> Result<Self, String> {
        Ok(Self {
            id: req_str(j, "id")?,
            winner_source_id: req_str(j, "winner_source_id")?,
            loser_source_id: req_str(j, "loser_source_id")?,
            scope_entity: opt_str(j, "scope_entity"),
            scope_attr: opt_str(j, "scope_attr"),
            whole_database: j
                .get("whole_database")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            status: Status::parse(
                j.get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("in_effect"),
            )?,
            hedged: j
                .get("hedged")
                .map(TriState::from_json)
                .transpose()?
                .unwrap_or(TriState::Unattested),
            source_ids: str_vec(j, "source_ids"),
            rationale: j
                .get("rationale")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        })
    }
}

/// Scoped Closed-World Witness (`these are all for <key, scope>`).
/// Closes ONLY the named scope; never turns the whole database closed-world.
#[derive(Clone, Debug, PartialEq)]
pub struct CompletenessWitness {
    pub id: String,
    pub key_spec: String,
    pub scope_entity: Option<String>,
    pub scope_attr: Option<String>,
    pub scope_props: BTreeMap<String, Value>,
    pub status: Status,
    pub hedged: TriState,
    pub source_ids: Vec<String>,
    pub note: String,
}

impl CompletenessWitness {
    pub fn covers(
        &self,
        entity: Option<&str>,
        attr: Option<&str>,
        props: &BTreeMap<String, Value>,
    ) -> bool {
        if self.status != Status::InEffect || self.hedged.is_true() {
            return false;
        }
        // Must have an explicit scope (key_spec + at least one scope constraint).
        if self.key_spec.is_empty()
            || (self.scope_entity.is_none()
                && self.scope_attr.is_none()
                && self.scope_props.is_empty())
        {
            return false;
        }
        if let Some(ref se) = self.scope_entity {
            if entity != Some(se.as_str()) {
                return false;
            }
        }
        if let Some(ref sa) = self.scope_attr {
            if attr != Some(sa.as_str()) {
                return false;
            }
        }
        for (k, v) in &self.scope_props {
            match props.get(k) {
                Some(actual) if actual.equals_loose(v) => {}
                _ => return false,
            }
        }
        true
    }

    pub fn scope_display(&self) -> String {
        let mut parts = Vec::new();
        if let Some(ref e) = self.scope_entity {
            parts.push(format!("entity={}", e));
        }
        if let Some(ref a) = self.scope_attr {
            parts.push(format!("attr={}", a));
        }
        for (k, v) in &self.scope_props {
            parts.push(format!("{}={}", k, v));
        }
        format!("key:{} [{}]", self.key_spec, parts.join(", "))
    }

    pub fn to_json(&self) -> Json {
        let mut props = BTreeMap::new();
        for (k, v) in &self.scope_props {
            props.insert(k.clone(), v.to_json());
        }
        Json::obj(vec![
            ("hedged", self.hedged.to_json()),
            ("id", Json::str(&self.id)),
            ("key_spec", Json::str(&self.key_spec)),
            ("note", Json::str(&self.note)),
            (
                "scope_attr",
                self.scope_attr
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
            (
                "scope_entity",
                self.scope_entity
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
            ("scope_props", Json::Object(props)),
            (
                "source_ids",
                Json::Array(self.source_ids.iter().map(Json::str).collect()),
            ),
            ("status", Json::str(self.status.as_str())),
        ])
    }

    pub fn from_json(j: &Json) -> Result<Self, String> {
        let mut scope_props = BTreeMap::new();
        if let Some(obj) = j.get("scope_props").and_then(|v| v.as_object()) {
            for (k, v) in obj {
                scope_props.insert(k.clone(), Value::from_json(v)?);
            }
        }
        Ok(Self {
            id: req_str(j, "id")?,
            key_spec: req_str(j, "key_spec")?,
            scope_entity: opt_str(j, "scope_entity"),
            scope_attr: opt_str(j, "scope_attr"),
            scope_props,
            status: Status::parse(
                j.get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("in_effect"),
            )?,
            hedged: j
                .get("hedged")
                .map(TriState::from_json)
                .transpose()?
                .unwrap_or(TriState::Unattested),
            source_ids: str_vec(j, "source_ids"),
            note: j
                .get("note")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        })
    }
}

/// Functional key & policy schema for a class of facts or attributes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeySpec {
    pub name: String,
    /// Property names forming the functional key (e.g. ["entity", "attribute"] or ["place", "kind"]).
    pub key_fields: Vec<String>,
    pub merge_policy: MergePolicy,
    pub min_provenance: Provenance,
    pub recheck_days: Option<u32>,
    pub requires_owner_approval: bool,
}

impl KeySpec {
    pub fn validate(&self) -> Result<(), String> {
        if self.name.is_empty() {
            return Err("KeySpec name cannot be empty".to_string());
        }
        if self.key_fields.is_empty() {
            return Err("KeySpec must list at least one key field".to_string());
        }
        for f in &self.key_fields {
            if f.eq_ignore_ascii_case("subject")
                || f.eq_ignore_ascii_case("name")
                || f.eq_ignore_ascii_case("key")
                || f.eq_ignore_ascii_case("completeness")
            {
                return Err(format!(
                    "invalid key field '{}': subject/name/key/completeness cannot be used as functional keys",
                    f
                ));
            }
        }
        Ok(())
    }

    pub fn compute_tuple(&self, a: &Assertion) -> Option<String> {
        let mut parts = Vec::with_capacity(self.key_fields.len());
        for f in &self.key_fields {
            let val = match f.as_str() {
                "entity" => Some(a.entity.clone()),
                "attribute" => Some(a.attribute.clone()),
                "kind" => Some(a.kind.clone()),
                other => a.properties.get(other).map(|v| v.canonical_key()),
            };
            parts.push(val?);
        }
        Some(parts.join("\0"))
    }

    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            (
                "key_fields",
                Json::Array(self.key_fields.iter().map(Json::str).collect()),
            ),
            ("merge_policy", Json::str(self.merge_policy.as_str())),
            ("min_provenance", Json::str(self.min_provenance.as_str())),
            ("name", Json::str(&self.name)),
            (
                "recheck_days",
                self.recheck_days
                    .map(|d| Json::Int(d as i64))
                    .unwrap_or(Json::Null),
            ),
            (
                "requires_owner_approval",
                Json::Bool(self.requires_owner_approval),
            ),
        ])
    }

    pub fn from_json(j: &Json) -> Result<Self, String> {
        Ok(Self {
            name: req_str(j, "name")?,
            key_fields: str_vec(j, "key_fields"),
            merge_policy: MergePolicy::parse(
                j.get("merge_policy")
                    .and_then(|v| v.as_str())
                    .unwrap_or("materialize_dispute"),
            )?,
            min_provenance: Provenance::parse(
                j.get("min_provenance")
                    .and_then(|v| v.as_str())
                    .unwrap_or("reported"),
            )?,
            recheck_days: j
                .get("recheck_days")
                .and_then(|v| v.as_i64())
                .map(|n| n as u32),
            requires_owner_approval: j
                .get("requires_owner_approval")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ProcedureBranch {
    pub entity: String,
    pub attribute: String,
    pub expected: Value,
    pub is_otherwise: bool,
    pub next_step: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ProcedureStep {
    pub step_num: u32,
    pub actor: Option<String>,
    pub action: String,
    pub branches: Vec<ProcedureBranch>,
    /// `None` means `Next: end.` when `ends == true`, or missing next step when `ends == false`.
    pub next: Option<u32>,
    pub ends: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Procedure {
    pub id: String,
    pub name: String,
    pub steps: Vec<ProcedureStep>,
}

impl Procedure {
    pub fn to_json(&self) -> Json {
        let steps_j = self
            .steps
            .iter()
            .map(|s| {
                let branches_j = s
                    .branches
                    .iter()
                    .map(|b| {
                        Json::obj(vec![
                            ("attribute", Json::str(&b.attribute)),
                            ("entity", Json::str(&b.entity)),
                            ("expected", b.expected.to_json()),
                            ("is_otherwise", Json::Bool(b.is_otherwise)),
                            ("next_step", Json::Int(b.next_step as i64)),
                        ])
                    })
                    .collect();
                Json::obj(vec![
                    ("action", Json::str(&s.action)),
                    (
                        "actor",
                        s.actor.as_deref().map(Json::str).unwrap_or(Json::Null),
                    ),
                    ("branches", Json::Array(branches_j)),
                    ("ends", Json::Bool(s.ends)),
                    (
                        "next",
                        s.next.map(|n| Json::Int(n as i64)).unwrap_or(Json::Null),
                    ),
                    ("step_num", Json::Int(s.step_num as i64)),
                ])
            })
            .collect();
        Json::obj(vec![
            ("id", Json::str(&self.id)),
            ("name", Json::str(&self.name)),
            ("steps", Json::Array(steps_j)),
        ])
    }

    pub fn from_json(j: &Json) -> Result<Self, String> {
        let mut steps = Vec::new();
        if let Some(arr) = j.get("steps").and_then(|v| v.as_array()) {
            for item in arr {
                let mut branches = Vec::new();
                if let Some(barr) = item.get("branches").and_then(|v| v.as_array()) {
                    for b in barr {
                        branches.push(ProcedureBranch {
                            entity: b
                                .get("entity")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string(),
                            attribute: b
                                .get("attribute")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string(),
                            expected: Value::from_json(b.get("expected").unwrap_or(&Json::Null))?,
                            is_otherwise: b
                                .get("is_otherwise")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false),
                            next_step: b
                                .get("next_step")
                                .and_then(|v| v.as_i64())
                                .unwrap_or(0) as u32,
                        });
                    }
                }
                steps.push(ProcedureStep {
                    step_num: item
                        .get("step_num")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0) as u32,
                    actor: opt_str(item, "actor"),
                    action: item
                        .get("action")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    branches,
                    next: item
                        .get("next")
                        .and_then(|v| v.as_i64())
                        .map(|n| n as u32),
                    ends: item.get("ends").and_then(|v| v.as_bool()).unwrap_or(false),
                });
            }
        }
        Ok(Self {
            id: req_str(j, "id")?,
            name: req_str(j, "name")?,
            steps,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GapKind {
    Miss,
    Conflict,
    Duplicate,
    Stale,
}

impl GapKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            GapKind::Miss => "miss",
            GapKind::Conflict => "conflict",
            GapKind::Duplicate => "duplicate",
            GapKind::Stale => "stale",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "miss" => Ok(GapKind::Miss),
            "conflict" => Ok(GapKind::Conflict),
            "duplicate" => Ok(GapKind::Duplicate),
            "stale" => Ok(GapKind::Stale),
            _ => Err(format!("unknown gap kind '{}'", s)),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GapEvent {
    pub id: String,
    pub kind: GapKind,
    pub summary: String,
    pub rows_found: Vec<String>,
    pub timestamp_ms: u64,
}

impl GapEvent {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("id", Json::str(&self.id)),
            ("kind", Json::str(self.kind.as_str())),
            (
                "rows_found",
                Json::Array(self.rows_found.iter().map(Json::str).collect()),
            ),
            ("summary", Json::str(&self.summary)),
            ("timestamp_ms", Json::Int(self.timestamp_ms as i64)),
        ])
    }

    pub fn from_json(j: &Json) -> Result<Self, String> {
        Ok(Self {
            id: req_str(j, "id")?,
            kind: GapKind::parse(req_str(j, "kind")?.as_str())?,
            summary: j
                .get("summary")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            rows_found: str_vec(j, "rows_found"),
            timestamp_ms: j
                .get("timestamp_ms")
                .and_then(|v| v.as_i64())
                .unwrap_or(0) as u64,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalRecord {
    pub id: String,
    pub approver: String,
    pub scope: String,
    pub approved_at_ms: u64,
    pub note: String,
}

impl ApprovalRecord {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("approved_at_ms", Json::Int(self.approved_at_ms as i64)),
            ("approver", Json::str(&self.approver)),
            ("id", Json::str(&self.id)),
            ("note", Json::str(&self.note)),
            ("scope", Json::str(&self.scope)),
        ])
    }

    pub fn from_json(j: &Json) -> Result<Self, String> {
        Ok(Self {
            id: req_str(j, "id")?,
            approver: req_str(j, "approver")?,
            scope: req_str(j, "scope")?,
            approved_at_ms: j
                .get("approved_at_ms")
                .and_then(|v| v.as_i64())
                .unwrap_or(0) as u64,
            note: j
                .get("note")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchSpec {
    pub id: String,
    pub entity: String,
    pub attribute: String,
    pub last_verdict: Option<String>,
    pub events_fired: u64,
}

impl WatchSpec {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("attribute", Json::str(&self.attribute)),
            ("entity", Json::str(&self.entity)),
            ("events_fired", Json::Int(self.events_fired as i64)),
            ("id", Json::str(&self.id)),
            (
                "last_verdict",
                self.last_verdict
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
        ])
    }

    pub fn from_json(j: &Json) -> Result<Self, String> {
        Ok(Self {
            id: req_str(j, "id")?,
            entity: req_str(j, "entity")?,
            attribute: req_str(j, "attribute")?,
            last_verdict: opt_str(j, "last_verdict"),
            events_fired: j
                .get("events_fired")
                .and_then(|v| v.as_i64())
                .unwrap_or(0) as u64,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchEvent {
    pub watch_id: String,
    pub entity: String,
    pub attribute: String,
    pub from_verdict: Option<Verdict>,
    pub to_verdict: Verdict,
    pub trigger_row: String,
}

impl WatchEvent {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("attribute", Json::str(&self.attribute)),
            ("entity", Json::str(&self.entity)),
            (
                "from_verdict",
                self.from_verdict
                    .map(|v| Json::str(v.as_str()))
                    .unwrap_or(Json::Null),
            ),
            ("to_verdict", Json::str(self.to_verdict.as_str())),
            ("trigger_row", Json::str(&self.trigger_row)),
            ("watch_id", Json::str(&self.watch_id)),
        ])
    }
}

fn req_str(j: &Json, key: &str) -> Result<String, String> {
    j.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| format!("missing string field '{}'", key))
}

fn opt_str(j: &Json, key: &str) -> Option<String> {
    j.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}

fn str_vec(j: &Json, key: &str) -> Vec<String> {
    j.get(key)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}
