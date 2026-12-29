//! Core strongly-typed epistemic values, four orthogonal clocks, provenance tiers, and verdicts.

use std::fmt;

use crate::json::Json;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Date(String),
    List(Vec<Value>),
}

impl Value {
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Value::Int(n) => Some(*n as f64),
            Value::Float(f) if f.is_finite() => Some(*f),
            Value::Str(s) => s.trim().parse::<f64>().ok().filter(|f| f.is_finite()),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Int(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) | Value::Date(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn canonical_key(&self) -> String {
        self.to_json().to_compact_string()
    }

    pub fn to_json(&self) -> Json {
        match self {
            Value::Null => Json::Null,
            Value::Bool(b) => Json::Bool(*b),
            Value::Int(n) => Json::Int(*n),
            Value::Float(f) => Json::Float(*f),
            Value::Str(s) => Json::Str(s.clone()),
            Value::Date(d) => Json::obj(vec![("$date", Json::str(d))]),
            Value::List(items) => Json::Array(items.iter().map(|v| v.to_json()).collect()),
        }
    }

    pub fn from_json(j: &Json) -> Result<Self, String> {
        match j {
            Json::Null => Ok(Value::Null),
            Json::Bool(b) => Ok(Value::Bool(*b)),
            Json::Int(n) => Ok(Value::Int(*n)),
            Json::Float(f) => Ok(Value::Float(*f)),
            Json::Str(s) => Ok(Value::Str(s.clone())),
            Json::Array(items) => items
                .iter()
                .map(Value::from_json)
                .collect::<Result<Vec<_>, _>>()
                .map(Value::List),
            Json::Object(map) => {
                if map.len() == 1 {
                    if let Some(d) = map.get("$date").and_then(|v| v.as_str()) {
                        return Ok(Value::Date(d.to_string()));
                    }
                }
                Ok(Value::Str(j.to_compact_string()))
            }
        }
    }

    pub fn equals_loose(&self, other: &Value) -> bool {
        match (self, other) {
            (Value::Int(a), Value::Float(b)) | (Value::Float(b), Value::Int(a)) => {
                (*a as f64 - *b).abs() < 1e-9
            }
            (Value::Float(a), Value::Float(b)) => (a - b).abs() < 1e-9,
            (Value::Str(a), Value::Date(b)) | (Value::Date(a), Value::Str(b)) => a == b,
            _ => self == other,
        }
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Null => write!(f, "null"),
            Value::Bool(b) => write!(f, "{}", b),
            Value::Int(n) => write!(f, "{}", n),
            Value::Float(x) => write!(f, "{}", x),
            Value::Str(s) => write!(f, "\"{}\"", s),
            Value::Date(d) => write!(f, "@{}", d),
            Value::List(items) => {
                write!(f, "[")?;
                for (i, it) in items.iter().enumerate() {
                    if i > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "{}", it)?;
                }
                write!(f, "]")
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Polarity {
    Positive,
    Negative,
}

impl Polarity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Polarity::Positive => "positive",
            Polarity::Negative => "negative",
        }
    }
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "positive" => Ok(Polarity::Positive),
            "negative" => Ok(Polarity::Negative),
            _ => Err(format!("unknown polarity '{}'", s)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Proposed,
    InEffect,
    Replaced,
    Rejected,
}

impl Status {
    pub fn as_str(&self) -> &'static str {
        match self {
            Status::Proposed => "proposed",
            Status::InEffect => "in_effect",
            Status::Replaced => "replaced",
            Status::Rejected => "rejected",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "proposed" => Ok(Status::Proposed),
            "in_effect" | "in effect" | "active" => Ok(Status::InEffect),
            "replaced" | "outdated" => Ok(Status::Replaced),
            "rejected" => Ok(Status::Rejected),
            _ => Err(format!("unknown status '{}'", s)),
        }
    }
}

/// Categorical epistemic provenance (never uncalibrated floats).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Provenance {
    Reported = 1,
    Seen = 2,
    Recorded = 3,
    Axiomatic = 4,
}

impl Provenance {
    pub fn as_str(&self) -> &'static str {
        match self {
            Provenance::Axiomatic => "axiomatic",
            Provenance::Recorded => "recorded",
            Provenance::Seen => "seen",
            Provenance::Reported => "reported",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "axiomatic" => Ok(Provenance::Axiomatic),
            "recorded" | "confirmed" => Ok(Provenance::Recorded),
            "seen" | "observed" => Ok(Provenance::Seen),
            "reported" => Ok(Provenance::Reported),
            "opinion" => Err(
                "rejected confidence 'Opinion': leftover ungrounded opinion tier is forbidden"
                    .to_string(),
            ),
            _ => Err(format!("unknown provenance '{}'", s)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceType {
    InternalEvent,
    OfficialDoc,
    Changelog,
    Webinar,
    VendorSupport,
    Transcript,
    XClip,
    Digest,
    CommunityUser,
}

impl SourceType {
    /// Strict source authority rank for distinguishing loose paraphrases from true conflicts.
    pub fn rank(&self) -> u8 {
        match self {
            SourceType::InternalEvent => 3,
            SourceType::OfficialDoc | SourceType::Changelog => 2,
            SourceType::Webinar | SourceType::VendorSupport => 1,
            SourceType::Transcript
            | SourceType::XClip
            | SourceType::Digest
            | SourceType::CommunityUser => 0,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            SourceType::InternalEvent => "internal_event",
            SourceType::OfficialDoc => "official_doc",
            SourceType::Changelog => "changelog",
            SourceType::Webinar => "webinar",
            SourceType::VendorSupport => "vendor_support",
            SourceType::Transcript => "transcript",
            SourceType::XClip => "x_clip",
            SourceType::Digest => "digest",
            SourceType::CommunityUser => "community_user",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "internal_event" => Ok(SourceType::InternalEvent),
            "official_doc" | "official docs" | "docs" => Ok(SourceType::OfficialDoc),
            "changelog" => Ok(SourceType::Changelog),
            "webinar" => Ok(SourceType::Webinar),
            "vendor_support" => Ok(SourceType::VendorSupport),
            "transcript" => Ok(SourceType::Transcript),
            "x_clip" | "x clip" => Ok(SourceType::XClip),
            "digest" => Ok(SourceType::Digest),
            "community_user" | "forum" => Ok(SourceType::CommunityUser),
            _ => Err(format!("unknown source_type '{}'", s)),
        }
    }
}

/// Tri-state attestation eliminates the boolean-default lie (unreviewed != attested false).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TriState {
    Unattested,
    AttestedTrue { by: String, at: String },
    AttestedFalse { by: String, at: String },
}

impl TriState {
    pub fn is_true(&self) -> bool {
        matches!(self, TriState::AttestedTrue { .. })
    }

    pub fn is_unattested(&self) -> bool {
        matches!(self, TriState::Unattested)
    }

    pub fn to_json(&self) -> Json {
        match self {
            TriState::Unattested => Json::obj(vec![("state", Json::str("unattested"))]),
            TriState::AttestedTrue { by, at } => Json::obj(vec![
                ("at", Json::str(at)),
                ("by", Json::str(by)),
                ("state", Json::str("attested_true")),
            ]),
            TriState::AttestedFalse { by, at } => Json::obj(vec![
                ("at", Json::str(at)),
                ("by", Json::str(by)),
                ("state", Json::str("attested_false")),
            ]),
        }
    }

    pub fn from_json(j: &Json) -> Result<Self, String> {
        match j.get("state").and_then(|v| v.as_str()).unwrap_or("unattested") {
            "unattested" => Ok(TriState::Unattested),
            "attested_true" => Ok(TriState::AttestedTrue {
                by: j.get("by").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                at: j.get("at").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            }),
            "attested_false" => Ok(TriState::AttestedFalse {
                by: j.get("by").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                at: j.get("at").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            }),
            other => Err(format!("unknown tristate '{}'", other)),
        }
    }
}

/// How an assertion's claim is grounded in immutable evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvidenceGrounding {
    Axiomatic {
        event_ref: String,
    },
    FullQuote {
        quote: String,
        source_line: String,
    },
    PartialQuote {
        quote: String,
        unbacked: String,
        source_line: String,
    },
    Unquotable {
        reason: String,
    },
    NoQuoteYet,
    /// Marker present without a blockquote -> Canonbase page-body rule treats this as NOT_STATED.
    MarkedMissingQuote,
}

impl EvidenceGrounding {
    pub fn quote_text(&self) -> Option<&str> {
        match self {
            EvidenceGrounding::FullQuote { quote, .. }
            | EvidenceGrounding::PartialQuote { quote, .. } => Some(quote.as_str()),
            _ => None,
        }
    }

    pub fn to_json(&self) -> Json {
        match self {
            EvidenceGrounding::Axiomatic { event_ref } => Json::obj(vec![
                ("event_ref", Json::str(event_ref)),
                ("kind", Json::str("axiomatic")),
            ]),
            EvidenceGrounding::FullQuote { quote, source_line } => Json::obj(vec![
                ("kind", Json::str("full_quote")),
                ("quote", Json::str(quote)),
                ("source_line", Json::str(source_line)),
            ]),
            EvidenceGrounding::PartialQuote {
                quote,
                unbacked,
                source_line,
            } => Json::obj(vec![
                ("kind", Json::str("partial_quote")),
                ("quote", Json::str(quote)),
                ("source_line", Json::str(source_line)),
                ("unbacked", Json::str(unbacked)),
            ]),
            EvidenceGrounding::Unquotable { reason } => Json::obj(vec![
                ("kind", Json::str("unquotable")),
                ("reason", Json::str(reason)),
            ]),
            EvidenceGrounding::NoQuoteYet => Json::obj(vec![("kind", Json::str("no_quote_yet"))]),
            EvidenceGrounding::MarkedMissingQuote => {
                Json::obj(vec![("kind", Json::str("marked_missing_quote"))])
            }
        }
    }

    pub fn from_json(j: &Json) -> Result<Self, String> {
        match j.get("kind").and_then(|v| v.as_str()).unwrap_or("no_quote_yet") {
            "axiomatic" => Ok(EvidenceGrounding::Axiomatic {
                event_ref: j
                    .get("event_ref")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            }),
            "full_quote" => Ok(EvidenceGrounding::FullQuote {
                quote: j
                    .get("quote")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                source_line: j
                    .get("source_line")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            }),
            "partial_quote" => Ok(EvidenceGrounding::PartialQuote {
                quote: j
                    .get("quote")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                unbacked: j
                    .get("unbacked")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                source_line: j
                    .get("source_line")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            }),
            "unquotable" => Ok(EvidenceGrounding::Unquotable {
                reason: j
                    .get("reason")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            }),
            "no_quote_yet" => Ok(EvidenceGrounding::NoQuoteYet),
            "marked_missing_quote" => Ok(EvidenceGrounding::MarkedMissingQuote),
            other => Err(format!("unknown grounding kind '{}'", other)),
        }
    }
}

/// Valid-time interval [start, end] (inclusive YYYY-MM-DD dates) plus optional condition text.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidWindow {
    pub start: Option<String>,
    pub end: Option<String>,
    pub condition: Option<String>,
}

impl ValidWindow {
    pub fn contains(&self, as_of_date: &str) -> bool {
        if let Some(ref s) = self.start {
            if as_of_date < s.as_str() {
                return false;
            }
        }
        if let Some(ref e) = self.end {
            if as_of_date > e.as_str() {
                return false;
            }
        }
        true
    }

    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            (
                "condition",
                self.condition
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
            (
                "end",
                self.end.as_deref().map(Json::str).unwrap_or(Json::Null),
            ),
            (
                "start",
                self.start.as_deref().map(Json::str).unwrap_or(Json::Null),
            ),
        ])
    }

    pub fn from_json(j: &Json) -> Self {
        Self {
            start: j.get("start").and_then(|v| v.as_str()).map(|s| s.to_string()),
            end: j.get("end").and_then(|v| v.as_str()).map(|s| s.to_string()),
            condition: j
                .get("condition")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
        }
    }
}

/// Four strictly orthogonal clocks (never inferred from each other).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Clock4 {
    /// When the external source stated it (nullable; NEVER defaulted to today/tx_time).
    pub source_date: Option<String>,
    /// When the assertion holds in reality.
    pub valid_window: ValidWindow,
    /// When a Maintainer last re-checked the source (drives computed recheck_due).
    pub verified_date: Option<String>,
    /// Database transaction recording timestamp (metadata only).
    pub tx_time_ms: u64,
}

impl Clock4 {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            (
                "source_date",
                self.source_date
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
            ("tx_time_ms", Json::Int(self.tx_time_ms as i64)),
            ("valid_window", self.valid_window.to_json()),
            (
                "verified_date",
                self.verified_date
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
        ])
    }

    pub fn from_json(j: &Json) -> Self {
        Self {
            source_date: j
                .get("source_date")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            valid_window: j
                .get("valid_window")
                .map(ValidWindow::from_json)
                .unwrap_or_default(),
            verified_date: j
                .get("verified_date")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            tx_time_ms: j.get("tx_time_ms").and_then(|v| v.as_i64()).unwrap_or(0) as u64,
        }
    }
}

/// Add `days` to a `YYYY-MM-DD` date cleanly (proleptic Gregorian calendar, zero deps).
pub fn add_days_ymd(date: &str, days: u32) -> Option<String> {
    let parts: Vec<&str> = date.split('-').collect();
    if parts.len() != 3 {
        return None;
    }
    let y: i32 = parts[0].parse().ok()?;
    let m: u32 = parts[1].parse().ok()?;
    let d: u32 = parts[2].parse().ok()?;
    let jdn = ymd_to_days(y, m, d) + (days as i64);
    let (ny, nm, nd) = days_to_ymd(jdn);
    Some(format!("{:04}-{:02}-{:02}", ny, nm, nd))
}

fn ymd_to_days(y: i32, m: u32, d: u32) -> i64 {
    let y = y as i64 - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = m as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe as i64 - 719468
}

fn days_to_ymd(z: i64) -> (i32, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + if m <= 2 { 1 } else { 0 };
    (y as i32, m as u32, d as u32)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    System,
    Owner,
    Contributor,
    Reviewer,
    Maintainer,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::System => "System",
            Role::Owner => "Owner",
            Role::Contributor => "Contributor",
            Role::Reviewer => "Reviewer",
            Role::Maintainer => "Maintainer",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "system" => Ok(Role::System),
            "owner" => Ok(Role::Owner),
            "contributor" => Ok(Role::Contributor),
            "reviewer" => Ok(Role::Reviewer),
            "maintainer" => Ok(Role::Maintainer),
            _ => Err(format!("unknown role '{}'", s)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitLane {
    /// Authorized operational events; commit directly to InEffect in microseconds.
    Lane0Axiomatic,
    /// Invariant-checked autonomous writes; auto-commit or materialize dispute per MergePolicy.
    Lane1Autonomous,
    /// Governed separation-of-powers workflow (Contributor -> Reviewer -> Maintainer).
    Lane2Governed,
}

impl CommitLane {
    pub fn as_str(&self) -> &'static str {
        match self {
            CommitLane::Lane0Axiomatic => "lane0_axiomatic",
            CommitLane::Lane1Autonomous => "lane1_autonomous",
            CommitLane::Lane2Governed => "lane2_governed",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "0" | "lane0" | "lane0_axiomatic" | "axiomatic" => Ok(CommitLane::Lane0Axiomatic),
            "1" | "lane1" | "lane1_autonomous" | "autonomous" => Ok(CommitLane::Lane1Autonomous),
            "2" | "lane2" | "lane2_governed" | "governed" => Ok(CommitLane::Lane2Governed),
            _ => Err(format!("unknown commit lane '{}'", s)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MergePolicy {
    StrictAbort,
    MaterializeDispute,
    CrdtCounter,
    CrdtAddSet,
    LatestAxiomatic,
}

impl MergePolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            MergePolicy::StrictAbort => "strict_abort",
            MergePolicy::MaterializeDispute => "materialize_dispute",
            MergePolicy::CrdtCounter => "crdt_counter",
            MergePolicy::CrdtAddSet => "crdt_add_set",
            MergePolicy::LatestAxiomatic => "latest_axiomatic",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "strict_abort" | "abort" => Ok(MergePolicy::StrictAbort),
            "materialize_dispute" | "dispute" => Ok(MergePolicy::MaterializeDispute),
            "crdt_counter" | "counter" => Ok(MergePolicy::CrdtCounter),
            "crdt_add_set" | "add_set" => Ok(MergePolicy::CrdtAddSet),
            "latest_axiomatic" | "lww" => Ok(MergePolicy::LatestAxiomatic),
            _ => Err(format!("unknown merge policy '{}'", s)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Yes,
    No,
    Disputed,
    Hedged,
    NeedsRecheck,
    NotStated,
    Hypothetical,
}

impl Verdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Verdict::Yes => "YES",
            Verdict::No => "NO",
            Verdict::Disputed => "DISPUTED",
            Verdict::Hedged => "HEDGED",
            Verdict::NeedsRecheck => "NEEDS_RECHECK",
            Verdict::NotStated => "NOT_STATED",
            Verdict::Hypothetical => "HYPOTHETICAL",
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoReason {
    StatedNegative(String),
    FunctionalKey {
        key_name: String,
        witness_row: String,
    },
    CompletenessWitness {
        witness_id: String,
        scope: String,
    },
    QueryFilterMismatch,
}

impl NoReason {
    pub fn to_json(&self) -> Json {
        match self {
            NoReason::StatedNegative(id) => Json::obj(vec![
                ("kind", Json::str("stated_negative")),
                ("row_id", Json::str(id)),
            ]),
            NoReason::FunctionalKey {
                key_name,
                witness_row,
            } => Json::obj(vec![
                ("key_name", Json::str(key_name)),
                ("kind", Json::str("functional_key")),
                ("witness_row", Json::str(witness_row)),
            ]),
            NoReason::CompletenessWitness { witness_id, scope } => Json::obj(vec![
                ("kind", Json::str("completeness_witness")),
                ("scope", Json::str(scope)),
                ("witness_id", Json::str(witness_id)),
            ]),
            NoReason::QueryFilterMismatch => {
                Json::obj(vec![("kind", Json::str("query_filter_mismatch"))])
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Warning {
    StaleRecheck { row_id: String, due: String },
    VersionAged { row_id: String, version: String },
    UnverifiedProjection { row_id: String },
    NoQuoteOnRow { row_id: String },
    UnreviewedHedge { row_id: String },
    StalePremise { row_id: String, root_cause: String },
    NeedsRecheck {
        row_id: String,
        old_clause: String,
        new_clause: String,
        minimal_diff: String,
        reason: String,
    },
    ReplacementCycle { rows: Vec<String> },
    DuplicateUnlinked { rows: Vec<String> },
    PartialBacking { row_id: String, unbacked: String },
    RedactedRows { count: usize },
}

impl Warning {
    pub fn to_json(&self) -> Json {
        match self {
            Warning::StaleRecheck { row_id, due } => Json::obj(vec![
                ("due", Json::str(due)),
                ("kind", Json::str("stale_recheck")),
                ("row_id", Json::str(row_id)),
            ]),
            Warning::VersionAged { row_id, version } => Json::obj(vec![
                ("kind", Json::str("version_aged")),
                ("row_id", Json::str(row_id)),
                ("version", Json::str(version)),
            ]),
            Warning::UnverifiedProjection { row_id } => Json::obj(vec![
                ("kind", Json::str("unverified_projection")),
                ("row_id", Json::str(row_id)),
            ]),
            Warning::NoQuoteOnRow { row_id } => Json::obj(vec![
                ("kind", Json::str("no_quote_on_row")),
                ("row_id", Json::str(row_id)),
            ]),
            Warning::UnreviewedHedge { row_id } => Json::obj(vec![
                ("kind", Json::str("unreviewed_hedge")),
                ("row_id", Json::str(row_id)),
            ]),
            Warning::StalePremise { row_id, root_cause } => Json::obj(vec![
                ("kind", Json::str("stale_premise")),
                ("root_cause", Json::str(root_cause)),
                ("row_id", Json::str(row_id)),
            ]),
            Warning::NeedsRecheck {
                row_id,
                old_clause,
                new_clause,
                minimal_diff,
                reason,
            } => Json::obj(vec![
                ("kind", Json::str("needs_recheck")),
                ("minimal_diff", Json::str(minimal_diff)),
                ("new_clause", Json::str(new_clause)),
                ("old_clause", Json::str(old_clause)),
                ("reason", Json::str(reason)),
                ("row_id", Json::str(row_id)),
            ]),
            Warning::ReplacementCycle { rows } => Json::obj(vec![
                ("kind", Json::str("replacement_cycle")),
                ("rows", Json::Array(rows.iter().map(Json::str).collect())),
            ]),
            Warning::DuplicateUnlinked { rows } => Json::obj(vec![
                ("kind", Json::str("duplicate_unlinked")),
                ("rows", Json::Array(rows.iter().map(Json::str).collect())),
            ]),
            Warning::PartialBacking { row_id, unbacked } => Json::obj(vec![
                ("kind", Json::str("partial_backing")),
                ("row_id", Json::str(row_id)),
                ("unbacked", Json::str(unbacked)),
            ]),
            Warning::RedactedRows { count } => Json::obj(vec![
                ("count", Json::Int(*count as i64)),
                ("kind", Json::str("redacted_rows")),
            ]),
        }
    }
}

/// Axis 1 of the 4-axis epistemic state: how a claim was established.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvidenceLevel {
    Inferred,
    Verified,
    Declared,
}

impl EvidenceLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            EvidenceLevel::Inferred => "inferred",
            EvidenceLevel::Verified => "verified",
            EvidenceLevel::Declared => "declared",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "inferred" => Ok(EvidenceLevel::Inferred),
            "verified" => Ok(EvidenceLevel::Verified),
            "declared" => Ok(EvidenceLevel::Declared),
            other => Err(format!(
                "unknown evidence level '{}': expected inferred, verified, or declared",
                other
            )),
        }
    }

    pub fn to_json(&self) -> Json {
        Json::str(self.as_str())
    }
}

/// Axis 2 of the 4-axis epistemic state: whether supporting reality still matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FreshnessState {
    Current,
    Stale,
    Expired,
}

impl FreshnessState {
    pub fn as_str(&self) -> &'static str {
        match self {
            FreshnessState::Current => "current",
            FreshnessState::Stale => "stale",
            FreshnessState::Expired => "expired",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "current" => Ok(FreshnessState::Current),
            "stale" => Ok(FreshnessState::Stale),
            "expired" => Ok(FreshnessState::Expired),
            other => Err(format!(
                "unknown freshness '{}': expected current, stale, or expired",
                other
            )),
        }
    }

    pub fn to_json(&self) -> Json {
        Json::str(self.as_str())
    }
}

/// Axis 3 of the 4-axis epistemic state: consensus / contradiction status.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AgreementState {
    Uncontested,
    Disputed,
    Resolved,
}

impl AgreementState {
    pub fn as_str(&self) -> &'static str {
        match self {
            AgreementState::Uncontested => "uncontested",
            AgreementState::Disputed => "disputed",
            AgreementState::Resolved => "resolved",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "uncontested" => Ok(AgreementState::Uncontested),
            "disputed" => Ok(AgreementState::Disputed),
            "resolved" => Ok(AgreementState::Resolved),
            other => Err(format!(
                "unknown agreement '{}': expected uncontested, disputed, or resolved",
                other
            )),
        }
    }

    pub fn to_json(&self) -> Json {
        Json::str(self.as_str())
    }
}

/// Axis 4 of the 4-axis epistemic state: active retention vs. retirement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleState {
    Active,
    Superseded,
    Archived,
}

impl LifecycleState {
    pub fn as_str(&self) -> &'static str {
        match self {
            LifecycleState::Active => "active",
            LifecycleState::Superseded => "superseded",
            LifecycleState::Archived => "archived",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "active" => Ok(LifecycleState::Active),
            "superseded" => Ok(LifecycleState::Superseded),
            "archived" => Ok(LifecycleState::Archived),
            other => Err(format!(
                "unknown lifecycle '{}': expected active, superseded, or archived",
                other
            )),
        }
    }

    pub fn to_json(&self) -> Json {
        Json::str(self.as_str())
    }
}

/// Complete 4-axis orthogonal epistemic state of a claim.
/// A claim can simultaneously be `verified`, `stale`, `disputed`, and `active`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EpistemicState {
    pub evidence: EvidenceLevel,
    pub freshness: FreshnessState,
    pub agreement: AgreementState,
    pub lifecycle: LifecycleState,
}

impl EpistemicState {
    pub fn is_active(&self) -> bool {
        self.lifecycle == LifecycleState::Active
    }

    pub fn is_stale_or_expired(&self) -> bool {
        matches!(self.freshness, FreshnessState::Stale | FreshnessState::Expired)
    }

    pub fn is_disputed(&self) -> bool {
        self.agreement == AgreementState::Disputed
    }

    pub fn is_trusted_current(&self) -> bool {
        self.lifecycle == LifecycleState::Active
            && self.freshness == FreshnessState::Current
            && self.agreement != AgreementState::Disputed
    }

    pub fn is_promotable(&self) -> bool {
        self.lifecycle == LifecycleState::Active
            && self.freshness == FreshnessState::Current
            && self.agreement != AgreementState::Disputed
            && matches!(self.evidence, EvidenceLevel::Verified | EvidenceLevel::Declared)
    }

    pub fn summary(&self) -> String {
        format!(
            "{}/{}/{}/{}",
            self.evidence.as_str(),
            self.freshness.as_str(),
            self.agreement.as_str(),
            self.lifecycle.as_str()
        )
    }

    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("agreement", self.agreement.to_json()),
            ("evidence", self.evidence.to_json()),
            ("freshness", self.freshness.to_json()),
            ("lifecycle", self.lifecycle.to_json()),
        ])
    }

    pub fn from_json(j: &Json) -> Result<Self, String> {
        Ok(Self {
            evidence: EvidenceLevel::parse(
                j.get("evidence")
                    .and_then(|v| v.as_str())
                    .unwrap_or("inferred"),
            )?,
            freshness: FreshnessState::parse(
                j.get("freshness")
                    .and_then(|v| v.as_str())
                    .unwrap_or("current"),
            )?,
            agreement: AgreementState::parse(
                j.get("agreement")
                    .and_then(|v| v.as_str())
                    .unwrap_or("uncontested"),
            )?,
            lifecycle: LifecycleState::parse(
                j.get("lifecycle")
                    .and_then(|v| v.as_str())
                    .unwrap_or("active"),
            )?,
        })
    }
}

/// Explicit evidence grounding class controlling how reality changes invalidate a claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvidenceType {
    /// Tied to a specific clause hash; stale when that governing clause changes.
    Direct,
    /// Linked to parent claims; stale when any parent turns stale/expired/superseded/archived.
    Derived,
    /// Tied to watched file/directory globs (e.g. `src/store/**`); stale when matching files change.
    Structural,
    /// Tied to a test/command run; stale when referenced code changes or expired when TTL passes.
    Empirical,
    /// Human-established invariant; immune to automated drift, changes only on explicit human edit.
    Declared,
}

impl EvidenceType {
    pub fn as_str(&self) -> &'static str {
        match self {
            EvidenceType::Direct => "direct",
            EvidenceType::Derived => "derived",
            EvidenceType::Structural => "structural",
            EvidenceType::Empirical => "empirical",
            EvidenceType::Declared => "declared",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "direct" => Ok(EvidenceType::Direct),
            "derived" => Ok(EvidenceType::Derived),
            "structural" => Ok(EvidenceType::Structural),
            "empirical" => Ok(EvidenceType::Empirical),
            "declared" => Ok(EvidenceType::Declared),
            other => Err(format!(
                "unknown evidence_type '{}': expected direct, derived, structural, empirical, or declared",
                other
            )),
        }
    }

    pub fn to_json(&self) -> Json {
        Json::str(self.as_str())
    }
}

/// 4-way conflict classification preventing cross-branch, cross-env, and historical differences
/// from raising false `disputed` alerts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConflictClass {
    /// Genuine incompatible claim in overlapping branch, env, and time context.
    Contradiction,
    /// Claims belong to distinct Git branches (e.g. `feature/auth` vs `main`).
    BranchDiff,
    /// Claims occupy disjoint validity windows or form a supersession chain.
    HistoricalDiff,
    /// Claims belong to distinct runtime environments (e.g. `staging` vs `prod`).
    EnvDiff,
}

impl ConflictClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            ConflictClass::Contradiction => "contradiction",
            ConflictClass::BranchDiff => "branch_diff",
            ConflictClass::HistoricalDiff => "historical_diff",
            ConflictClass::EnvDiff => "env_diff",
        }
    }

    pub fn to_json(&self) -> Json {
        Json::str(self.as_str())
    }
}

/// Retention & ranking tier for memory claims (controls decay and pinned packing).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MemoryTier {
    Pinned,
    Durable,
    SessionScratch,
}

impl MemoryTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            MemoryTier::Pinned => "pinned",
            MemoryTier::Durable => "durable",
            MemoryTier::SessionScratch => "session_scratch",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "pinned" | "pin" => Ok(MemoryTier::Pinned),
            "durable" | "normal" => Ok(MemoryTier::Durable),
            "session_scratch" | "scratch" | "ephemeral" => Ok(MemoryTier::SessionScratch),
            other => Err(format!(
                "unknown memory tier '{}': expected pinned, durable, or session_scratch",
                other
            )),
        }
    }

    pub fn to_json(&self) -> Json {
        Json::str(self.as_str())
    }
}

/// Layered scope priority hierarchy (lowest priority = Global, highest priority = Session).
/// Higher-priority scopes override lower-priority scopes on `(entity, attribute)` without
/// mutating lower-priority databases.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScopeKind {
    Global = 0,
    Project = 1,
    Subproject = 2,
    Agent = 3,
    Session = 4,
}

impl ScopeKind {
    pub fn priority(&self) -> u8 {
        *self as u8
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            ScopeKind::Global => "global",
            ScopeKind::Project => "project",
            ScopeKind::Subproject => "subproject",
            ScopeKind::Agent => "agent",
            ScopeKind::Session => "session",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        let lower = s.trim().to_ascii_lowercase();
        let head = lower.split(':').next().unwrap_or(&lower);
        match head {
            "global" => Ok(ScopeKind::Global),
            "project" => Ok(ScopeKind::Project),
            "subproject" => Ok(ScopeKind::Subproject),
            "agent" => Ok(ScopeKind::Agent),
            "session" => Ok(ScopeKind::Session),
            other => Err(format!(
                "unknown scope '{}': expected global, project, subproject, agent, or session",
                other
            )),
        }
    }

    pub fn to_json(&self) -> Json {
        Json::str(self.as_str())
    }
}

/// Explicit read-only (`R`) vs read-write (`RW`) mount access permission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MountAccess {
    ReadOnly,
    ReadWrite,
}

impl MountAccess {
    pub fn as_str(&self) -> &'static str {
        match self {
            MountAccess::ReadOnly => "R",
            MountAccess::ReadWrite => "RW",
        }
    }

    pub fn is_writable(&self) -> bool {
        matches!(self, MountAccess::ReadWrite)
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_uppercase().as_str() {
            "R" | "RO" | "READ" | "READONLY" | "READ_ONLY" => Ok(MountAccess::ReadOnly),
            "RW" | "W" | "WRITE" | "READWRITE" | "READ_WRITE" => Ok(MountAccess::ReadWrite),
            other => Err(format!(
                "unknown mount access '{}': expected R or RW",
                other
            )),
        }
    }

    pub fn to_json(&self) -> Json {
        Json::str(self.as_str())
    }
}

/// Source trust classification for prompt-injection defense.
///
/// - `repo_code`: verified repository files, ADRs, local test/eval runs.
/// - `human_declared`: human-established invariants (`declared`).
/// - `external_untrusted`: issues, PR comments, web pages, emails, chat logs — NEVER auto-promotes
///   to project/global invariants and ALWAYS carries a visible trust warning in recall packets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SourceTrust {
    RepoCode,
    HumanDeclared,
    ExternalUntrusted,
}

impl SourceTrust {
    pub fn as_str(&self) -> &'static str {
        match self {
            SourceTrust::RepoCode => "repo_code",
            SourceTrust::HumanDeclared => "human_declared",
            SourceTrust::ExternalUntrusted => "external_untrusted",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "repo_code" | "repo" | "code" => Ok(SourceTrust::RepoCode),
            "human_declared" | "human" | "declared" => Ok(SourceTrust::HumanDeclared),
            "external_untrusted" | "external" | "untrusted" | "web" | "issue" | "pr" | "email" => {
                Ok(SourceTrust::ExternalUntrusted)
            }
            other => Err(format!(
                "unknown source_trust '{}': expected repo_code, human_declared, or external_untrusted",
                other
            )),
        }
    }

    /// Infer default trust tier from source identifier / URL when not explicitly set.
    pub fn infer_from_ref(id: &str, url: &str) -> Self {
        let id_low = id.trim().to_ascii_lowercase();
        let url_low = url.trim().to_ascii_lowercase();
        if id_low.starts_with("issue:")
            || id_low.starts_with("pr:")
            || id_low.starts_with("web:")
            || id_low.starts_with("email:")
            || id_low.starts_with("slack:")
            || id_low.starts_with("external:")
            || id_low.starts_with("http://")
            || id_low.starts_with("https://")
            || url_low.starts_with("http://")
            || url_low.starts_with("https://")
            || (url_low.contains("github.com/")
                && (url_low.contains("/issues/") || url_low.contains("/pull/")))
        {
            return SourceTrust::ExternalUntrusted;
        }
        SourceTrust::RepoCode
    }

    pub fn to_json(&self) -> Json {
        Json::str(self.as_str())
    }
}
