//! Information-Flow Confidentiality Lattice & Capability Clearance.
//!
//! Every assertion and artifact carries a confidentiality label set. Any join,
//! aggregation, or derived assertion inherits the lattice join (union of non-public labels),
//! preventing higher-classified facts from ever leaking into lower-classified scopes.

use std::collections::BTreeSet;
use std::fmt;

use crate::json::Json;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Label {
    Public,
    Team(String),
    Private(String),
    Secret,
}

impl Label {
    pub fn as_token(&self) -> String {
        match self {
            Label::Public => "public".to_string(),
            Label::Team(t) => format!("team:{}", t),
            Label::Private(p) => format!("private:{}", p),
            Label::Secret => "secret".to_string(),
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if s.eq_ignore_ascii_case("public") {
            Ok(Label::Public)
        } else if s.eq_ignore_ascii_case("secret") {
            Ok(Label::Secret)
        } else if let Some(rest) = s.strip_prefix("team:") {
            if rest.is_empty() {
                return Err("empty team label".to_string());
            }
            Ok(Label::Team(rest.to_string()))
        } else if let Some(rest) = s.strip_prefix("private:") {
            if rest.is_empty() {
                return Err("empty private label".to_string());
            }
            Ok(Label::Private(rest.to_string()))
        } else {
            Err(format!(
                "invalid confidentiality label '{}' (expected public, secret, team:<name>, or private:<scope>)",
                s
            ))
        }
    }
}

impl fmt::Display for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.as_token())
    }
}

/// Confidentiality set: empty set represents `Public` (bottom of lattice).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Confidentiality {
    labels: BTreeSet<Label>,
}

impl Confidentiality {
    pub fn public() -> Self {
        Self {
            labels: BTreeSet::new(),
        }
    }

    pub fn single(label: Label) -> Self {
        let mut c = Self::public();
        c.insert(label);
        c
    }

    pub fn from_labels(labels: impl IntoIterator<Item = Label>) -> Self {
        let mut c = Self::public();
        for l in labels {
            c.insert(l);
        }
        c
    }

    pub fn insert(&mut self, label: Label) {
        if label != Label::Public {
            self.labels.insert(label);
        }
    }

    pub fn is_public(&self) -> bool {
        self.labels.is_empty()
    }

    pub fn labels(&self) -> &BTreeSet<Label> {
        &self.labels
    }

    /// Lattice join (L1 ⊔ L2): combines confidentiality requirements of both inputs.
    pub fn join(&self, other: &Self) -> Self {
        let mut out = self.labels.clone();
        for l in &other.labels {
            out.insert(l.clone());
        }
        Self { labels: out }
    }

    /// Information-flow check (`self ⊑ target`): returns true iff data labeled `self`
    /// is permitted to flow into a sink labeled `target` (i.e., `target` is at least as restrictive).
    pub fn flows_to(&self, target: &Self) -> bool {
        if self.is_public() {
            return true;
        }
        if target.labels.contains(&Label::Secret) {
            return true;
        }
        self.labels.is_subset(&target.labels)
    }

    pub fn to_json(&self) -> Json {
        if self.labels.is_empty() {
            Json::Array(vec![Json::str("public")])
        } else {
            Json::Array(
                self.labels
                    .iter()
                    .map(|l| Json::str(l.as_token()))
                    .collect(),
            )
        }
    }

    pub fn from_json(j: &Json) -> Result<Self, String> {
        match j {
            Json::Array(arr) => {
                let mut c = Self::public();
                for item in arr {
                    if let Some(s) = item.as_str() {
                        c.insert(Label::parse(s)?);
                    }
                }
                Ok(c)
            }
            Json::Str(s) => Ok(Self::single(Label::parse(s)?)),
            _ => Ok(Self::public()),
        }
    }
}

impl fmt::Display for Confidentiality {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.labels.is_empty() {
            write!(f, "public")
        } else {
            let parts: Vec<String> = self.labels.iter().map(|l| l.as_token()).collect();
            write!(f, "{}", parts.join(" ⊔ "))
        }
    }
}

/// Caller clearance specifying which labels a reader is authorized to see.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Clearance {
    pub held: BTreeSet<Label>,
    pub allow_all: bool,
    pub report_redaction_count: bool,
}

impl Clearance {
    pub fn public_only() -> Self {
        Self {
            held: BTreeSet::new(),
            allow_all: false,
            report_redaction_count: false,
        }
    }

    pub fn admin() -> Self {
        Self {
            held: BTreeSet::new(),
            allow_all: true,
            report_redaction_count: true,
        }
    }

    pub fn with_labels(labels: impl IntoIterator<Item = Label>, report_redaction_count: bool) -> Self {
        let mut held = BTreeSet::new();
        for l in labels {
            if l != Label::Public {
                held.insert(l);
            }
        }
        Self {
            held,
            allow_all: false,
            report_redaction_count,
        }
    }

    pub fn can_read(&self, conf: &Confidentiality) -> bool {
        if self.allow_all || conf.is_public() {
            return true;
        }
        if self.held.contains(&Label::Secret) {
            return true;
        }
        conf.labels().is_subset(&self.held)
    }
}
