//! Lightweight Free-Form Topics + Temporary `unsorted` Holding Bucket.
//!
//! Design goals:
//! - **Free-form slugs, zero rigid schema:** users and agents create topics automatically on write
//!   (e.g., `auth`, `locking`, `build-quirks`).
//! - **Light normalization + existing-slug reuse:** trims, lowercases, kebab-cases, and reuses
//!   exact or obvious existing slug matches (e.g., `Auth`, `auth_rules`, `auth-notes` -> existing
//!   `auth`) so agents don't splinter topics unintentionally while preserving genuinely distinct
//!   subtopics (e.g., `auth-oauth` stays separate from `auth`).
//! - **Quiet `unsorted` fallback with default TTL:** omitting `topic` on a write assigns
//!   `topic = "unsorted"` with a 7-day default TTL (`DEFAULT_UNSORTED_TTL_MS`) and 3.5-day
//!   half-life so quick captures have zero friction, yet forgotten unsorted items decay and
//!   surface in `witness gc` instead of rotting forever.
//! - **One-step filing (`recategorize`):** moves an item out of `unsorted` (or between topics),
//!   re-indexes `idx/topic/*`, and clears the temporary `unsorted` default TTL automatically.

use std::collections::{BTreeMap, BTreeSet};

use crate::engine::merge::put_assertion_with_indexes;
use crate::engine::resolver::{load_all_assertions, load_assertion, load_key_specs};
use crate::json::Json;
use crate::model::{
    AgreementState, EvidenceLevel, EvidenceType, FreshnessState, LifecycleState, Value,
};
use crate::storage::repo::now_ms;
use crate::storage::ProllyTree;

/// Temporary holding bucket assigned when a write omits `topic`.
pub const UNSORTED_TOPIC: &str = "unsorted";

/// Default TTL for non-declared claims placed in `unsorted` (7 days).
pub const DEFAULT_UNSORTED_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// Default ranking half-life for `unsorted` claims (3.5 days).
pub const DEFAULT_UNSORTED_HALF_LIFE_MS: u64 = DEFAULT_UNSORTED_TTL_MS / 2;

/// Property marker indicating `ttl_ms` came from the automatic `unsorted` fallback so
/// `recategorize` clears it cleanly without clobbering user-supplied custom TTLs.
pub const UNSORTED_DEFAULT_TTL_PROP: &str = "unsorted_default_ttl";

const GENERIC_TOPIC_SUFFIXES: &[&str] = &[
    "rules",
    "rule",
    "notes",
    "note",
    "facts",
    "fact",
    "docs",
    "doc",
    "info",
    "details",
    "detail",
    "misc",
    "general",
    "context",
    "guide",
    "guides",
    "stuff",
    "items",
    "item",
    "topic",
    "topics",
    "category",
    "categories",
];

/// Lightly normalize a raw topic string into a lowercase kebab-case slug.
///
/// Examples:
/// - `"  Auth  "` -> `"auth"`
/// - `"Build Quirks!"` -> `"build-quirks"`
/// - `"build_quirks"` -> `"build-quirks"`
/// - `"buildQuirks"` -> `"build-quirks"`
/// - `""` / `"---"` -> `""` (caller maps empty -> [`UNSORTED_TOPIC`])
pub fn normalize_topic_slug(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(trimmed.len().min(64));
    let mut prev_sep = false;
    let mut prev_lower_or_digit = false;
    for ch in trimmed.chars() {
        if ch.is_ascii_alphanumeric() {
            if ch.is_ascii_uppercase() && prev_lower_or_digit && !prev_sep && !out.is_empty() {
                if out.len() < 64 {
                    out.push('-');
                }
            }
            if out.len() >= 64 {
                break;
            }
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
            prev_lower_or_digit = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        } else {
            if !prev_sep && !out.is_empty() && out.len() < 64 {
                out.push('-');
                prev_sep = true;
            }
            prev_lower_or_digit = false;
        }
    }
    out.trim_matches('-').to_string()
}

/// Produce normalized stem variants for obvious-match reuse (stripping trailing generic filler
/// segments like `-rules`/`-notes`/`-docs` and light English plural endings).
fn topic_stem_variants(slug: &str) -> BTreeSet<String> {
    let mut variants = BTreeSet::new();
    if slug.is_empty() {
        return variants;
    }
    let mut parts: Vec<&str> = slug.split('-').filter(|s| !s.is_empty()).collect();
    while parts.len() > 1 {
        if let Some(last) = parts.last() {
            if GENERIC_TOPIC_SUFFIXES.contains(last) {
                parts.pop();
                continue;
            }
        }
        break;
    }
    let base = parts.join("-");
    variants.insert(base.clone());

    // Light singularization of the final segment so `build-quirk` matches `build-quirks`,
    // `locks` matches `lock`, `branches` matches `branch`, `policies` matches `policy`, etc.
    if let Some(last) = parts.last().copied() {
        let prefix = if parts.len() > 1 {
            format!("{}-", parts[..parts.len() - 1].join("-"))
        } else {
            String::new()
        };
        if last.len() > 4 && last.ends_with("ies") {
            variants.insert(format!("{}{}y", prefix, &last[..last.len() - 3]));
        }
        if last.len() > 4
            && (last.ends_with("ches")
                || last.ends_with("shes")
                || last.ends_with("xes")
                || last.ends_with("zes")
                || last.ends_with("sses"))
        {
            variants.insert(format!("{}{}", prefix, &last[..last.len() - 2]));
        }
        if last.len() > 3
            && last.ends_with('s')
            && !last.ends_with("ss")
            && !last.ends_with("us")
            && !last.ends_with("is")
        {
            variants.insert(format!("{}{}", prefix, &last[..last.len() - 1]));
        }
    }
    variants
}

/// Normalize `raw` and reuse an exact or obvious existing topic slug from `existing_topics`.
///
/// Returns `(resolved_slug, matched_existing)`:
/// - Empty or `"unsorted"` input resolves to `("unsorted", false)`.
/// - Exact slug match returns `(slug, true)`.
/// - Compact match (`buildquirks` -> `build-quirks`) returns `(existing, true)`.
/// - Obvious stem match (`auth-rules`, `auth_notes`, `Auth` -> existing `auth`; `build-quirk` ->
///   existing `build-quirks`) returns `(existing, true)`.
/// - Distinct new slugs (e.g., `auth-oauth`, `locking`) are created automatically as `(slug, false)`.
pub fn resolve_topic_against_existing(
    raw: &str,
    existing_topics: &BTreeSet<String>,
) -> (String, bool) {
    let slug = normalize_topic_slug(raw);
    if slug.is_empty() || slug == UNSORTED_TOPIC {
        return (UNSORTED_TOPIC.to_string(), false);
    }
    if existing_topics.contains(&slug) {
        return (slug, true);
    }

    // 1. Hyphen-insensitive compact match (`buildquirks` -> `build-quirks`)
    let compact = slug.replace('-', "");
    let mut compact_matches: Vec<&String> = existing_topics
        .iter()
        .filter(|e| e.as_str() != UNSORTED_TOPIC && e.replace('-', "") == compact)
        .collect();
    if !compact_matches.is_empty() {
        compact_matches.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
        return (compact_matches[0].clone(), true);
    }

    // 2. Obvious stem match (strips trailing filler words like `-rules`/`-notes` + light plural)
    let want_stems = topic_stem_variants(&slug);
    let mut stem_matches: Vec<&String> = existing_topics
        .iter()
        .filter(|e| {
            if e.as_str() == UNSORTED_TOPIC {
                return false;
            }
            let e_stems = topic_stem_variants(e);
            want_stems.iter().any(|s| e_stems.contains(s))
        })
        .collect();
    if !stem_matches.is_empty() {
        // Prefer shortest canonical existing slug (e.g. `auth` over `auth-rules`), tie-break alpha.
        stem_matches.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
        return (stem_matches[0].clone(), true);
    }

    (slug, false)
}

/// Collect all active, non-`unsorted` topic slugs currently indexed in `tree` via `idx/topic/`.
pub fn existing_topics_in_tree(tree: &ProllyTree) -> Result<BTreeSet<String>, String> {
    let mut topics = BTreeSet::new();
    for (k, _) in tree.scan_prefix(b"idx/topic/")? {
        if let Some(rest) = k.strip_prefix(b"idx/topic/") {
            if let Some(nul) = rest.iter().position(|&b| b == 0) {
                let topic = String::from_utf8_lossy(&rest[..nul]).to_string();
                if !topic.is_empty() && topic != UNSORTED_TOPIC {
                    topics.insert(topic);
                }
            }
        }
    }
    Ok(topics)
}

/// Resolve an optional raw topic against existing active topics in `tree`.
/// Returns `(resolved_slug, matched_existing)`. `None`/empty resolves to `("unsorted", false)`.
pub fn resolve_topic_in_tree(
    tree: &ProllyTree,
    raw: Option<&str>,
) -> Result<(String, bool), String> {
    let Some(r) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok((UNSORTED_TOPIC.to_string(), false));
    };
    let existing = existing_topics_in_tree(tree)?;
    Ok(resolve_topic_against_existing(r, &existing))
}

/// Active summary counts for one topic (used by `SHOW TOPICS`, `witness topics`, MCP, & UI).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TopicSummary {
    pub topic: String,
    pub active_count: usize,
    pub verified_count: usize,
    pub declared_count: usize,
    pub inferred_count: usize,
    pub stale_count: usize,
    pub expired_count: usize,
    pub disputed_count: usize,
    pub is_unsorted: bool,
    pub oldest_tx_ms: u64,
    pub latest_tx_ms: u64,
}

impl TopicSummary {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("active_count", Json::Int(self.active_count as i64)),
            ("declared_count", Json::Int(self.declared_count as i64)),
            ("disputed_count", Json::Int(self.disputed_count as i64)),
            ("expired_count", Json::Int(self.expired_count as i64)),
            ("inferred_count", Json::Int(self.inferred_count as i64)),
            ("is_unsorted", Json::Bool(self.is_unsorted)),
            ("latest_tx_ms", Json::Int(self.latest_tx_ms as i64)),
            ("oldest_tx_ms", Json::Int(self.oldest_tx_ms as i64)),
            ("stale_count", Json::Int(self.stale_count as i64)),
            ("topic", Json::str(&self.topic)),
            ("verified_count", Json::Int(self.verified_count as i64)),
        ])
    }
}

/// Summarize active topics across one or more Prolly Trees (including stale, expired, and
/// disputed counts for the Git-client UI). Real topics sort by active count desc; `unsorted`
/// sorts last so it remains visually distinct as a temporary holding bucket.
pub fn summarize_topics_across_trees(
    trees: &[&ProllyTree],
    as_of_ms: Option<u64>,
) -> Result<Vec<TopicSummary>, String> {
    let eval_now = as_of_ms.unwrap_or_else(now_ms);
    let mut map: BTreeMap<String, TopicSummary> = BTreeMap::new();

    for tree in trees {
        let assertions = load_all_assertions(tree)?;
        for a in assertions {
            let st = a.effective_epistemic_state(eval_now);
            if st.lifecycle != LifecycleState::Active {
                continue;
            }
            let topic = a.effective_topic().to_string();
            let is_unsorted = topic == UNSORTED_TOPIC;
            let entry = map.entry(topic.clone()).or_insert_with(|| TopicSummary {
                topic,
                active_count: 0,
                verified_count: 0,
                declared_count: 0,
                inferred_count: 0,
                stale_count: 0,
                expired_count: 0,
                disputed_count: 0,
                is_unsorted,
                oldest_tx_ms: a.clocks.tx_time_ms,
                latest_tx_ms: a.clocks.tx_time_ms,
            });
            entry.active_count += 1;
            match st.evidence {
                EvidenceLevel::Verified => entry.verified_count += 1,
                EvidenceLevel::Declared => entry.declared_count += 1,
                EvidenceLevel::Inferred => entry.inferred_count += 1,
            }
            match st.freshness {
                FreshnessState::Stale => entry.stale_count += 1,
                FreshnessState::Expired => entry.expired_count += 1,
                FreshnessState::Current => {}
            }
            if st.agreement == AgreementState::Disputed {
                entry.disputed_count += 1;
            }
            if a.clocks.tx_time_ms < entry.oldest_tx_ms {
                entry.oldest_tx_ms = a.clocks.tx_time_ms;
            }
            if a.clocks.tx_time_ms > entry.latest_tx_ms {
                entry.latest_tx_ms = a.clocks.tx_time_ms;
            }
        }
    }

    let mut out: Vec<TopicSummary> = map.into_values().collect();
    out.sort_by(|a, b| {
        a.is_unsorted
            .cmp(&b.is_unsorted)
            .then_with(|| b.active_count.cmp(&a.active_count))
            .then_with(|| a.topic.cmp(&b.topic))
    });
    Ok(out)
}

/// Convenience wrapper for summarizing topics on a single Prolly Tree.
pub fn summarize_topics_in_tree(
    tree: &ProllyTree,
    as_of_ms: Option<u64>,
) -> Result<Vec<TopicSummary>, String> {
    summarize_topics_across_trees(&[tree], as_of_ms)
}

/// Report returned by `recategorize` (`witness recategorize <claim_id> <topic>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecategorizeReport {
    pub claim_id: String,
    pub old_topic: String,
    pub new_topic: String,
    pub matched_existing_topic: bool,
    pub ttl_cleared: bool,
    pub ttl_ms: Option<u64>,
    pub freshness: FreshnessState,
}

impl RecategorizeReport {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("claim_id", Json::str(&self.claim_id)),
            ("freshness", self.freshness.to_json()),
            (
                "matched_existing_topic",
                Json::Bool(self.matched_existing_topic),
            ),
            ("new_topic", Json::str(&self.new_topic)),
            ("old_topic", Json::str(&self.old_topic)),
            ("ttl_cleared", Json::Bool(self.ttl_cleared)),
            (
                "ttl_ms",
                self.ttl_ms
                    .map(|v| Json::Int(v as i64))
                    .unwrap_or(Json::Null),
            ),
        ])
    }
}

/// Resolve an assertion ID, accepting short unpadded SQL forms like `A-1` -> `A-0001`.
pub fn resolve_claim_id_in_tree(tree: &ProllyTree, raw_id: &str) -> Result<Option<String>, String> {
    let trimmed = raw_id.trim();
    if load_assertion(tree, trimmed)?.is_some() {
        return Ok(Some(trimmed.to_string()));
    }
    let upper = trimmed.to_ascii_uppercase();
    if load_assertion(tree, &upper)?.is_some() {
        return Ok(Some(upper));
    }
    if let Some(num_str) = upper.strip_prefix("A-") {
        if let Ok(num) = num_str.parse::<u64>() {
            let padded = format!("A-{:04}", num);
            if load_assertion(tree, &padded)?.is_some() {
                return Ok(Some(padded));
            }
        }
    }
    Ok(None)
}

/// Plan atomic Prolly Tree edits to recategorize a claim into `new_topic_raw`.
///
/// - Normalizes `new_topic_raw` and reuses exact/obvious existing topic slugs.
/// - Removes old `idx/topic/<old>\0<id>` and writes new `idx/topic/<new>\0<id>`.
/// - Moving out of `unsorted` into a real topic clears the auto-assigned `unsorted` default TTL
///   (and revives `Expired -> Current` if it had only expired from the unsorted TTL) without
///   touching custom user-specified TTLs!
pub fn plan_recategorize_edits(
    tree: &ProllyTree,
    claim_id: &str,
    new_topic_raw: &str,
    eval_now_ms: u64,
) -> Result<(BTreeMap<Vec<u8>, Option<Vec<u8>>>, RecategorizeReport), String> {
    let norm_check = normalize_topic_slug(new_topic_raw);
    if norm_check.is_empty() {
        return Err("topic cannot be empty (provide a slug like 'auth', 'locking', or 'build-quirks')".to_string());
    }
    let resolved_id = resolve_claim_id_in_tree(tree, claim_id)?
        .ok_or_else(|| format!("claim '{}' not found", claim_id))?;
    let mut row = load_assertion(tree, &resolved_id)?
        .ok_or_else(|| format!("claim '{}' not found", resolved_id))?;

    let existing = existing_topics_in_tree(tree)?;
    let (new_topic, matched_existing_topic) =
        resolve_topic_against_existing(new_topic_raw, &existing);

    let prev_stored_topic = row.topic.clone();
    let old_topic = row.effective_topic().to_string();

    row.topic = Some(new_topic.clone());

    let mut ttl_cleared = false;
    let is_declared = row.effective_evidence_type() == EvidenceType::Declared
        || row.evidence_level == Some(EvidenceLevel::Declared);
    let had_default_unsorted_ttl = row
        .properties
        .get(UNSORTED_DEFAULT_TTL_PROP)
        .map(|v| matches!(v, Value::Bool(true)))
        .unwrap_or(false)
        || (old_topic == UNSORTED_TOPIC && row.ttl_ms == Some(DEFAULT_UNSORTED_TTL_MS));

    if old_topic == UNSORTED_TOPIC && new_topic != UNSORTED_TOPIC {
        if had_default_unsorted_ttl {
            row.ttl_ms = None;
            if row.half_life_ms == Some(DEFAULT_UNSORTED_HALF_LIFE_MS) {
                row.half_life_ms = None;
            }
            row.properties.remove(UNSORTED_DEFAULT_TTL_PROP);
            if row.freshness == Some(FreshnessState::Expired) {
                row.freshness = Some(FreshnessState::Current);
            }
            ttl_cleared = true;
        }
    } else if new_topic == UNSORTED_TOPIC && !is_declared && row.ttl_ms.is_none() {
        row.ttl_ms = Some(DEFAULT_UNSORTED_TTL_MS);
        if row.half_life_ms.is_none() {
            row.half_life_ms = Some(DEFAULT_UNSORTED_HALF_LIFE_MS);
        }
        row.properties
            .insert(UNSORTED_DEFAULT_TTL_PROP.to_string(), Value::Bool(true));
    }

    let key_specs = load_key_specs(tree)?;
    let mut edits: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
    if let Some(ref prev_t) = prev_stored_topic {
        if prev_t != &new_topic {
            edits.insert(
                format!("idx/topic/{}\0{}", prev_t, row.id).into_bytes(),
                None,
            );
        }
    }
    put_assertion_with_indexes(&mut edits, &row, &key_specs);

    let eff_state = row.effective_epistemic_state(eval_now_ms);
    let report = RecategorizeReport {
        claim_id: row.id,
        old_topic,
        new_topic,
        matched_existing_topic,
        ttl_cleared,
        ttl_ms: row.ttl_ms,
        freshness: eff_state.freshness,
    };
    Ok((edits, report))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn topic_normalization_and_existing_slug_reuse() {
        assert_eq!(normalize_topic_slug("  Auth  "), "auth");
        assert_eq!(normalize_topic_slug("Build Quirks!"), "build-quirks");
        assert_eq!(normalize_topic_slug("build_quirks"), "build-quirks");
        assert_eq!(normalize_topic_slug("buildQuirks"), "build-quirks");
        assert_eq!(normalize_topic_slug("  ---  "), "");

        let mut existing = BTreeSet::new();
        existing.insert("auth".to_string());
        existing.insert("build-quirks".to_string());
        existing.insert("locking".to_string());

        // Exact & case/whitespace variants reuse existing slugs
        assert_eq!(
            resolve_topic_against_existing("Auth", &existing),
            ("auth".to_string(), true)
        );
        // Filler suffixes (`auth-rules`, `auth_notes`, `auth docs`) reuse existing `auth`
        assert_eq!(
            resolve_topic_against_existing("auth-rules", &existing),
            ("auth".to_string(), true)
        );
        assert_eq!(
            resolve_topic_against_existing("auth_notes", &existing),
            ("auth".to_string(), true)
        );
        // Plural/singular and compact matches reuse existing slugs
        assert_eq!(
            resolve_topic_against_existing("build-quirk", &existing),
            ("build-quirks".to_string(), true)
        );
        assert_eq!(
            resolve_topic_against_existing("buildquirks", &existing),
            ("build-quirks".to_string(), true)
        );
        // Genuinely distinct subtopics or new free-form topics are created automatically
        assert_eq!(
            resolve_topic_against_existing("auth-oauth", &existing),
            ("auth-oauth".to_string(), false)
        );
        assert_eq!(
            resolve_topic_against_existing("deploy-pipeline", &existing),
            ("deploy-pipeline".to_string(), false)
        );
        // Empty falls back to `unsorted`
        assert_eq!(
            resolve_topic_against_existing("   ", &existing),
            ("unsorted".to_string(), false)
        );
    }
}
