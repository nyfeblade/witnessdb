//! Progressive Crystallization & Transactional BM25 Full-Text Index.
//!
//! Raw unstructured documents ingest immediately into CAS and into the transactional
//! inverted index (`tok/<term>\0<doc_id>` and `doclen/<doc_id>`) inside the exact same
//! Prolly Tree snapshot—so branching forks the search index in O(1) with zero sidecar drift.
//!
//! Lazy crystallization searches raw artifacts within an explicit compute budget,
//! checks the content-hash memoization cache (`crys/<artifact_hash>\0<extractor>`),
//! extracts candidate structured propositions with exact verbatim quotes, and stages
//! them with full provenance and confidentiality lattice inheritance.

use std::collections::{BTreeMap, HashMap};

use crate::engine::commit::{load_source, ProposalInput};
use crate::hash::ContentHash;
use crate::json::Json;
use crate::model::{
    Clearance, CommitLane, EvidenceGrounding, Polarity, Provenance, TriState, ValidWindow, Value,
};
use crate::storage::{CasStore, ProllyTree};

#[derive(Clone, Debug)]
pub struct SearchHit {
    pub doc_id: String,
    pub doc_kind: String, // "source" | "assertion"
    pub score: f64,
    pub snippet: String,
}

impl SearchHit {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("doc_id", Json::str(&self.doc_id)),
            ("doc_kind", Json::str(&self.doc_kind)),
            ("score", Json::Float(self.score)),
            ("snippet", Json::str(&self.snippet)),
        ])
    }
}

#[derive(Clone, Debug)]
pub struct CrystallizeHit {
    pub source_id: String,
    pub artifact_hash: String,
    pub cache_hit: bool,
    pub entity: String,
    pub attribute: String,
    pub value: Value,
    pub polarity: Polarity,
    pub hedged_cue: bool,
    pub quote: String,
    pub staged_assertion_id: Option<String>,
}

impl CrystallizeHit {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("artifact_hash", Json::str(&self.artifact_hash)),
            ("attribute", Json::str(&self.attribute)),
            ("cache_hit", Json::Bool(self.cache_hit)),
            ("entity", Json::str(&self.entity)),
            ("hedged_cue", Json::Bool(self.hedged_cue)),
            ("polarity", Json::str(self.polarity.as_str())),
            ("quote", Json::str(&self.quote)),
            ("source_id", Json::str(&self.source_id)),
            (
                "staged_assertion_id",
                self.staged_assertion_id
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
            ("value", self.value.to_json()),
        ])
    }
}

#[derive(Clone, Debug)]
pub struct CrystallizeReport {
    pub query: String,
    pub budget_docs: usize,
    pub docs_scanned: usize,
    pub cache_hits: usize,
    pub hits: Vec<CrystallizeHit>,
}

impl CrystallizeReport {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("budget_docs", Json::Int(self.budget_docs as i64)),
            ("cache_hits", Json::Int(self.cache_hits as i64)),
            ("docs_scanned", Json::Int(self.docs_scanned as i64)),
            (
                "hits",
                Json::Array(self.hits.iter().map(|h| h.to_json()).collect()),
            ),
            ("query", Json::str(&self.query)),
        ])
    }
}

/// Index a document's text into the Prolly Tree's transactional BM25 postings.
pub fn index_document_tokens(
    edits: &mut BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    doc_id: &str,
    text: &str,
) {
    let tokens = tokenize(text);
    let doc_len = tokens.len() as u32;
    let mut tf: HashMap<String, u32> = HashMap::new();
    for tok in tokens {
        *tf.entry(tok).or_insert(0) += 1;
    }
    edits.insert(
        format!("doclen/{}", doc_id).into_bytes(),
        Some(doc_len.to_be_bytes().to_vec()),
    );
    for (term, freq) in tf {
        edits.insert(
            format!("tok/{}\0{}", term, doc_id).into_bytes(),
            Some(freq.to_be_bytes().to_vec()),
        );
    }
}

/// Transactional BM25 full-text search over all indexed sources & assertions visible to `clearance`.
pub fn search_bm25(
    tree: &ProllyTree,
    cas: &CasStore,
    query: &str,
    limit: usize,
    clearance: &Clearance,
) -> Result<Vec<SearchHit>, String> {
    let q_terms = tokenize(query);
    if q_terms.is_empty() {
        return Ok(Vec::new());
    }

    // Load document lengths from the Prolly snapshot.
    let mut doc_lens: HashMap<String, u32> = HashMap::new();
    let mut total_len: u64 = 0;
    for (k, v) in tree.scan_prefix(b"doclen/")? {
        if v.len() == 4 {
            let doc_id = String::from_utf8_lossy(&k[7..]).to_string();
            let dl = u32::from_be_bytes([v[0], v[1], v[2], v[3]]);
            total_len += dl as u64;
            doc_lens.insert(doc_id, dl);
        }
    }
    let n_docs = doc_lens.len().max(1) as f64;
    let avg_dl = (total_len as f64 / n_docs).max(1.0);

    let k1 = 1.5_f64;
    let b = 0.75_f64;
    let mut scores: HashMap<String, f64> = HashMap::new();

    for term in &q_terms {
        let prefix = format!("tok/{}\0", term);
        let postings = tree.scan_prefix(prefix.as_bytes())?;
        let df = postings.len() as f64;
        if df == 0.0 {
            continue;
        }
        let idf = ((n_docs - df + 0.5) / (df + 0.5) + 1.0).ln();
        for (k, v) in postings {
            if v.len() != 4 {
                continue;
            }
            let doc_id = String::from_utf8_lossy(&k[prefix.len()..]).to_string();
            let tf = u32::from_be_bytes([v[0], v[1], v[2], v[3]]) as f64;
            let dl = *doc_lens.get(&doc_id).unwrap_or(&10) as f64;
            let score = idf * (tf * (k1 + 1.0)) / (tf + k1 * (1.0 - b + b * (dl / avg_dl)));
            *scores.entry(doc_id).or_insert(0.0) += score;
        }
    }

    let mut ranked: Vec<(String, f64)> = scores.into_iter().collect();
    ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut hits = Vec::new();
    for (doc_id, score) in ranked {
        if hits.len() >= limit {
            break;
        }
        if let Some(sid) = doc_id.strip_prefix("src:") {
            if let Some(src) = load_source(tree, sid)? {
                if !clearance.can_read(&src.confidentiality) {
                    continue;
                }
                let snippet = if !src.content_hash.is_zero() && cas.has(&src.content_hash) {
                    let bytes = cas.get(&src.content_hash)?;
                    let txt = String::from_utf8_lossy(&bytes);
                    best_snippet(&txt, &q_terms)
                } else {
                    src.name.clone()
                };
                hits.push(SearchHit {
                    doc_id: sid.to_string(),
                    doc_kind: "source".to_string(),
                    score,
                    snippet,
                });
            }
        } else if let Some(aid) = doc_id.strip_prefix("a:") {
            let key = format!("a/{}", aid);
            if let Some(bytes) = tree.get(key.as_bytes())? {
                let s = std::str::from_utf8(&bytes).map_err(|e| e.to_string())?;
                let a = crate::model::Assertion::from_json(&Json::parse(s)?)?;
                if !clearance.can_read(&a.confidentiality) {
                    continue;
                }
                hits.push(SearchHit {
                    doc_id: aid.to_string(),
                    doc_kind: "assertion".to_string(),
                    score,
                    snippet: format!("{}.{} = {} ({})", a.entity, a.attribute, a.value, a.claim),
                });
            }
        }
    }

    Ok(hits)
}

/// Progressive Crystallization: extract structured candidate propositions lazily from matching
/// raw CAS `SourceArtifact` documents up to `budget_docs`, memoized by `(artifact_hash, extractor)`.
pub fn crystallize_from_sources(
    tree: &ProllyTree,
    cas: &CasStore,
    query: &str,
    budget_docs: usize,
    clearance: &Clearance,
    memo_edits: &mut BTreeMap<Vec<u8>, Option<Vec<u8>>>,
) -> Result<(CrystallizeReport, Vec<ProposalInput>), String> {
    let extractor_id = "rule_v1";
    let search_hits = search_bm25(tree, cas, query, budget_docs.saturating_mul(3).max(5), clearance)?;
    let source_hits: Vec<SearchHit> = search_hits
        .into_iter()
        .filter(|h| h.doc_kind == "source")
        .take(budget_docs)
        .collect();

    let mut hits = Vec::new();
    let mut proposals = Vec::new();
    let mut cache_hits = 0usize;

    for sh in &source_hits {
        let Some(src) = load_source(tree, &sh.doc_id)? else {
            continue;
        };
        if src.content_hash.is_zero() || !cas.has(&src.content_hash) {
            continue;
        }
        let cache_key = format!("crys/{}\0{}", src.content_hash.to_hex(), extractor_id);
        let (extracted, was_cached) = match tree.get(cache_key.as_bytes())? {
            Some(bytes) => {
                cache_hits += 1;
                let s = std::str::from_utf8(&bytes).map_err(|e| e.to_string())?;
                (parse_cached_extractions(&Json::parse(s)?)?, true)
            }
            None => {
                let raw_bytes = cas.get(&src.content_hash)?;
                let text = String::from_utf8_lossy(&raw_bytes).to_string();
                let ex = run_rule_extractor(&text);
                let serialized = Json::Array(ex.iter().map(|e| e.to_json()).collect())
                    .to_compact_string()
                    .into_bytes();
                memo_edits.insert(cache_key.into_bytes(), Some(serialized));
                (ex, false)
            }
        };

        for ex in extracted {
            let claim = format!(
                "{} {} {} {}.",
                ex.entity,
                ex.attribute,
                if ex.polarity == Polarity::Positive {
                    "is"
                } else {
                    "is not"
                },
                ex.value
            );
            let proposal = ProposalInput {
                entity: ex.entity.clone(),
                attribute: ex.attribute.clone(),
                value: ex.value.clone(),
                polarity: ex.polarity,
                claim,
                particulars: Some(format!(
                    "Crystallized lazily by {} from {}",
                    extractor_id, src.id
                )),
                kind: "crystallized".to_string(),
                provenance: Provenance::Recorded,
                grounding: EvidenceGrounding::FullQuote {
                    quote: ex.quote.clone(),
                    source_line: format!("Source: {} ({})", src.url, src.name),
                },
                source_ids: vec![src.id.clone()],
                source_date: src.source_date.clone(),
                source_timestamp: None,
                feature_version: None,
                valid_window: ValidWindow::default(),
                properties: BTreeMap::new(),
                key_spec: None,
                derived_from: Vec::new(),
                // Automatically inherit source artifact's confidentiality lattice!
                confidentiality: src.confidentiality.clone(),
                lane: CommitLane::Lane2Governed,
                hedged: TriState::Unattested,
                approval_id: None,
            };
            proposals.push(proposal);
            hits.push(CrystallizeHit {
                source_id: src.id.clone(),
                artifact_hash: src.content_hash.short(),
                cache_hit: was_cached,
                entity: ex.entity,
                attribute: ex.attribute,
                value: ex.value,
                polarity: ex.polarity,
                hedged_cue: ex.hedged_cue,
                quote: ex.quote,
                staged_assertion_id: None,
            });
        }
    }

    Ok((
        CrystallizeReport {
            query: query.to_string(),
            budget_docs,
            docs_scanned: source_hits.len(),
            cache_hits,
            hits,
        },
        proposals,
    ))
}

#[derive(Clone, Debug)]
struct ExtractedFact {
    entity: String,
    attribute: String,
    value: Value,
    polarity: Polarity,
    hedged_cue: bool,
    quote: String,
}

impl ExtractedFact {
    fn to_json(&self) -> Json {
        Json::obj(vec![
            ("attribute", Json::str(&self.attribute)),
            ("entity", Json::str(&self.entity)),
            ("hedged_cue", Json::Bool(self.hedged_cue)),
            ("polarity", Json::str(self.polarity.as_str())),
            ("quote", Json::str(&self.quote)),
            ("value", self.value.to_json()),
        ])
    }
}

fn parse_cached_extractions(j: &Json) -> Result<Vec<ExtractedFact>, String> {
    let mut out = Vec::new();
    if let Some(arr) = j.as_array() {
        for item in arr {
            out.push(ExtractedFact {
                entity: item
                    .get("entity")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                attribute: item
                    .get("attribute")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                value: Value::from_json(item.get("value").unwrap_or(&Json::Null))?,
                polarity: Polarity::parse(
                    item.get("polarity")
                        .and_then(|v| v.as_str())
                        .unwrap_or("positive"),
                )?,
                hedged_cue: item
                    .get("hedged_cue")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
                quote: item
                    .get("quote")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            });
        }
    }
    Ok(out)
}

/// Deterministic zero-dependency structured span extractor for progressive crystallization.
/// Recognizes patterns like:
///   - `entity.attr: value` or `entity.attr = value`
///   - `entity.attr is [not] value` / `entity.attr may be value`
fn run_rule_extractor(text: &str) -> Vec<ExtractedFact> {
    let mut out = Vec::new();
    for raw_line in text.lines() {
        for sentence in split_sentences(raw_line) {
            let trimmed = sentence.trim().trim_end_matches('.');
            if trimmed.len() < 5 {
                continue;
            }
            if let Some(fact) = parse_sentence_fact(trimmed) {
                out.push(fact);
            }
        }
    }
    out
}

/// Split a line into sentences without breaking `entity.attr` identifiers or decimal numbers.
fn split_sentences(line: &str) -> Vec<&str> {
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'.' {
            let at_end = i + 1 == bytes.len();
            let followed_by_ws = !at_end && bytes[i + 1].is_ascii_whitespace();
            if at_end || followed_by_ws {
                out.push(&line[start..=i]);
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                start = i;
                continue;
            }
        }
        i += 1;
    }
    if start < bytes.len() {
        out.push(&line[start..]);
    }
    out
}

fn parse_sentence_fact(sentence: &str) -> Option<ExtractedFact> {
    let lower = sentence.to_ascii_lowercase();
    let hedged_cue = lower.contains(" may ")
        || lower.contains(" might ")
        || lower.contains(" reportedly ")
        || lower.contains(" estimated ");

    // Pattern 1: `<entity>.<attr> = <value>` or `<entity>.<attr>: <value>`
    for sep in ["=", ":"] {
        if let Some((lhs, rhs)) = sentence.split_once(sep) {
            let token = lhs
                .trim()
                .split_whitespace()
                .last()
                .unwrap_or("")
                .trim_start_matches('-');
            if let Some((ent, attr)) = split_entity_attr(token) {
                let raw_val = rhs.trim().trim_end_matches(';').trim();
                if !raw_val.is_empty() {
                    let (pol, val_str) = strip_negation(raw_val);
                    return Some(ExtractedFact {
                        entity: ent,
                        attribute: attr,
                        value: parse_inferred_value(val_str),
                        polarity: pol,
                        hedged_cue,
                        quote: sentence.to_string(),
                    });
                }
            }
        }
    }

    // Pattern 2: `<entity>.<attr> is [not] <value>` or `<entity>.<attr> may be <value>`
    for (marker, pol) in [
        (" is not ", Polarity::Negative),
        (" does not ", Polarity::Negative),
        (" may be ", Polarity::Positive),
        (" is ", Polarity::Positive),
    ] {
        if let Some((lhs, rhs)) = sentence.split_once(marker) {
            let token = lhs.split_whitespace().last().unwrap_or("");
            if let Some((ent, attr)) = split_entity_attr(token) {
                let val_str = rhs.trim();
                if !val_str.is_empty() {
                    return Some(ExtractedFact {
                        entity: ent,
                        attribute: attr,
                        value: parse_inferred_value(val_str),
                        polarity: pol,
                        hedged_cue,
                        quote: sentence.to_string(),
                    });
                }
            }
        }
    }

    let _ = ContentHash::ZERO;
    None
}

fn split_entity_attr(tok: &str) -> Option<(String, String)> {
    let (e, a) = tok.split_once('.')?;
    let is_ident = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    };
    if is_ident(e) && is_ident(a) {
        Some((e.to_string(), a.to_string()))
    } else {
        None
    }
}

fn strip_negation(s: &str) -> (Polarity, &str) {
    if let Some(rest) = s.strip_prefix("not ") {
        (Polarity::Negative, rest.trim())
    } else {
        (Polarity::Positive, s)
    }
}

fn parse_inferred_value(s: &str) -> Value {
    let cleaned = s.trim().trim_matches('"').trim_matches('\'');
    if cleaned.eq_ignore_ascii_case("true") {
        Value::Bool(true)
    } else if cleaned.eq_ignore_ascii_case("false") {
        Value::Bool(false)
    } else if let Ok(n) = cleaned.parse::<i64>() {
        Value::Int(n)
    } else if let Ok(f) = cleaned.parse::<f64>() {
        Value::Float(f)
    } else {
        Value::Str(cleaned.to_string())
    }
}

pub fn tokenize(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|w| w.len() >= 2)
        .map(|w| w.to_ascii_lowercase())
        .collect()
}

fn best_snippet(text: &str, terms: &[String]) -> String {
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        if terms.iter().any(|t| lower.contains(t.as_str())) {
            let t = line.trim();
            return if t.len() > 140 {
                format!("{}...", &t[..140])
            } else {
                t.to_string()
            };
        }
    }
    let t = text.trim();
    if t.len() > 140 {
        format!("{}...", &t[..140])
    } else {
        t.to_string()
    }
}
