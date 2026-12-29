//! Incremental Causal Truth Maintenance (TMS) & Standing Epistemic Watch Triggers.
//!
//! When an upstream assertion is superseded, rejected, hedged, or enters a dispute,
//! reverse-index BFS (`idx/dep/<upstream>\0<downstream>`) immediately propagates
//! `premise_tainted` to all transitive downstream derivations so stale conclusions
//! never masquerade as fresh truth.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::engine::resolver::{load_assertion, resolve, QueryContext};
use crate::json::Json;
use crate::model::{Verdict, WatchEvent, WatchSpec};
use crate::storage::ProllyTree;

#[derive(Clone, Debug)]
pub struct TaintReport {
    pub root_cause_id: String,
    pub reason: String,
    pub tainted_downstream: Vec<String>,
}

impl TaintReport {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("reason", Json::str(&self.reason)),
            ("root_cause_id", Json::str(&self.root_cause_id)),
            (
                "tainted_downstream",
                Json::Array(self.tainted_downstream.iter().map(Json::str).collect()),
            ),
        ])
    }
}

#[derive(Clone, Debug)]
pub struct LineageTrace {
    pub target_id: String,
    pub upstream_ancestors: Vec<String>,
    pub downstream_dependents: Vec<String>,
    pub premise_tainted: Option<String>,
}

impl LineageTrace {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            (
                "downstream_dependents",
                Json::Array(self.downstream_dependents.iter().map(Json::str).collect()),
            ),
            (
                "premise_tainted",
                self.premise_tainted
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
            ("target_id", Json::str(&self.target_id)),
            (
                "upstream_ancestors",
                Json::Array(self.upstream_ancestors.iter().map(Json::str).collect()),
            ),
        ])
    }
}

/// Propagate causal premise taint from `root_id` across all transitive downstream dependents,
/// writing updated assertions into `batch` atomically.
pub fn propagate_taint(
    tree: &ProllyTree,
    root_id: &str,
    reason: &str,
    batch: &mut BTreeMap<Vec<u8>, Option<Vec<u8>>>,
) -> Result<TaintReport, String> {
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut q: VecDeque<String> = VecDeque::new();
    let mut tainted = Vec::new();
    visited.insert(root_id.to_string());
    q.push_back(root_id.to_string());

    let taint_msg = format!("upstream {} {}", root_id, reason);

    while let Some(cur) = q.pop_front() {
        let prefix = format!("idx/dep/{}\0", cur);
        for (k, _) in tree.scan_prefix(prefix.as_bytes())? {
            if let Some(child_bytes) = k.strip_prefix(prefix.as_bytes()) {
                let child_id = String::from_utf8_lossy(child_bytes).to_string();
                if visited.insert(child_id.clone()) {
                    if let Some(mut child) = load_assertion(tree, &child_id)? {
                        child.premise_tainted = Some(taint_msg.clone());
                        let key = format!("a/{}", child.id).into_bytes();
                        let val = child.to_json().to_compact_string().into_bytes();
                        batch.insert(key, Some(val));
                        tainted.push(child_id.clone());
                    }
                    q.push_back(child_id);
                }
            }
        }
    }

    Ok(TaintReport {
        root_cause_id: root_id.to_string(),
        reason: reason.to_string(),
        tainted_downstream: tainted,
    })
}

/// Trace both upstream provenance ancestors and downstream causal blast radius for an assertion.
pub fn trace_lineage(tree: &ProllyTree, id: &str) -> Result<LineageTrace, String> {
    let target = load_assertion(tree, id)?
        .ok_or_else(|| format!("assertion '{}' not found", id))?;

    // Upstream BFS
    let mut up_seen = BTreeSet::new();
    let mut up_q = VecDeque::new();
    for p in &target.derived_from {
        if up_seen.insert(p.clone()) {
            up_q.push_back(p.clone());
        }
    }
    let mut upstream = Vec::new();
    while let Some(cur) = up_q.pop_front() {
        upstream.push(cur.clone());
        if let Some(a) = load_assertion(tree, &cur)? {
            for p in a.derived_from {
                if up_seen.insert(p.clone()) {
                    up_q.push_back(p);
                }
            }
        }
    }

    // Downstream BFS via reverse index
    let mut down_seen = BTreeSet::new();
    let mut down_q = VecDeque::new();
    down_seen.insert(id.to_string());
    down_q.push_back(id.to_string());
    let mut downstream = Vec::new();
    while let Some(cur) = down_q.pop_front() {
        let prefix = format!("idx/dep/{}\0", cur);
        for (k, _) in tree.scan_prefix(prefix.as_bytes())? {
            if let Some(child_bytes) = k.strip_prefix(prefix.as_bytes()) {
                let child_id = String::from_utf8_lossy(child_bytes).to_string();
                if down_seen.insert(child_id.clone()) {
                    downstream.push(child_id.clone());
                    down_q.push_back(child_id);
                }
            }
        }
    }

    Ok(LineageTrace {
        target_id: id.to_string(),
        upstream_ancestors: upstream,
        downstream_dependents: downstream,
        premise_tainted: target.premise_tainted,
    })
}

/// Evaluate standing reactive triggers (`WATCH`) affected by `(entity, attribute)`.
/// Fires ONLY on genuine epistemic verdict transitions (never redundant writes).
pub fn evaluate_watches(
    tree: &ProllyTree,
    touched_entity: &str,
    touched_attr: &str,
    trigger_row: &str,
    ctx: &QueryContext,
    batch: &mut BTreeMap<Vec<u8>, Option<Vec<u8>>>,
) -> Result<Vec<WatchEvent>, String> {
    let mut fired = Vec::new();
    let empty_props = BTreeMap::new();
    for (_, val) in tree.scan_prefix(b"watch/")? {
        let s = std::str::from_utf8(&val).map_err(|e| e.to_string())?;
        let mut spec = WatchSpec::from_json(&Json::parse(s)?)?;
        let ent_match = spec.entity == "*" || spec.entity == touched_entity;
        let attr_match = spec.attribute == "*" || spec.attribute == touched_attr;
        if !ent_match || !attr_match {
            continue;
        }
        let res = resolve(tree, touched_entity, touched_attr, None, &empty_props, ctx)?;
        let prev = spec.last_verdict.as_deref().and_then(parse_verdict);
        if prev != Some(res.verdict) {
            spec.last_verdict = Some(res.verdict.as_str().to_string());
            spec.events_fired += 1;
            let k = format!("watch/{}", spec.id).into_bytes();
            let v = spec.to_json().to_compact_string().into_bytes();
            batch.insert(k, Some(v));
            fired.push(WatchEvent {
                watch_id: spec.id,
                entity: touched_entity.to_string(),
                attribute: touched_attr.to_string(),
                from_verdict: prev,
                to_verdict: res.verdict,
                trigger_row: trigger_row.to_string(),
            });
        }
    }
    Ok(fired)
}

fn parse_verdict(s: &str) -> Option<Verdict> {
    match s {
        "YES" => Some(Verdict::Yes),
        "NO" => Some(Verdict::No),
        "DISPUTED" => Some(Verdict::Disputed),
        "HEDGED" => Some(Verdict::Hedged),
        "NEEDS_RECHECK" => Some(Verdict::NeedsRecheck),
        "NOT_STATED" => Some(Verdict::NotStated),
        "HYPOTHETICAL" => Some(Verdict::Hypothetical),
        _ => None,
    }
}
