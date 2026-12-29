//! Uncertainty-Preserving Relational Algebra & Provenance Semiring Aggregations.
//!
//! Unlike SQL (which silently outputs fake-precise numbers over disputed/incomplete data)
//! and unlike strict KB specs (which ban math altogether), WitnessDB computes exact
//! epistemic intervals, hedge deltas, open/closed bounds, and confidentiality joins.

use std::collections::{BTreeMap, BTreeSet};

use crate::json::Json;
use crate::model::{Confidentiality, Value, Verdict, Warning};
use crate::engine::resolver::{
    load_all_assertions, load_completeness_witnesses, resolve, QueryContext,
};
use crate::storage::ProllyTree;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AggOp {
    Count,
    Sum,
    Min,
    Max,
    Avg,
}

impl AggOp {
    pub fn as_str(&self) -> &'static str {
        match self {
            AggOp::Count => "COUNT",
            AggOp::Sum => "SUM",
            AggOp::Min => "MIN",
            AggOp::Max => "MAX",
            AggOp::Avg => "AVG",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BoundKind {
    /// Scope closed by an active unhedged CompletenessWitness.
    Exact { witness_id: String },
    /// Open world: unrecorded entities may exist, so confirmed value is a lower bound (for Count/Sum).
    OpenWorldLowerBound,
}

impl BoundKind {
    pub fn to_json(&self) -> Json {
        match self {
            BoundKind::Exact { witness_id } => Json::obj(vec![
                ("kind", Json::str("exact")),
                ("witness_id", Json::str(witness_id)),
            ]),
            BoundKind::OpenWorldLowerBound => {
                Json::obj(vec![("kind", Json::str("open_world_lower_bound"))])
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct SemiringAggregate {
    pub op: AggOp,
    pub target_attr: String,
    pub confirmed_count: usize,
    pub confirmed_value: Option<f64>,
    pub disputed_groups: usize,
    pub interval_min: Option<f64>,
    pub interval_max: Option<f64>,
    pub hedged_count: usize,
    pub hedged_delta: f64,
    pub bound: BoundKind,
    pub confidentiality: Confidentiality,
    pub proof_rows: Vec<String>,
    pub warnings: Vec<Warning>,
}

impl SemiringAggregate {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("bound", self.bound.to_json()),
            ("confidentiality", self.confidentiality.to_json()),
            ("confirmed_count", Json::Int(self.confirmed_count as i64)),
            (
                "confirmed_value",
                self.confirmed_value.map(Json::Float).unwrap_or(Json::Null),
            ),
            ("disputed_groups", Json::Int(self.disputed_groups as i64)),
            ("hedged_count", Json::Int(self.hedged_count as i64)),
            ("hedged_delta", Json::Float(self.hedged_delta)),
            (
                "interval_max",
                self.interval_max.map(Json::Float).unwrap_or(Json::Null),
            ),
            (
                "interval_min",
                self.interval_min.map(Json::Float).unwrap_or(Json::Null),
            ),
            ("op", Json::str(self.op.as_str())),
            (
                "proof_rows",
                Json::Array(self.proof_rows.iter().map(Json::str).collect()),
            ),
            ("target_attr", Json::str(&self.target_attr)),
            (
                "warnings",
                Json::Array(self.warnings.iter().map(|w| w.to_json()).collect()),
            ),
        ])
    }
}

/// Evaluate an uncertainty-preserving aggregate over all entities matching optional `where_eq`
/// filters (`attr == value`) on their resolved `target_attr`.
pub fn aggregate_semiring(
    tree: &ProllyTree,
    op: AggOp,
    target_attr: &str,
    where_filters: &[(String, Value)],
    scope_props: &BTreeMap<String, Value>,
    ctx: &QueryContext,
) -> Result<SemiringAggregate, String> {
    let all = load_all_assertions(tree)?;
    let mut candidate_entities: BTreeSet<String> = BTreeSet::new();
    for a in &all {
        if a.attribute == target_attr {
            candidate_entities.insert(a.entity.clone());
        }
    }

    let mut conf_join = Confidentiality::public();
    let mut proof_rows = Vec::new();
    let mut warnings = Vec::new();

    let mut confirmed_nums: Vec<f64> = Vec::new();
    let mut disputed_ranges: Vec<(f64, f64)> = Vec::new();
    let mut hedged_nums: Vec<f64> = Vec::new();

    for entity in candidate_entities {
        // Check WHERE filters via epistemic resolver!
        // Only entities whose filter predicates resolve to YES (or Hypothetical positive) qualify.
        let mut passes = true;
        for (f_attr, f_val) in where_filters {
            let f_res = resolve(tree, &entity, f_attr, Some(f_val), scope_props, ctx)?;
            conf_join = conf_join.join(&f_res.confidentiality);
            if !matches!(f_res.verdict, Verdict::Yes | Verdict::Hypothetical)
                || f_res.values.is_empty()
            {
                passes = false;
                break;
            }
            for c in &f_res.cited {
                if !proof_rows.contains(&c.id) {
                    proof_rows.push(c.id.clone());
                }
            }
        }
        if !passes {
            continue;
        }

        let res = resolve(tree, &entity, target_attr, None, scope_props, ctx)?;
        conf_join = conf_join.join(&res.confidentiality);
        warnings.extend(res.warnings.clone());

        match res.verdict {
            Verdict::Yes | Verdict::Hypothetical if res.disputed_sides.is_empty() => {
                for c in &res.cited {
                    if !proof_rows.contains(&c.id) {
                        proof_rows.push(c.id.clone());
                    }
                }
                if op == AggOp::Count {
                    confirmed_nums.push(1.0);
                } else {
                    for v in &res.values {
                        if let Some(x) = v.as_f64() {
                            confirmed_nums.push(x);
                        }
                    }
                }
            }
            Verdict::Disputed | Verdict::Hypothetical if !res.disputed_sides.is_empty() => {
                let mut side_vals = Vec::new();
                for side in &res.disputed_sides {
                    if !proof_rows.contains(&side.id) {
                        proof_rows.push(side.id.clone());
                    }
                    if op == AggOp::Count {
                        side_vals.push(1.0);
                    } else if let Some(x) = side.value.as_f64() {
                        side_vals.push(x);
                    }
                }
                if let (Some(&lo), Some(&hi)) = (
                    side_vals.iter().min_by(|a, b| a.total_cmp(b)),
                    side_vals.iter().max_by(|a, b| a.total_cmp(b)),
                ) {
                    disputed_ranges.push((lo, hi));
                }
            }
            Verdict::Hedged => {
                for h in &res.hedged_rows {
                    if !proof_rows.contains(&h.id) {
                        proof_rows.push(h.id.clone());
                    }
                    if op == AggOp::Count {
                        hedged_nums.push(1.0);
                    } else if let Some(x) = h.value.as_f64() {
                        hedged_nums.push(x);
                    }
                }
            }
            Verdict::NeedsRecheck => {
                for c in &res.cited {
                    if !proof_rows.contains(&c.id) {
                        proof_rows.push(c.id.clone());
                    }
                    if op == AggOp::Count {
                        hedged_nums.push(1.0);
                    } else if let Some(x) = c.value.as_f64() {
                        hedged_nums.push(x);
                    }
                }
            }
            _ => {}
        }
    }

    // Check whether an active CompletenessWitness closes this scope.
    let witnesses = load_completeness_witnesses(tree)?;
    let bound = match witnesses
        .iter()
        .find(|w| w.covers(None, Some(target_attr), scope_props))
    {
        Some(w) => BoundKind::Exact {
            witness_id: w.id.clone(),
        },
        None => BoundKind::OpenWorldLowerBound,
    };

    let confirmed_count = confirmed_nums.len();
    let disputed_groups = disputed_ranges.len();
    let hedged_count = hedged_nums.len();
    let hedged_delta: f64 = hedged_nums.iter().sum();

    let (confirmed_value, interval_min, interval_max) = match op {
        AggOp::Count => {
            let base = confirmed_count as f64;
            let total = base + disputed_groups as f64;
            (Some(base), Some(base), Some(total))
        }
        AggOp::Sum => {
            let base: f64 = confirmed_nums.iter().sum();
            let d_min: f64 = disputed_ranges.iter().map(|(lo, _)| *lo).sum();
            let d_max: f64 = disputed_ranges.iter().map(|(_, hi)| *hi).sum();
            (Some(base), Some(base + d_min), Some(base + d_max))
        }
        AggOp::Min => {
            let base = confirmed_nums.iter().copied().reduce(f64::min);
            let lo = base
                .into_iter()
                .chain(disputed_ranges.iter().map(|(l, _)| *l))
                .reduce(f64::min);
            let hi = base
                .into_iter()
                .chain(disputed_ranges.iter().map(|(_, h)| *h))
                .reduce(f64::min);
            (base, lo, hi)
        }
        AggOp::Max => {
            let base = confirmed_nums.iter().copied().reduce(f64::max);
            let lo = base
                .into_iter()
                .chain(disputed_ranges.iter().map(|(l, _)| *l))
                .reduce(f64::max);
            let hi = base
                .into_iter()
                .chain(disputed_ranges.iter().map(|(_, h)| *h))
                .reduce(f64::max);
            (base, lo, hi)
        }
        AggOp::Avg => {
            let base_sum: f64 = confirmed_nums.iter().sum();
            let base_avg = if confirmed_count > 0 {
                Some(base_sum / confirmed_count as f64)
            } else {
                None
            };
            let total_n = confirmed_count + disputed_groups;
            if total_n > 0 {
                let d_min: f64 = disputed_ranges.iter().map(|(lo, _)| *lo).sum();
                let d_max: f64 = disputed_ranges.iter().map(|(_, hi)| *hi).sum();
                (
                    base_avg,
                    Some((base_sum + d_min) / total_n as f64),
                    Some((base_sum + d_max) / total_n as f64),
                )
            } else {
                (None, None, None)
            }
        }
    };

    Ok(SemiringAggregate {
        op,
        target_attr: target_attr.to_string(),
        confirmed_count,
        confirmed_value,
        disputed_groups,
        interval_min,
        interval_max,
        hedged_count,
        hedged_delta,
        bound,
        confidentiality: conf_join,
        proof_rows,
        warnings,
    })
}
