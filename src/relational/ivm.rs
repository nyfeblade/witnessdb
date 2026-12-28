//! Real DBSP / Z-Set Incremental View Maintenance (IVM) & Cross-Table Commit Invariants.
//!
//! Instead of recomputing joins, GROUP BY aggregates, and business invariants from scratch
//! in O(N) on every read or commit, mutations emit signed Z-set deltas (`+1` insert, `-1` delete)
//! that flow through standing incremental operators in O(|delta|):
//! - `IncrementalEquiJoin`: exact bilinear DBSP formula Δ(L ⋈ R) = (ΔL ⋈ R_old) + (L_old ⋈ ΔR) + (ΔL ⋈ ΔR)
//!   with automatic confidentiality lattice join (L_left ⊔ L_right).
//! - `IncrementalGroupByAgg`: O(1)/O(log G) maintenance of COUNT, SUM, MIN, MAX, AVG *plus*
//!   Provenance Semiring disputed intervals `[interval_min, interval_max]`, provisional deltas,
//!   and reference-counted confidentiality lattice joins (supporting exact deletions!).
//! - `IvmInvariant`: O(|delta|) commit-time cross-row/cross-table invariant checks (e.g.,
//!   `SUM(ledger.amount) >= 0` for every account_id) without scanning the full table.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};

use crate::json::Json;
use crate::model::{Confidentiality, Label};
use crate::relational::codec::{BinaryRow, Cell, Scalar};
use crate::relational::schema::TableCatalogEntry;

/// Total-ordered f64 wrapper for exact O(log G) incremental MIN/MAX multisets.
#[derive(Clone, Copy, Debug)]
pub struct OrderedF64(pub f64);

impl PartialEq for OrderedF64 {
    fn eq(&self, other: &Self) -> bool {
        self.0.total_cmp(&other.0) == Ordering::Equal
    }
}
impl Eq for OrderedF64 {}
impl PartialOrd for OrderedF64 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for OrderedF64 {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.total_cmp(&other.0)
    }
}

/// Signed integer multiset (Z-Set) forming an Abelian group under addition.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ZSet<K: Ord> {
    pub weights: BTreeMap<K, i64>,
}

impl<K: Ord> ZSet<K> {
    pub fn new() -> Self {
        Self {
            weights: BTreeMap::new(),
        }
    }

    pub fn add(&mut self, key: K, weight: i64) {
        if weight == 0 {
            return;
        }
        let next = self.weights.get(&key).copied().unwrap_or(0) + weight;
        if next == 0 {
            self.weights.remove(&key);
        } else {
            self.weights.insert(key, next);
        }
    }

    pub fn len(&self) -> usize {
        self.weights.len()
    }

    pub fn is_empty(&self) -> bool {
        self.weights.is_empty()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IvmAggKind {
    Count,
    Sum,
    Min,
    Max,
    Avg,
}

impl IvmAggKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            IvmAggKind::Count => "count",
            IvmAggKind::Sum => "sum",
            IvmAggKind::Min => "min",
            IvmAggKind::Max => "max",
            IvmAggKind::Avg => "avg",
        }
    }
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "count" => Ok(IvmAggKind::Count),
            "sum" => Ok(IvmAggKind::Sum),
            "min" => Ok(IvmAggKind::Min),
            "max" => Ok(IvmAggKind::Max),
            "avg" => Ok(IvmAggKind::Avg),
            _ => Err(format!("unknown IvmAggKind '{}'", s)),
        }
    }
}

#[derive(Clone, Debug)]
pub enum IvmViewKind {
    EquiJoin {
        left_table: String,
        left_col: String,
        right_table: String,
        right_col: String,
    },
    GroupByAgg {
        table: String,
        group_col: String,
        agg_col: String,
        agg_kind: IvmAggKind,
    },
}

impl IvmViewKind {
    pub fn to_json(&self) -> Json {
        match self {
            IvmViewKind::EquiJoin {
                left_table,
                left_col,
                right_table,
                right_col,
            } => Json::obj(vec![
                ("kind", Json::str("equi_join")),
                ("left_col", Json::str(left_col)),
                ("left_table", Json::str(left_table)),
                ("right_col", Json::str(right_col)),
                ("right_table", Json::str(right_table)),
            ]),
            IvmViewKind::GroupByAgg {
                table,
                group_col,
                agg_col,
                agg_kind,
            } => Json::obj(vec![
                ("agg_col", Json::str(agg_col)),
                ("agg_kind", Json::str(agg_kind.as_str())),
                ("group_col", Json::str(group_col)),
                ("kind", Json::str("group_by")),
                ("table", Json::str(table)),
            ]),
        }
    }

    pub fn from_json(j: &Json) -> Result<Self, String> {
        let gs = |k: &str| {
            j.get(k)
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .ok_or_else(|| format!("missing view field '{}'", k))
        };
        match gs("kind")?.as_str() {
            "equi_join" => Ok(IvmViewKind::EquiJoin {
                left_table: gs("left_table")?,
                left_col: gs("left_col")?,
                right_table: gs("right_table")?,
                right_col: gs("right_col")?,
            }),
            "group_by" => Ok(IvmViewKind::GroupByAgg {
                table: gs("table")?,
                group_col: gs("group_col")?,
                agg_col: gs("agg_col")?,
                agg_kind: IvmAggKind::parse(&gs("agg_kind")?)?,
            }),
            other => Err(format!("unknown IVM view kind '{}'", other)),
        }
    }
}

/// Exact incremental Provenance Semiring aggregate state for one group key!
#[derive(Clone, Debug, Default)]
pub struct GroupSemiringState {
    pub group_key: Option<Scalar>,
    pub confirmed_count: i64,
    pub confirmed_sum: f64,
    pub min_max_bag: BTreeMap<OrderedF64, i64>,
    pub disputed_count: i64,
    pub disputed_min_sum: f64,
    pub disputed_max_sum: f64,
    pub provisional_count: i64,
    pub provisional_sum: f64,
    pub unknown_count: i64,
    pub conf_refcounts: BTreeMap<Label, i64>,
}

impl GroupSemiringState {
    pub fn apply_row(&mut self, cell: &Cell, conf: &Confidentiality, weight: i64) {
        let w = weight as f64;
        for lbl in conf.labels() {
            let next = self.conf_refcounts.get(lbl).copied().unwrap_or(0) + weight;
            if next <= 0 {
                self.conf_refcounts.remove(lbl);
            } else {
                self.conf_refcounts.insert(lbl.clone(), next);
            }
        }
        match cell {
            Cell::Known(s) => {
                if let Some(x) = s.as_f64() {
                    self.confirmed_count += weight;
                    self.confirmed_sum += w * x;
                    let key = OrderedF64(x);
                    let next = self.min_max_bag.get(&key).copied().unwrap_or(0) + weight;
                    if next <= 0 {
                        self.min_max_bag.remove(&key);
                    } else {
                        self.min_max_bag.insert(key, next);
                    }
                } else {
                    // Non-numeric known cell still counts for COUNT(*)
                    self.confirmed_count += weight;
                }
            }
            Cell::Disputed(vals) => {
                let nums: Vec<f64> = vals.iter().filter_map(|v| v.as_f64()).collect();
                self.disputed_count += weight;
                if let (Some(&lo), Some(&hi)) = (
                    nums.iter().min_by(|a, b| a.total_cmp(b)),
                    nums.iter().max_by(|a, b| a.total_cmp(b)),
                ) {
                    self.disputed_min_sum += w * lo;
                    self.disputed_max_sum += w * hi;
                }
            }
            Cell::Provisional(s) => {
                self.provisional_count += weight;
                if let Some(x) = s.as_f64() {
                    self.provisional_sum += w * x;
                }
            }
            Cell::Unknown | Cell::Refuted => {
                self.unknown_count += weight;
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.confirmed_count == 0
            && self.disputed_count == 0
            && self.provisional_count == 0
            && self.unknown_count == 0
    }

    pub fn min_confirmed(&self) -> Option<f64> {
        self.min_max_bag.keys().next().map(|k| k.0)
    }

    pub fn max_confirmed(&self) -> Option<f64> {
        self.min_max_bag.keys().next_back().map(|k| k.0)
    }

    pub fn avg_confirmed(&self) -> Option<f64> {
        if self.confirmed_count > 0 {
            Some(self.confirmed_sum / self.confirmed_count as f64)
        } else {
            None
        }
    }

    pub fn interval_sum_min(&self) -> f64 {
        self.confirmed_sum + self.disputed_min_sum
    }

    pub fn interval_sum_max(&self) -> f64 {
        self.confirmed_sum + self.disputed_max_sum
    }

    pub fn confidentiality(&self) -> Confidentiality {
        Confidentiality::from_labels(self.conf_refcounts.keys().cloned())
    }

    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("confidentiality", self.confidentiality().to_json()),
            ("confirmed_count", Json::Int(self.confirmed_count)),
            ("confirmed_sum", Json::Float(self.confirmed_sum)),
            ("disputed_count", Json::Int(self.disputed_count)),
            (
                "group_key",
                self.group_key
                    .as_ref()
                    .map(|s| s.to_json())
                    .unwrap_or(Json::Null),
            ),
            ("interval_max", Json::Float(self.interval_sum_max())),
            ("interval_min", Json::Float(self.interval_sum_min())),
            (
                "max",
                self.max_confirmed().map(Json::Float).unwrap_or(Json::Null),
            ),
            (
                "min",
                self.min_confirmed().map(Json::Float).unwrap_or(Json::Null),
            ),
            ("provisional_count", Json::Int(self.provisional_count)),
            ("provisional_sum", Json::Float(self.provisional_sum)),
        ])
    }
}

/// Standing incremental cross-row / cross-table invariant checked in O(|delta|) at commit time!
#[derive(Clone, Debug)]
pub struct IvmInvariant {
    pub name: String,
    pub view_name: String,
    /// Minimum allowed `interval_sum_min` (checks confirmed + worst-case disputed bound!).
    pub min_sum: Option<f64>,
    pub max_sum: Option<f64>,
    pub max_count: Option<i64>,
}

impl IvmInvariant {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("max_count", self.max_count.map(Json::Int).unwrap_or(Json::Null)),
            ("max_sum", self.max_sum.map(Json::Float).unwrap_or(Json::Null)),
            ("min_sum", self.min_sum.map(Json::Float).unwrap_or(Json::Null)),
            ("name", Json::str(&self.name)),
            ("view_name", Json::str(&self.view_name)),
        ])
    }

    pub fn from_json(j: &Json) -> Result<Self, String> {
        Ok(Self {
            name: j
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or("missing invariant.name")?
                .to_string(),
            view_name: j
                .get("view_name")
                .and_then(|v| v.as_str())
                .ok_or("missing invariant.view_name")?
                .to_string(),
            min_sum: j.get("min_sum").and_then(|v| v.as_f64()),
            max_sum: j.get("max_sum").and_then(|v| v.as_f64()),
            max_count: j.get("max_count").and_then(|v| v.as_i64()),
        })
    }
}

#[derive(Clone, Debug)]
pub struct IvmDeltaEvent {
    pub view_name: String,
    pub keys_changed: usize,
}

#[derive(Clone, Debug)]
pub struct IvmViewStats {
    pub name: String,
    pub rows_materialized: usize,
    pub total_deltas_processed: u64,
}

/// Row-level Z-set delta emitted by one table mutation (`+1` insert, `-1` delete).
#[derive(Clone, Debug)]
pub struct RowDelta {
    pub table: String,
    pub pk_bytes: Vec<u8>,
    pub row: BinaryRow,
    pub weight: i64, // +1 or -1
}

/// Materialized joined pair with automatic confidentiality lattice join.
#[derive(Clone, Debug, PartialEq)]
pub struct JoinedTuple {
    pub left_pk: Vec<u8>,
    pub right_pk: Vec<u8>,
    pub left_row: BinaryRow,
    pub right_row: BinaryRow,
    pub confidentiality: Confidentiality,
}

struct EquiJoinState {
    left_table: String,
    left_col: String,
    right_table: String,
    right_col: String,
    /// join_key_bytes -> (pk_bytes -> BinaryRow)
    left_index: HashMap<Vec<u8>, HashMap<Vec<u8>, BinaryRow>>,
    right_index: HashMap<Vec<u8>, HashMap<Vec<u8>, BinaryRow>>,
    /// Materialized output: (left_pk, right_pk) -> JoinedTuple
    output: BTreeMap<(Vec<u8>, Vec<u8>), JoinedTuple>,
    deltas_processed: u64,
}

struct GroupByState {
    table: String,
    group_col: String,
    agg_col: String,
    agg_kind: IvmAggKind,
    /// encoded_group_key -> GroupSemiringState
    groups: BTreeMap<Vec<u8>, GroupSemiringState>,
    deltas_processed: u64,
}

enum ViewRuntime {
    EquiJoin(EquiJoinState),
    GroupBy(GroupByState),
}

pub struct IvmEngine {
    views: BTreeMap<String, ViewRuntime>,
    invariants: Vec<IvmInvariant>,
    pub recent_events: Vec<IvmDeltaEvent>,
}

impl Default for IvmEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl IvmEngine {
    pub fn new() -> Self {
        Self {
            views: BTreeMap::new(),
            invariants: Vec::new(),
            recent_events: Vec::new(),
        }
    }

    pub fn register_equi_join(
        &mut self,
        name: impl Into<String>,
        left_table: impl Into<String>,
        left_col: impl Into<String>,
        right_table: impl Into<String>,
        right_col: impl Into<String>,
        initial_left: Vec<(Vec<u8>, BinaryRow)>,
        initial_right: Vec<(Vec<u8>, BinaryRow)>,
        catalogs: &HashMap<String, TableCatalogEntry>,
    ) -> Result<(), String> {
        let name = name.into();
        let lt = left_table.into();
        let lc = left_col.into();
        let rt = right_table.into();
        let rc = right_col.into();

        let mut state = EquiJoinState {
            left_table: lt.clone(),
            left_col: lc,
            right_table: rt.clone(),
            right_col: rc,
            left_index: HashMap::new(),
            right_index: HashMap::new(),
            output: BTreeMap::new(),
            deltas_processed: 0,
        };

        let mut init_deltas = Vec::with_capacity(initial_left.len() + initial_right.len());
        for (pk, row) in initial_left {
            init_deltas.push(RowDelta {
                table: lt.clone(),
                pk_bytes: pk,
                row,
                weight: 1,
            });
        }
        for (pk, row) in initial_right {
            init_deltas.push(RowDelta {
                table: rt.clone(),
                pk_bytes: pk,
                row,
                weight: 1,
            });
        }
        apply_equi_join_deltas(&mut state, &init_deltas, catalogs)?;
        self.views.insert(name, ViewRuntime::EquiJoin(state));
        Ok(())
    }

    pub fn register_group_by(
        &mut self,
        name: impl Into<String>,
        table: impl Into<String>,
        group_col: impl Into<String>,
        agg_col: impl Into<String>,
        agg_kind: IvmAggKind,
        initial_rows: Vec<(Vec<u8>, BinaryRow)>,
        catalogs: &HashMap<String, TableCatalogEntry>,
    ) -> Result<(), String> {
        let name = name.into();
        let tbl = table.into();
        let mut state = GroupByState {
            table: tbl.clone(),
            group_col: group_col.into(),
            agg_col: agg_col.into(),
            agg_kind,
            groups: BTreeMap::new(),
            deltas_processed: 0,
        };
        let init_deltas: Vec<RowDelta> = initial_rows
            .into_iter()
            .map(|(pk, row)| RowDelta {
                table: tbl.clone(),
                pk_bytes: pk,
                row,
                weight: 1,
            })
            .collect();
        apply_group_by_deltas(&mut state, &init_deltas, catalogs)?;
        self.views.insert(name, ViewRuntime::GroupBy(state));
        Ok(())
    }

    pub fn add_invariant(&mut self, inv: IvmInvariant) -> Result<(), String> {
        if !self.views.contains_key(&inv.view_name) {
            return Err(format!("IVM view '{}' does not exist", inv.view_name));
        }
        self.invariants.push(inv);
        Ok(())
    }

    /// Speculatively evaluate all registered invariants ONLY for groups touched by `deltas` (O(|delta|)!).
    /// Rejects violating commits before touching storage!
    pub fn validate_invariants(
        &self,
        deltas: &[RowDelta],
        catalogs: &HashMap<String, TableCatalogEntry>,
    ) -> Result<(), String> {
        if self.invariants.is_empty() || deltas.is_empty() {
            return Ok(());
        }
        for inv in &self.invariants {
            let Some(ViewRuntime::GroupBy(gb)) = self.views.get(&inv.view_name) else {
                continue;
            };
            let Some(cat) = catalogs.get(&gb.table) else {
                continue;
            };
            let schema = cat.latest_schema();
            let Some(g_idx) = schema.col_index(&gb.group_col) else {
                continue;
            };
            let Some(a_idx) = schema.col_index(&gb.agg_col) else {
                continue;
            };

            // Clone ONLY the affected groups (O(|delta|), never the whole view!)
            let mut touched: BTreeMap<Vec<u8>, GroupSemiringState> = BTreeMap::new();
            for d in deltas {
                if d.table != gb.table {
                    continue;
                }
                let proj = cat.project_row(&d.row, cat.latest_version)?;
                let g_scalar = match proj.cells.get(g_idx) {
                    Some(Cell::Known(s)) => s.clone(),
                    _ => Scalar::Null,
                };
                let g_key = g_scalar.canonical_bytes();
                let entry = touched.entry(g_key.clone()).or_insert_with(|| {
                    gb.groups.get(&g_key).cloned().unwrap_or_else(|| GroupSemiringState {
                        group_key: Some(g_scalar.clone()),
                        ..Default::default()
                    })
                });
                let agg_cell = proj.cells.get(a_idx).unwrap_or(&Cell::Unknown);
                entry.apply_row(agg_cell, &proj.meta.confidentiality, d.weight);
            }

            for st in touched.values() {
                if let Some(min_s) = inv.min_sum {
                    if st.interval_sum_min() < min_s - 1e-9 {
                        return Err(format!(
                            "IVM_INVARIANT_VIOLATION [{}]: group {:?} interval_min={} < required {}",
                            inv.name,
                            st.group_key,
                            st.interval_sum_min(),
                            min_s
                        ));
                    }
                }
                if let Some(max_s) = inv.max_sum {
                    if st.interval_sum_max() > max_s + 1e-9 {
                        return Err(format!(
                            "IVM_INVARIANT_VIOLATION [{}]: group {:?} interval_max={} > allowed {}",
                            inv.name,
                            st.group_key,
                            st.interval_sum_max(),
                            max_s
                        ));
                    }
                }
                if let Some(max_c) = inv.max_count {
                    if st.confirmed_count > max_c {
                        return Err(format!(
                            "IVM_INVARIANT_VIOLATION [{}]: group {:?} count={} > allowed {}",
                            inv.name, st.group_key, st.confirmed_count, max_c
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Push committed Z-set deltas through all standing incremental views in O(|delta|)!
    pub fn apply_deltas(
        &mut self,
        deltas: &[RowDelta],
        catalogs: &HashMap<String, TableCatalogEntry>,
    ) -> Result<Vec<IvmDeltaEvent>, String> {
        if deltas.is_empty() {
            return Ok(Vec::new());
        }
        let mut events = Vec::new();
        for (name, runtime) in &mut self.views {
            let changed = match runtime {
                ViewRuntime::EquiJoin(st) => apply_equi_join_deltas(st, deltas, catalogs)?,
                ViewRuntime::GroupBy(st) => apply_group_by_deltas(st, deltas, catalogs)?,
            };
            if changed > 0 {
                let ev = IvmDeltaEvent {
                    view_name: name.clone(),
                    keys_changed: changed,
                };
                self.recent_events.push(ev.clone());
                events.push(ev);
            }
        }
        Ok(events)
    }

    pub fn query_equi_join(&self, name: &str) -> Result<Vec<&JoinedTuple>, String> {
        match self.views.get(name) {
            Some(ViewRuntime::EquiJoin(st)) => Ok(st.output.values().collect()),
            _ => Err(format!("equi-join view '{}' not found", name)),
        }
    }

    pub fn query_group_by(&self, name: &str) -> Result<Vec<&GroupSemiringState>, String> {
        match self.views.get(name) {
            Some(ViewRuntime::GroupBy(st)) => Ok(st.groups.values().collect()),
            _ => Err(format!("group-by view '{}' not found", name)),
        }
    }

    pub fn query_group_key(
        &self,
        name: &str,
        group_scalar: &Scalar,
    ) -> Result<Option<&GroupSemiringState>, String> {
        match self.views.get(name) {
            Some(ViewRuntime::GroupBy(st)) => Ok(st.groups.get(&group_scalar.canonical_bytes())),
            _ => Err(format!("group-by view '{}' not found", name)),
        }
    }

    pub fn view_stats(&self, name: &str) -> Option<IvmViewStats> {
        self.views.get(name).map(|v| match v {
            ViewRuntime::EquiJoin(st) => IvmViewStats {
                name: name.to_string(),
                rows_materialized: st.output.len(),
                total_deltas_processed: st.deltas_processed,
            },
            ViewRuntime::GroupBy(st) => IvmViewStats {
                name: name.to_string(),
                rows_materialized: st.groups.len(),
                total_deltas_processed: st.deltas_processed,
            },
        })
    }

    pub fn has_view(&self, name: &str) -> bool {
        self.views.contains_key(name)
    }

    pub fn view_kind(&self, name: &str) -> Option<IvmViewKind> {
        self.views.get(name).map(|v| match v {
            ViewRuntime::EquiJoin(st) => IvmViewKind::EquiJoin {
                left_table: st.left_table.clone(),
                left_col: st.left_col.clone(),
                right_table: st.right_table.clone(),
                right_col: st.right_col.clone(),
            },
            ViewRuntime::GroupBy(st) => IvmViewKind::GroupByAgg {
                table: st.table.clone(),
                group_col: st.group_col.clone(),
                agg_col: st.agg_col.clone(),
                agg_kind: st.agg_kind,
            },
        })
    }

    pub fn list_views(&self) -> Vec<String> {
        self.views.keys().cloned().collect()
    }

    pub fn list_invariants(&self) -> &[IvmInvariant] {
        &self.invariants
    }
}

/// Exact DBSP bilinear incremental Equi-Join maintenance:
/// Processes left deltas against right_index and right deltas against left_index,
/// mutating indexes step-by-step so Δ(L ⋈ R) = (ΔL ⋈ R_old) + (L_old ⋈ ΔR) + (ΔL ⋈ ΔR) holds identically!
fn apply_equi_join_deltas(
    st: &mut EquiJoinState,
    deltas: &[RowDelta],
    catalogs: &HashMap<String, TableCatalogEntry>,
) -> Result<usize, String> {
    let mut changed = 0usize;
    for d in deltas {
        if d.table == st.left_table {
            let Some(cat) = catalogs.get(&st.left_table) else {
                continue;
            };
            let schema = cat.latest_schema();
            let Some(col_idx) = schema.col_index(&st.left_col) else {
                continue;
            };
            let proj = cat.project_row(&d.row, cat.latest_version)?;
            let Some(Cell::Known(j_scalar)) = proj.cells.get(col_idx) else {
                continue;
            };
            let jk = j_scalar.canonical_bytes();
            st.deltas_processed += 1;

            if d.weight < 0 {
                // Remove from left index & retract matching output join pairs
                if let Some(bucket) = st.left_index.get_mut(&jk) {
                    bucket.remove(&d.pk_bytes);
                    if bucket.is_empty() {
                        st.left_index.remove(&jk);
                    }
                }
                if let Some(r_bucket) = st.right_index.get(&jk) {
                    for r_pk in r_bucket.keys() {
                        if st.output.remove(&(d.pk_bytes.clone(), r_pk.clone())).is_some() {
                            changed += 1;
                        }
                    }
                }
            } else if d.weight > 0 {
                // Insert into left index & emit matching output join pairs
                st.left_index
                    .entry(jk.clone())
                    .or_default()
                    .insert(d.pk_bytes.clone(), proj.clone());
                if let Some(r_bucket) = st.right_index.get(&jk) {
                    for (r_pk, r_row) in r_bucket {
                        let conf = proj.meta.confidentiality.join(&r_row.meta.confidentiality);
                        st.output.insert(
                            (d.pk_bytes.clone(), r_pk.clone()),
                            JoinedTuple {
                                left_pk: d.pk_bytes.clone(),
                                right_pk: r_pk.clone(),
                                left_row: proj.clone(),
                                right_row: r_row.clone(),
                                confidentiality: conf,
                            },
                        );
                        changed += 1;
                    }
                }
            }
        } else if d.table == st.right_table {
            let Some(cat) = catalogs.get(&st.right_table) else {
                continue;
            };
            let schema = cat.latest_schema();
            let Some(col_idx) = schema.col_index(&st.right_col) else {
                continue;
            };
            let proj = cat.project_row(&d.row, cat.latest_version)?;
            let Some(Cell::Known(j_scalar)) = proj.cells.get(col_idx) else {
                continue;
            };
            let jk = j_scalar.canonical_bytes();
            st.deltas_processed += 1;

            if d.weight < 0 {
                if let Some(bucket) = st.right_index.get_mut(&jk) {
                    bucket.remove(&d.pk_bytes);
                    if bucket.is_empty() {
                        st.right_index.remove(&jk);
                    }
                }
                if let Some(l_bucket) = st.left_index.get(&jk) {
                    for l_pk in l_bucket.keys() {
                        if st.output.remove(&(l_pk.clone(), d.pk_bytes.clone())).is_some() {
                            changed += 1;
                        }
                    }
                }
            } else if d.weight > 0 {
                st.right_index
                    .entry(jk.clone())
                    .or_default()
                    .insert(d.pk_bytes.clone(), proj.clone());
                if let Some(l_bucket) = st.left_index.get(&jk) {
                    for (l_pk, l_row) in l_bucket {
                        let conf = l_row.meta.confidentiality.join(&proj.meta.confidentiality);
                        st.output.insert(
                            (l_pk.clone(), d.pk_bytes.clone()),
                            JoinedTuple {
                                left_pk: l_pk.clone(),
                                right_pk: d.pk_bytes.clone(),
                                left_row: l_row.clone(),
                                right_row: proj.clone(),
                                confidentiality: conf,
                            },
                        );
                        changed += 1;
                    }
                }
            }
        }
    }
    Ok(changed)
}

fn apply_group_by_deltas(
    st: &mut GroupByState,
    deltas: &[RowDelta],
    catalogs: &HashMap<String, TableCatalogEntry>,
) -> Result<usize, String> {
    let Some(cat) = catalogs.get(&st.table) else {
        return Ok(0);
    };
    let schema = cat.latest_schema();
    let Some(g_idx) = schema.col_index(&st.group_col) else {
        return Ok(0);
    };
    let Some(a_idx) = schema.col_index(&st.agg_col) else {
        return Ok(0);
    };

    let mut changed = 0usize;
    let _ = st.agg_kind;
    for d in deltas {
        if d.table != st.table {
            continue;
        }
        let proj = cat.project_row(&d.row, cat.latest_version)?;
        let g_scalar = match proj.cells.get(g_idx) {
            Some(Cell::Known(s)) => s.clone(),
            _ => Scalar::Null,
        };
        let g_key = g_scalar.canonical_bytes();
        let agg_cell = proj.cells.get(a_idx).unwrap_or(&Cell::Unknown);

        let entry = st.groups.entry(g_key.clone()).or_insert_with(|| GroupSemiringState {
            group_key: Some(g_scalar.clone()),
            ..Default::default()
        });
        entry.apply_row(agg_cell, &proj.meta.confidentiality, d.weight);
        if entry.is_empty() {
            st.groups.remove(&g_key);
        }
        st.deltas_processed += 1;
        changed += 1;
    }
    Ok(changed)
}
