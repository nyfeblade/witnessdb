//! WitnessDB v2 General-Purpose Relational Database Engine (`RelationalDB`).
//!
//! Unifies:
//! - Hybrid WAL + Per-Branch Memtable -> Amortized Content-Addressed Prolly Tree + Online Segment GC
//! - Compact Binary Typed Relations (`Closed` vs `Open` world modes, zero-cost epistemic cell states,
//!   bi-temporal valid-time windows, and confidentiality lattice labels)
//! - O(1) Bidirectional Versioned Schema Lenses (`v1 <-> v2 <-> v3` live concurrent read/write)
//! - DBSP Z-Set Incremental Joins, Incremental Semiring GroupBy, and O(|delta|) Commit Invariants
//! - Transactional Secondary Range Indexes, Adaptive Auto-Indexing, and Transactional Vector Search
//! - ACID OCC Transactions (`BEGIN / COMMIT / ROLLBACK`) + Per-Column Algebraic 3-Way Branch Merge

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::path::Path;

use crate::engine::merge::{compute_epistemic_merge_edits, MergeConflict};
use crate::hash::ContentHash;
use crate::json::Json;
use crate::model::Clearance;
use crate::relational::codec::{encode_order_key, BinaryRow, Cell, RowMeta, Scalar};
use crate::relational::index::{
    emit_row_index_edits, range_scan_index, transactional_vector_search, AutoIndexEvent,
    AutoIndexTracker, VectorHit,
};
use crate::relational::ivm::{
    GroupSemiringState, IvmAggKind, IvmDeltaEvent, IvmEngine, IvmInvariant, IvmViewKind,
    JoinedTuple, RowDelta,
};
use crate::relational::schema::{
    ColumnDef, ColumnMergeLaw, LensOp, TableCatalogEntry, WorldMode,
};
use crate::storage::{DiffEntry, GcStats, ProllyTree, TieredStore};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OccError {
    SerializationConflict {
        table: String,
        pk_hex: String,
        tx_start_epoch: u64,
        key_epoch: u64,
    },
    InvariantViolation(String),
    Other(String),
}

impl fmt::Display for OccError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OccError::SerializationConflict {
                table,
                pk_hex,
                tx_start_epoch,
                key_epoch,
            } => write!(
                f,
                "OCC_SERIALIZATION_CONFLICT on {}[{}]: tx started at epoch {}, key modified at epoch {}",
                table, pk_hex, tx_start_epoch, key_epoch
            ),
            OccError::InvariantViolation(s) => write!(f, "{}", s),
            OccError::Other(s) => write!(f, "{}", s),
        }
    }
}

impl From<String> for OccError {
    fn from(s: String) -> Self {
        OccError::Other(s)
    }
}

#[derive(Clone, Debug)]
pub enum RangeOp {
    Eq(Scalar),
    Gt(Scalar),
    Ge(Scalar),
    Lt(Scalar),
    Le(Scalar),
    Between(Scalar, Scalar),
}

impl RangeOp {
    fn matches(&self, s: &Scalar) -> bool {
        use std::cmp::Ordering;
        match self {
            RangeOp::Eq(v) => s.cmp_total(v) == Ordering::Equal,
            RangeOp::Gt(v) => s.cmp_total(v) == Ordering::Greater,
            RangeOp::Ge(v) => matches!(s.cmp_total(v), Ordering::Greater | Ordering::Equal),
            RangeOp::Lt(v) => s.cmp_total(v) == Ordering::Less,
            RangeOp::Le(v) => matches!(s.cmp_total(v), Ordering::Less | Ordering::Equal),
            RangeOp::Between(lo, hi) => {
                matches!(s.cmp_total(lo), Ordering::Greater | Ordering::Equal)
                    && matches!(s.cmp_total(hi), Ordering::Less | Ordering::Equal)
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct RowView {
    pub pk: Scalar,
    pub schema_version: u32,
    pub row: BinaryRow,
}

#[derive(Clone, Debug)]
pub struct ScanResult {
    pub rows: Vec<RowView>,
    pub used_index: bool,
    pub auto_indexed_now: Option<AutoIndexEvent>,
}

#[derive(Clone, Debug)]
pub enum MergeOutcome {
    Clean,
    CellDisputed {
        table: String,
        col: String,
    },
    CrdtCounterMerged {
        table: String,
        col: String,
        value: i64,
    },
    LatestWins {
        table: String,
        col: String,
    },
}

#[derive(Clone, Debug)]
pub struct RelationalMergeReport {
    pub source_branch: String,
    pub target_branch: String,
    pub merge_commit: ContentHash,
    pub rows_merged: usize,
    pub epistemic_keys_merged: usize,
    pub outcomes: Vec<MergeOutcome>,
    pub epistemic_conflicts: Vec<MergeConflict>,
}

/// Optimistic Concurrency Control (OCC) Transaction handle.
pub struct Transaction {
    pub start_epoch: u64,
    pub read_keys: HashSet<Vec<u8>>,
    /// (table, pk_bytes) -> Option<BinaryRow> (`None` = delete)
    pub staged: BTreeMap<(String, Vec<u8>), Option<BinaryRow>>,
}

pub struct RelationalDB {
    store: TieredStore,
    catalogs: HashMap<String, TableCatalogEntry>,
    pub ivm: IvmEngine,
    pub auto_index: AutoIndexTracker,
    tx_epoch: u64,
    key_epochs: HashMap<Vec<u8>, u64>,
}

impl RelationalDB {
    pub fn in_memory() -> Result<Self, String> {
        let store = TieredStore::in_memory()?;
        Ok(Self {
            store,
            catalogs: HashMap::new(),
            ivm: IvmEngine::new(),
            auto_index: AutoIndexTracker::new(3),
            tx_epoch: 0,
            key_epochs: HashMap::new(),
        })
    }

    pub fn open_disk(dir: impl AsRef<Path>) -> Result<Self, String> {
        let store = TieredStore::open_disk(dir)?;
        let catalogs = load_catalogs_from_store(&store, None)?;
        let mut db = Self {
            store,
            catalogs,
            ivm: IvmEngine::new(),
            auto_index: AutoIndexTracker::new(3),
            tx_epoch: 0,
            key_epochs: HashMap::new(),
        };
        db.restore_persisted_ivm()?;
        Ok(db)
    }

    pub fn list_tables(&self) -> Vec<String> {
        let mut names: Vec<String> = self.catalogs.keys().cloned().collect();
        names.sort();
        names
    }

    fn restore_persisted_ivm(&mut self) -> Result<(), String> {
        self.ivm = IvmEngine::new();
        for (k, raw) in self.store.scan_prefix(b"rel/ivm/def/", None)? {
            if let Some(name_b) = k.strip_prefix(b"rel/ivm/def/") {
                let name = String::from_utf8_lossy(name_b).to_string();
                let s = std::str::from_utf8(&raw).map_err(|e| e.to_string())?;
                let kind = IvmViewKind::from_json(&Json::parse(s)?)?;
                match kind {
                    IvmViewKind::EquiJoin {
                        left_table,
                        left_col,
                        right_table,
                        right_col,
                    } => {
                        if self.catalogs.contains_key(&left_table)
                            && self.catalogs.contains_key(&right_table)
                        {
                            let lr = self.scan_all_rows(&left_table, None, None)?;
                            let rr = self.scan_all_rows(&right_table, None, None)?;
                            self.ivm.register_equi_join(
                                name,
                                left_table,
                                left_col,
                                right_table,
                                right_col,
                                lr,
                                rr,
                                &self.catalogs,
                            )?;
                        }
                    }
                    IvmViewKind::GroupByAgg {
                        table,
                        group_col,
                        agg_col,
                        agg_kind,
                    } => {
                        if self.catalogs.contains_key(&table) {
                            let rows = self.scan_all_rows(&table, None, None)?;
                            self.ivm.register_group_by(
                                name,
                                table,
                                group_col,
                                agg_col,
                                agg_kind,
                                rows,
                                &self.catalogs,
                            )?;
                        }
                    }
                }
            }
        }
        for (_, raw) in self.store.scan_prefix(b"rel/ivm/inv/", None)? {
            let s = std::str::from_utf8(&raw).map_err(|e| e.to_string())?;
            let inv = IvmInvariant::from_json(&Json::parse(s)?)?;
            if self.ivm.has_view(&inv.view_name) {
                self.ivm.add_invariant(inv)?;
            }
        }
        Ok(())
    }

    pub fn store(&self) -> &TieredStore {
        &self.store
    }

    pub fn store_mut(&mut self) -> &mut TieredStore {
        &mut self.store
    }

    pub fn current_branch(&self) -> &str {
        self.store.current_branch()
    }

    pub fn catalog(&self, table: &str) -> Option<&TableCatalogEntry> {
        self.catalogs.get(table)
    }

    pub fn create_table(
        &mut self,
        name: impl Into<String>,
        world_mode: WorldMode,
        columns: Vec<ColumnDef>,
        pk_index: usize,
    ) -> Result<(), String> {
        let entry = TableCatalogEntry::new(name, world_mode, columns, pk_index)?;
        let tname = entry.name.clone();
        if self.catalogs.contains_key(&tname) {
            return Err(format!("table '{}' already exists", tname));
        }
        let mut edits = BTreeMap::new();
        edits.insert(
            format!("rel/meta/{}", tname).into_bytes(),
            Some(entry.to_json().to_compact_string().into_bytes()),
        );
        self.store
            .apply_batch(&edits, "system", &format!("create table {}", tname))?;
        self.catalogs.insert(tname, entry);
        Ok(())
    }

    /// O(1) Bidirectional Schema Evolution: commits a lens without rewriting a single row!
    pub fn evolve_schema(&mut self, table: &str, op: LensOp) -> Result<u32, String> {
        let cat = self
            .catalogs
            .get_mut(table)
            .ok_or_else(|| format!("table '{}' does not exist", table))?;
        let new_v = cat.evolve(op)?;
        let mut edits = BTreeMap::new();
        edits.insert(
            format!("rel/meta/{}", table).into_bytes(),
            Some(cat.to_json().to_compact_string().into_bytes()),
        );
        self.store.apply_batch(
            &edits,
            "system",
            &format!("evolve schema {} -> v{}", table, new_v),
        )?;
        Ok(new_v)
    }

    /// Explicitly create a transactional secondary range index on `(table, col)` inside the Merkle snapshot.
    pub fn create_index(&mut self, table: &str, col: &str) -> Result<usize, String> {
        let cat = self
            .catalogs
            .get(table)
            .ok_or_else(|| format!("table '{}' not found", table))?
            .clone();
        let latest = cat.latest_schema();
        let col_idx = latest
            .col_index(col)
            .ok_or_else(|| format!("column '{}.{}' not found", table, col))?;

        let prefix = row_prefix(table);
        let existing = self.store.scan_prefix(&prefix, None)?;
        let mut edits = BTreeMap::new();
        let mut indexed = 0usize;
        for (k, raw) in existing {
            if let Some(pk) = k.strip_prefix(prefix.as_slice()) {
                let row = BinaryRow::decode_binary(&raw)?;
                let proj = cat.project_row(&row, cat.latest_version)?;
                if let Some(Cell::Known(s)) = proj.cells.get(col_idx) {
                    edits.insert(
                        crate::relational::index::sec_index_key(table, col, s, pk),
                        Some(pk.to_vec()),
                    );
                    indexed += 1;
                }
            }
        }
        let cat_mut = self.catalogs.get_mut(table).unwrap();
        cat_mut.indexed_cols.insert(col.to_string());
        edits.insert(
            format!("rel/meta/{}", table).into_bytes(),
            Some(cat_mut.to_json().to_compact_string().into_bytes()),
        );
        self.store
            .apply_batch(&edits, "system", &format!("create index {}.{}", table, col))?;
        self.auto_index.reset(table, col);
        Ok(indexed)
    }

    // -------------------------------------------------------------------------
    // ACID OCC Transactions (BEGIN / COMMIT / ROLLBACK) + Direct Convenience Ops
    // -------------------------------------------------------------------------

    pub fn begin_tx(&self) -> Transaction {
        Transaction {
            start_epoch: self.tx_epoch,
            read_keys: HashSet::new(),
            staged: BTreeMap::new(),
        }
    }

    pub fn tx_get(
        &self,
        tx: &mut Transaction,
        table: &str,
        pk: &Scalar,
        target_version: Option<u32>,
    ) -> Result<Option<BinaryRow>, String> {
        let cat = self
            .catalogs
            .get(table)
            .ok_or_else(|| format!("table '{}' not found", table))?;
        let pk_bytes = encode_order_key(pk);
        let full_key = row_key(table, &pk_bytes);
        tx.read_keys.insert(full_key.clone());

        let v = target_version.unwrap_or(cat.latest_version);
        if let Some(staged_opt) = tx.staged.get(&(table.to_string(), pk_bytes)) {
            return match staged_opt {
                Some(r) => Ok(Some(cat.project_row(r, v)?)),
                None => Ok(None),
            };
        }
        match self.store.get(&full_key, None)? {
            None => Ok(None),
            Some(raw) => Ok(Some(cat.project_row(&BinaryRow::decode_binary(&raw)?, v)?)),
        }
    }

    pub fn tx_put(
        &self,
        tx: &mut Transaction,
        table: &str,
        schema_version: Option<u32>,
        cells: Vec<Cell>,
        meta: RowMeta,
    ) -> Result<(), String> {
        let cat = self
            .catalogs
            .get(table)
            .ok_or_else(|| format!("table '{}' not found", table))?;
        let v = schema_version.unwrap_or(cat.latest_version);
        let schema = cat.schema_at(v)?;
        if cells.len() != schema.columns.len() {
            return Err(format!(
                "column count mismatch on {} v{}: expected {}, got {}",
                table,
                v,
                schema.columns.len(),
                cells.len()
            ));
        }
        let pk_scalar = cells[schema.pk_index]
            .known_scalar()
            .ok_or("primary key cell must be Cell::Known")?;
        let pk_bytes = encode_order_key(pk_scalar);
        let row = BinaryRow {
            schema_version: v,
            meta,
            cells,
        };
        tx.staged.insert((table.to_string(), pk_bytes), Some(row));
        Ok(())
    }

    pub fn tx_delete(&self, tx: &mut Transaction, table: &str, pk: &Scalar) -> Result<(), String> {
        if !self.catalogs.contains_key(table) {
            return Err(format!("table '{}' not found", table));
        }
        let pk_bytes = encode_order_key(pk);
        tx.staged.insert((table.to_string(), pk_bytes), None);
        Ok(())
    }

    pub fn rollback_tx(&self, _tx: Transaction) {
        // Ephemeral write buffer drops cleanly in O(1) with zero storage mutations.
    }

    pub fn commit_tx(&mut self, tx: Transaction) -> Result<Vec<IvmDeltaEvent>, OccError> {
        if tx.staged.is_empty() {
            return Ok(Vec::new());
        }

        // 1. OCC Serializable Snapshot Validation on read_set + write_set
        for rk in &tx.read_keys {
            if let Some(&ke) = self.key_epochs.get(rk) {
                if ke > tx.start_epoch {
                    return Err(OccError::SerializationConflict {
                        table: String::from_utf8_lossy(rk).to_string(),
                        pk_hex: "read_set".to_string(),
                        tx_start_epoch: tx.start_epoch,
                        key_epoch: ke,
                    });
                }
            }
        }
        for (table, pk_bytes) in tx.staged.keys() {
            let fk = row_key(table, pk_bytes);
            if let Some(&ke) = self.key_epochs.get(&fk) {
                if ke > tx.start_epoch {
                    return Err(OccError::SerializationConflict {
                        table: table.clone(),
                        pk_hex: format!("{:?}", pk_bytes),
                        tx_start_epoch: tx.start_epoch,
                        key_epoch: ke,
                    });
                }
            }
        }

        // 2. Build Z-Set RowDeltas & storage batch
        let mut deltas: Vec<RowDelta> = Vec::with_capacity(tx.staged.len() * 2);
        let mut edits: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
        let mut touched_full_keys: Vec<Vec<u8>> = Vec::with_capacity(tx.staged.len());

        for ((table, pk_bytes), new_opt) in tx.staged {
            let cat = self
                .catalogs
                .get(&table)
                .ok_or_else(|| format!("table '{}' not found", table))?;
            let fk = row_key(&table, &pk_bytes);
            let old_opt = match self.store.get(&fk, None)? {
                Some(raw) => Some(BinaryRow::decode_binary(&raw)?),
                None => None,
            };

            let effective_new_opt = match (&old_opt, new_opt) {
                (Some(old_row), Some(new_row))
                    if new_row.schema_version < old_row.schema_version =>
                {
                    Some(cat.put_row_with_existing(&new_row, old_row)?)
                }
                (_, other) => other,
            };

            if let Some(ref old_row) = old_opt {
                deltas.push(RowDelta {
                    table: table.clone(),
                    pk_bytes: pk_bytes.clone(),
                    row: old_row.clone(),
                    weight: -1,
                });
            }
            if let Some(ref new_row) = effective_new_opt {
                deltas.push(RowDelta {
                    table: table.clone(),
                    pk_bytes: pk_bytes.clone(),
                    row: new_row.clone(),
                    weight: 1,
                });
                edits.insert(fk.clone(), Some(new_row.encode_binary()));
            } else {
                edits.insert(fk.clone(), None);
            }
            emit_row_index_edits(
                cat,
                &pk_bytes,
                old_opt.as_ref(),
                effective_new_opt.as_ref(),
                &mut edits,
            )?;
            touched_full_keys.push(fk);
        }

        // 3. O(|delta|) Commit-Time DBSP Invariant Check BEFORE touching WAL/Storage!
        self.ivm
            .validate_invariants(&deltas, &self.catalogs)
            .map_err(OccError::InvariantViolation)?;

        // 4. Atomic durable WAL + Memtable write (auto-checkpoints into Prolly on threshold)
        self.store
            .apply_batch(&edits, "tx", "occ commit")
            .map_err(OccError::Other)?;

        // 5. Push deltas incrementally through standing DBSP views in O(|delta|)!
        let ivm_events = self
            .ivm
            .apply_deltas(&deltas, &self.catalogs)
            .map_err(OccError::Other)?;

        self.tx_epoch += 1;
        for fk in touched_full_keys {
            self.key_epochs.insert(fk, self.tx_epoch);
        }

        Ok(ivm_events)
    }

    /// Convenience single-row put (supports writing under ANY historical or latest schema version!).
    pub fn put_row(
        &mut self,
        table: &str,
        schema_version: Option<u32>,
        cells: Vec<Cell>,
        meta: RowMeta,
    ) -> Result<Vec<IvmDeltaEvent>, OccError> {
        let mut tx = self.begin_tx();
        self.tx_put(&mut tx, table, schema_version, cells, meta)?;
        self.commit_tx(tx)
    }

    pub fn delete_row(&mut self, table: &str, pk: &Scalar) -> Result<Vec<IvmDeltaEvent>, OccError> {
        let mut tx = self.begin_tx();
        self.tx_delete(&mut tx, table, pk)?;
        self.commit_tx(tx)
    }

    /// Read a row projected to ANY requested `schema_version` (`v1`, `v2`, `v3`, ...),
    /// honoring bi-temporal valid-time and confidentiality clearance.
    pub fn get_row(
        &self,
        table: &str,
        pk: &Scalar,
        target_version: Option<u32>,
        as_of_ts: Option<i64>,
        clearance: &Clearance,
        branch: Option<&str>,
    ) -> Result<Option<BinaryRow>, String> {
        let cat = self
            .catalogs
            .get(table)
            .ok_or_else(|| format!("table '{}' not found", table))?;
        let pk_bytes = encode_order_key(pk);
        let fk = row_key(table, &pk_bytes);
        let Some(raw) = self.store.get(&fk, branch)? else {
            return Ok(None);
        };
        let row = BinaryRow::decode_binary(&raw)?;
        if !clearance.can_read(&row.meta.confidentiality) {
            return Ok(None);
        }
        if let Some(ts) = as_of_ts {
            if !row.meta.is_valid_at(ts) {
                return Ok(None);
            }
        }
        let v = target_version.unwrap_or(cat.latest_version);
        Ok(Some(cat.project_row(&row, v)?))
    }

    /// Range / Equality Query with Automatic Secondary Index Selection + Adaptive Auto-Indexing!
    pub fn scan_where(
        &mut self,
        table: &str,
        col: &str,
        op: RangeOp,
        target_version: Option<u32>,
        as_of_ts: Option<i64>,
        clearance: &Clearance,
        branch: Option<&str>,
    ) -> Result<ScanResult, String> {
        let cat = self
            .catalogs
            .get(table)
            .ok_or_else(|| format!("table '{}' not found", table))?
            .clone();
        let target_v = target_version.unwrap_or(cat.latest_version);
        let latest_schema = cat.latest_schema();
        let col_idx = latest_schema
            .col_index(col)
            .ok_or_else(|| format!("column '{}.{}' not found", table, col))?;
        let pk_idx = latest_schema.pk_index;

        if cat.indexed_cols.contains(col) {
            // O(log N + K) secondary range index seek!
            let pks = match &op {
                RangeOp::Eq(v) => range_scan_index(&self.store, table, col, Some((v, true)), Some((v, true)), branch)?,
                RangeOp::Gt(v) => range_scan_index(&self.store, table, col, Some((v, false)), None, branch)?,
                RangeOp::Ge(v) => range_scan_index(&self.store, table, col, Some((v, true)), None, branch)?,
                RangeOp::Lt(v) => range_scan_index(&self.store, table, col, None, Some((v, false)), branch)?,
                RangeOp::Le(v) => range_scan_index(&self.store, table, col, None, Some((v, true)), branch)?,
                RangeOp::Between(lo, hi) => {
                    range_scan_index(&self.store, table, col, Some((lo, true)), Some((hi, true)), branch)?
                }
            };
            let mut rows = Vec::with_capacity(pks.len());
            for pk in pks {
                let fk = row_key(table, &pk);
                if let Some(raw) = self.store.get(&fk, branch)? {
                    let row = BinaryRow::decode_binary(&raw)?;
                    if !clearance.can_read(&row.meta.confidentiality) {
                        continue;
                    }
                    if let Some(ts) = as_of_ts {
                        if !row.meta.is_valid_at(ts) {
                            continue;
                        }
                    }
                    let latest_proj = cat.project_row(&row, cat.latest_version)?;
                    let pk_scalar = latest_proj
                        .cells
                        .get(pk_idx)
                        .and_then(|c| c.known_scalar().cloned())
                        .unwrap_or(Scalar::Null);
                    let out_row = cat.project_row(&row, target_v)?;
                    rows.push(RowView {
                        pk: pk_scalar,
                        schema_version: target_v,
                        row: out_row,
                    });
                }
            }
            return Ok(ScanResult {
                rows,
                used_index: true,
                auto_indexed_now: None,
            });
        }

        // Unindexed binary scan + adaptive workload tracking!
        let prefix = row_prefix(table);
        let all = self.store.scan_prefix(&prefix, branch)?;
        let mut rows = Vec::new();
        for (_, raw) in all {
            let row = BinaryRow::decode_binary(&raw)?;
            if !clearance.can_read(&row.meta.confidentiality) {
                continue;
            }
            if let Some(ts) = as_of_ts {
                if !row.meta.is_valid_at(ts) {
                    continue;
                }
            }
            let latest_proj = cat.project_row(&row, cat.latest_version)?;
            let matched = match latest_proj.cells.get(col_idx) {
                Some(Cell::Known(s)) => op.matches(s),
                _ => false,
            };
            if matched {
                let pk_scalar = latest_proj
                    .cells
                    .get(pk_idx)
                    .and_then(|c| c.known_scalar().cloned())
                    .unwrap_or(Scalar::Null);
                let out_row = cat.project_row(&row, target_v)?;
                rows.push(RowView {
                    pk: pk_scalar,
                    schema_version: target_v,
                    row: out_row,
                });
            }
        }

        // Adaptive Auto-Indexing: if on active branch and predicate is hot, auto-build index!
        let mut auto_ev = None;
        if branch.is_none() {
            if let Some(hits) = self.auto_index.record_unindexed_scan(table, col) {
                let n_indexed = self.create_index(table, col)?;
                let ev = AutoIndexEvent {
                    table: table.to_string(),
                    column: col.to_string(),
                    scan_hits: hits,
                    rows_indexed: n_indexed,
                };
                self.auto_index.events.push(ev.clone());
                auto_ev = Some(ev);
            }
        }

        Ok(ScanResult {
            rows,
            used_index: false,
            auto_indexed_now: auto_ev,
        })
    }

    pub fn scan_all_rows(
        &self,
        table: &str,
        target_version: Option<u32>,
        branch: Option<&str>,
    ) -> Result<Vec<(Vec<u8>, BinaryRow)>, String> {
        let cat = self
            .catalogs
            .get(table)
            .ok_or_else(|| format!("table '{}' not found", table))?;
        let v = target_version.unwrap_or(cat.latest_version);
        let prefix = row_prefix(table);
        let raw_entries = self.store.scan_prefix(&prefix, branch)?;
        let mut out = Vec::with_capacity(raw_entries.len());
        for (k, raw) in raw_entries {
            if let Some(pk) = k.strip_prefix(prefix.as_slice()) {
                let row = BinaryRow::decode_binary(&raw)?;
                out.push((pk.to_vec(), cat.project_row(&row, v)?));
            }
        }
        Ok(out)
    }

    pub fn vector_search(
        &self,
        table: &str,
        col: &str,
        query_vec: &[f32],
        top_k: usize,
        as_of_ts: Option<i64>,
        clearance: &Clearance,
        branch: Option<&str>,
    ) -> Result<Vec<VectorHit>, String> {
        let cat = self
            .catalogs
            .get(table)
            .ok_or_else(|| format!("table '{}' not found", table))?;
        transactional_vector_search(
            &self.store,
            cat,
            col,
            query_vec,
            top_k,
            as_of_ts,
            clearance,
            branch,
        )
    }

    // -------------------------------------------------------------------------
    // DBSP Standing Incremental Views & Commit-Time Invariants
    // -------------------------------------------------------------------------

    pub fn create_equi_join_view(
        &mut self,
        name: impl Into<String>,
        left_table: &str,
        left_col: &str,
        right_table: &str,
        right_col: &str,
    ) -> Result<(), String> {
        let name = name.into();
        let left_rows = self.scan_all_rows(left_table, None, None)?;
        let right_rows = self.scan_all_rows(right_table, None, None)?;
        self.ivm.register_equi_join(
            name.clone(),
            left_table,
            left_col,
            right_table,
            right_col,
            left_rows,
            right_rows,
            &self.catalogs,
        )?;
        let def = IvmViewKind::EquiJoin {
            left_table: left_table.to_string(),
            left_col: left_col.to_string(),
            right_table: right_table.to_string(),
            right_col: right_col.to_string(),
        };
        let mut edits = BTreeMap::new();
        edits.insert(
            format!("rel/ivm/def/{}", name).into_bytes(),
            Some(def.to_json().to_compact_string().into_bytes()),
        );
        self.store
            .apply_batch(&edits, "system", &format!("persist ivm view {}", name))?;
        Ok(())
    }

    pub fn create_group_by_view(
        &mut self,
        name: impl Into<String>,
        table: &str,
        group_col: &str,
        agg_col: &str,
        agg_kind: IvmAggKind,
    ) -> Result<(), String> {
        let name = name.into();
        let rows = self.scan_all_rows(table, None, None)?;
        self.ivm.register_group_by(
            name.clone(),
            table,
            group_col,
            agg_col,
            agg_kind,
            rows,
            &self.catalogs,
        )?;
        let def = IvmViewKind::GroupByAgg {
            table: table.to_string(),
            group_col: group_col.to_string(),
            agg_col: agg_col.to_string(),
            agg_kind,
        };
        let mut edits = BTreeMap::new();
        edits.insert(
            format!("rel/ivm/def/{}", name).into_bytes(),
            Some(def.to_json().to_compact_string().into_bytes()),
        );
        self.store
            .apply_batch(&edits, "system", &format!("persist ivm view {}", name))?;
        Ok(())
    }

    pub fn add_invariant(&mut self, inv: IvmInvariant) -> Result<(), String> {
        let inv_name = inv.name.clone();
        let json = inv.to_json().to_compact_string().into_bytes();
        self.ivm.add_invariant(inv)?;
        let mut edits = BTreeMap::new();
        edits.insert(format!("rel/ivm/inv/{}", inv_name).into_bytes(), Some(json));
        self.store
            .apply_batch(&edits, "system", &format!("persist ivm invariant {}", inv_name))?;
        Ok(())
    }

    pub fn query_join_view(&self, name: &str) -> Result<Vec<&JoinedTuple>, String> {
        self.ivm.query_equi_join(name)
    }

    pub fn query_group_by_view(&self, name: &str) -> Result<Vec<&GroupSemiringState>, String> {
        self.ivm.query_group_by(name)
    }

    // -------------------------------------------------------------------------
    // Branching, Per-Column Algebraic 3-Way Merge, Checkpoint & Online Segment GC
    // -------------------------------------------------------------------------

    pub fn checkpoint(&mut self) -> Result<ContentHash, String> {
        self.store.checkpoint(None, "system", "manual checkpoint")
    }

    pub fn gc_compact(&mut self, keep_history: bool) -> Result<GcStats, String> {
        self.store.gc_compact(keep_history)
    }

    pub fn fork_branch(&mut self, from: Option<&str>, new_branch: &str) -> Result<ContentHash, String> {
        self.store.fork_branch(from, new_branch)
    }

    pub fn checkout(&mut self, branch: &str) -> Result<(), String> {
        self.store.checkout(branch)?;
        self.catalogs = load_catalogs_from_store(&self.store, Some(branch))?;
        self.restore_persisted_ivm()?;
        Ok(())
    }

    /// Time-travel scan at any historical Commit hash (zero mutation, immutable Prolly snapshot!).
    pub fn scan_table_at_commit(
        &self,
        table: &str,
        commit_hash: &ContentHash,
        target_version: Option<u32>,
    ) -> Result<Vec<(Vec<u8>, BinaryRow)>, String> {
        let tree = self.store.repo().tree_for_commit(commit_hash)?;
        let catalogs = load_catalogs_from_tree(&tree)?;
        let cat = catalogs
            .get(table)
            .ok_or_else(|| format!("table '{}' did not exist at commit {}", table, commit_hash.short()))?;
        let v = target_version.unwrap_or(cat.latest_version);
        let prefix = row_prefix(table);
        let entries = tree.scan_prefix(&prefix)?;
        let mut out = Vec::with_capacity(entries.len());
        for (k, raw) in entries {
            if let Some(pk) = k.strip_prefix(prefix.as_slice()) {
                let row = BinaryRow::decode_binary(&raw)?;
                out.push((pk.to_vec(), cat.project_row(&row, v)?));
            }
        }
        Ok(out)
    }

    pub fn diff_branches(&mut self, base: &str, head: &str) -> Result<Vec<DiffEntry>, String> {
        self.store.diff_branches(base, head)
    }

    /// Per-Column Algebraic 3-Way Branch Merge (`StrictAbort`, `MaterializeDispute`, `CrdtCounter`, `LatestWins`)!
    pub fn merge_branch(
        &mut self,
        source_branch: &str,
        target_branch: Option<&str>,
    ) -> Result<RelationalMergeReport, String> {
        let target = target_branch
            .map(|s| s.to_string())
            .unwrap_or_else(|| self.store.current_branch().to_string());
        let target_tree = self.store.branch_tree_checkpointed(&target)?;
        let source_tree = self.store.branch_tree_checkpointed(source_branch)?;
        let target_head = self.store.repo().branch_head(&target)?;
        let source_head = self.store.repo().branch_head(source_branch)?;
        let lca = self.store.repo().find_lca(target_head, source_head)?;
        let lca_tree = match lca {
            Some(h) => self.store.repo().tree_for_commit(&h)?,
            None => ProllyTree::empty_with_config(
                self.store.repo().cas().clone(),
                self.store.repo().prolly_config(),
            ),
        };

        let src_diff = lca_tree.diff(&source_tree)?;
        let tgt_diff = lca_tree.diff(&target_tree)?;
        let tgt_changed: HashMap<Vec<u8>, DiffEntry> = tgt_diff
            .into_iter()
            .map(|d| (diff_key(&d).to_vec(), d))
            .collect();

        let mut merged_catalogs = load_catalogs_from_tree(&target_tree)?;
        for (k, v) in load_catalogs_from_tree(&source_tree)? {
            merged_catalogs.entry(k).or_insert(v);
        }

        let mut edits: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
        let mut outcomes = Vec::new();
        let mut rows_merged = 0usize;

        for entry in &src_diff {
            let key = diff_key(entry);
            if key.starts_with(b"rel/meta/")
                || key.starts_with(b"rel/ivm/def/")
                || key.starts_with(b"rel/ivm/inv/")
            {
                if let Some(after) = diff_after(entry) {
                    edits.insert(key.to_vec(), Some(after.to_vec()));
                }
                continue;
            }
            if !key.starts_with(b"rel/row/") {
                continue;
            }

            let Some((table, pk_bytes)) = parse_row_key(key) else {
                continue;
            };
            let Some(cat) = merged_catalogs.get(&table) else {
                continue;
            };

            let src_row_opt = match diff_after(entry) {
                Some(b) => Some(BinaryRow::decode_binary(b)?),
                None => None,
            };

            if !tgt_changed.contains_key(key) {
                // Clean non-overlapping change from source branch!
                let old_tgt = match target_tree.get(key)? {
                    Some(b) => Some(BinaryRow::decode_binary(&b)?),
                    None => None,
                };
                match &src_row_opt {
                    Some(r) => {
                        edits.insert(key.to_vec(), Some(r.encode_binary()));
                    }
                    None => {
                        edits.insert(key.to_vec(), None);
                    }
                }
                emit_row_index_edits(cat, &pk_bytes, old_tgt.as_ref(), src_row_opt.as_ref(), &mut edits)?;
                rows_merged += 1;
                continue;
            }

            // Concurrent modification on BOTH branches -> apply per-column algebraic merge laws!
            let tgt_row_opt = match diff_after(&tgt_changed[key]) {
                Some(b) => Some(BinaryRow::decode_binary(b)?),
                None => None,
            };
            let base_row_opt = match lca_tree.get(key)? {
                Some(b) => Some(BinaryRow::decode_binary(&b)?),
                None => None,
            };

            match (base_row_opt, tgt_row_opt, src_row_opt) {
                (base_opt, Some(t_raw), Some(s_raw)) => {
                    let latest_v = cat.latest_version;
                    let schema = cat.latest_schema();
                    let t_row = cat.project_row(&t_raw, latest_v)?;
                    let s_row = cat.project_row(&s_raw, latest_v)?;
                    let b_row = match base_opt {
                        Some(br) => Some(cat.project_row(&br, latest_v)?),
                        None => None,
                    };

                    let mut merged_cells = Vec::with_capacity(schema.columns.len());
                    for (ci, col_def) in schema.columns.iter().enumerate() {
                        let tc = &t_row.cells[ci];
                        let sc = &s_row.cells[ci];
                        let bc = b_row.as_ref().and_then(|b| b.cells.get(ci));
                        if tc == sc {
                            merged_cells.push(tc.clone());
                        } else if bc == Some(tc) {
                            merged_cells.push(sc.clone());
                        } else if bc == Some(sc) {
                            merged_cells.push(tc.clone());
                        } else {
                            // Genuine concurrent divergence on column `col_def.name`!
                            match col_def.merge_law {
                                ColumnMergeLaw::StrictAbort => {
                                    return Err(format!(
                                        "MERGE_ABORTED (StrictAbort) on {}.{} (target={:?}, source={:?})",
                                        table, col_def.name, tc, sc
                                    ));
                                }
                                ColumnMergeLaw::MaterializeDispute => {
                                    let mut vals = Vec::new();
                                    push_cell_scalars(tc, &mut vals);
                                    push_cell_scalars(sc, &mut vals);
                                    merged_cells.push(Cell::Disputed(vals));
                                    outcomes.push(MergeOutcome::CellDisputed {
                                        table: table.clone(),
                                        col: col_def.name.clone(),
                                    });
                                }
                                ColumnMergeLaw::CrdtCounter => {
                                    let b_val = bc.and_then(|c| c.known_scalar()).and_then(|s| s.as_i64()).unwrap_or(0);
                                    let t_val = tc.known_scalar().and_then(|s| s.as_i64()).unwrap_or(0);
                                    let s_val = sc.known_scalar().and_then(|s| s.as_i64()).unwrap_or(0);
                                    let sum = b_val + (t_val - b_val) + (s_val - b_val);
                                    merged_cells.push(Cell::Known(Scalar::Int64(sum)));
                                    outcomes.push(MergeOutcome::CrdtCounterMerged {
                                        table: table.clone(),
                                        col: col_def.name.clone(),
                                        value: sum,
                                    });
                                }
                                ColumnMergeLaw::LatestWins => {
                                    merged_cells.push(sc.clone());
                                    outcomes.push(MergeOutcome::LatestWins {
                                        table: table.clone(),
                                        col: col_def.name.clone(),
                                    });
                                }
                            }
                        }
                    }
                    let merged_row = BinaryRow {
                        schema_version: latest_v,
                        meta: RowMeta {
                            valid_from: s_row.meta.valid_from.or(t_row.meta.valid_from),
                            valid_to: s_row.meta.valid_to.or(t_row.meta.valid_to),
                            confidentiality: t_row
                                .meta
                                .confidentiality
                                .join(&s_row.meta.confidentiality),
                        },
                        cells: merged_cells,
                    };
                    edits.insert(key.to_vec(), Some(merged_row.encode_binary()));
                    emit_row_index_edits(cat, &pk_bytes, Some(&t_raw), Some(&merged_row), &mut edits)?;
                    rows_merged += 1;
                }
                (_, Some(_), None) => {
                    // Target modified while source deleted -> preserve target (no silent loss).
                }
                (_, None, Some(s_raw)) => {
                    edits.insert(key.to_vec(), Some(s_raw.encode_binary()));
                    emit_row_index_edits(cat, &pk_bytes, None, Some(&s_raw), &mut edits)?;
                    rows_merged += 1;
                }
                (_, None, None) => {}
            }
        }

        // Atomically merge ALL epistemic assertions (`a/*`), canonical sources (`src/*`),
        // BM25 tokens (`tok/*`, `doclen/*`), causal/conflict/source indexes (`idx/*`), and
        // `meta/seq` into the EXACT SAME Prolly Tree batch and Commit!
        let (epistemic_keys_merged, epistemic_conflicts) =
            compute_epistemic_merge_edits(&lca_tree, &target_tree, &source_tree, &mut edits)?;

        let merged_tree = target_tree.apply_batch(&edits)?;
        let merge_commit = self.store.commit_merged_tree(
            &target,
            &merged_tree,
            source_head,
            "merge",
            &format!("3-way unified merge '{}' -> '{}'", source_branch, target),
        )?;
        if target == self.store.current_branch() {
            self.catalogs = load_catalogs_from_store(&self.store, Some(&target))?;
            self.restore_persisted_ivm()?;
        }
        Ok(RelationalMergeReport {
            source_branch: source_branch.to_string(),
            target_branch: target,
            merge_commit,
            rows_merged,
            epistemic_keys_merged,
            outcomes,
            epistemic_conflicts,
        })
    }
}

fn row_prefix(table: &str) -> Vec<u8> {
    format!("rel/row/{}/", table).into_bytes()
}

fn row_key(table: &str, pk_bytes: &[u8]) -> Vec<u8> {
    let mut k = row_prefix(table);
    k.extend_from_slice(pk_bytes);
    k
}

fn parse_row_key(key: &[u8]) -> Option<(String, Vec<u8>)> {
    let rest = key.strip_prefix(b"rel/row/")?;
    let slash = rest.iter().position(|&b| b == b'/')?;
    let table = std::str::from_utf8(&rest[..slash]).ok()?.to_string();
    let pk = rest[slash + 1..].to_vec();
    Some((table, pk))
}

fn load_catalogs_from_store(
    store: &TieredStore,
    branch: Option<&str>,
) -> Result<HashMap<String, TableCatalogEntry>, String> {
    let mut out = HashMap::new();
    for (_, raw) in store.scan_prefix(b"rel/meta/", branch)? {
        let s = std::str::from_utf8(&raw).map_err(|e| e.to_string())?;
        let entry = TableCatalogEntry::from_json(&Json::parse(s)?)?;
        out.insert(entry.name.clone(), entry);
    }
    Ok(out)
}

fn load_catalogs_from_tree(tree: &ProllyTree) -> Result<HashMap<String, TableCatalogEntry>, String> {
    let mut out = HashMap::new();
    for (_, raw) in tree.scan_prefix(b"rel/meta/")? {
        let s = std::str::from_utf8(&raw).map_err(|e| e.to_string())?;
        let entry = TableCatalogEntry::from_json(&Json::parse(s)?)?;
        out.insert(entry.name.clone(), entry);
    }
    Ok(out)
}

fn push_cell_scalars(c: &Cell, out: &mut Vec<Scalar>) {
    match c {
        Cell::Known(s) | Cell::Provisional(s) => {
            if !out.contains(s) {
                out.push(s.clone());
            }
        }
        Cell::Disputed(vs) => {
            for v in vs {
                if !out.contains(v) {
                    out.push(v.clone());
                }
            }
        }
        Cell::Unknown | Cell::Refuted => {}
    }
}

fn diff_key(d: &DiffEntry) -> &[u8] {
    match d {
        DiffEntry::Added { key, .. }
        | DiffEntry::Removed { key, .. }
        | DiffEntry::Modified { key, .. } => key.as_slice(),
    }
}

fn diff_after(d: &DiffEntry) -> Option<&[u8]> {
    match d {
        DiffEntry::Added { value, .. } => Some(value.as_slice()),
        DiffEntry::Modified { after, .. } => Some(after.as_slice()),
        DiffEntry::Removed { .. } => None,
    }
}
