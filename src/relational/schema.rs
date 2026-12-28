//! Typed Relational Schemas, World Modes (Closed vs Open), Per-Column Merge Laws,
//! and Bidirectional Versioned Schema Lenses (`v1 <-> v2 <-> v3`).
//!
//! Eliminates `ALTER TABLE` downtime migrations: evolving a schema commits an O(1) metadata
//! lens record (zero rows rewritten!). Clients/agents pinned to `v1` and clients pinned to
//! `v2` concurrently read and write the exact same live rows seamlessly.

use std::collections::{BTreeMap, BTreeSet};

use crate::json::Json;
use crate::relational::codec::{BinaryRow, Cell, Scalar};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColType {
    Int64,
    Float64,
    Bool,
    Text,
    Bytes,
    Timestamp,
    Vector(usize),
}

impl ColType {
    pub fn to_json(&self) -> Json {
        match self {
            ColType::Int64 => Json::str("i64"),
            ColType::Float64 => Json::str("f64"),
            ColType::Bool => Json::str("bool"),
            ColType::Text => Json::str("text"),
            ColType::Bytes => Json::str("bytes"),
            ColType::Timestamp => Json::str("timestamp"),
            ColType::Vector(d) => Json::str(format!("vec:{}", d)),
        }
    }

    pub fn from_json(j: &Json) -> Result<Self, String> {
        let s = j.as_str().ok_or("non-string ColType")?;
        if let Some(dim_s) = s.strip_prefix("vec:") {
            let d = dim_s.parse::<usize>().map_err(|_| "invalid vector dim")?;
            return Ok(ColType::Vector(d));
        }
        match s {
            "i64" => Ok(ColType::Int64),
            "f64" => Ok(ColType::Float64),
            "bool" => Ok(ColType::Bool),
            "text" => Ok(ColType::Text),
            "bytes" => Ok(ColType::Bytes),
            "timestamp" => Ok(ColType::Timestamp),
            other => Err(format!("unknown ColType '{}'", other)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorldMode {
    /// Traditional closed-world operational ledger: absence == false, exact counts/sums.
    Closed,
    /// Open-world epistemic table: absence == Unknown, Provenance Semiring bounds unless closed.
    Open,
}

impl WorldMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            WorldMode::Closed => "closed",
            WorldMode::Open => "open",
        }
    }
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "closed" => Ok(WorldMode::Closed),
            "open" => Ok(WorldMode::Open),
            _ => Err(format!("unknown WorldMode '{}'", s)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColumnMergeLaw {
    StrictAbort,
    MaterializeDispute,
    CrdtCounter,
    LatestWins,
}

impl ColumnMergeLaw {
    pub fn as_str(&self) -> &'static str {
        match self {
            ColumnMergeLaw::StrictAbort => "strict_abort",
            ColumnMergeLaw::MaterializeDispute => "materialize_dispute",
            ColumnMergeLaw::CrdtCounter => "crdt_counter",
            ColumnMergeLaw::LatestWins => "latest_wins",
        }
    }
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "strict_abort" => Ok(ColumnMergeLaw::StrictAbort),
            "materialize_dispute" => Ok(ColumnMergeLaw::MaterializeDispute),
            "crdt_counter" | "sum" => Ok(ColumnMergeLaw::CrdtCounter),
            "latest_wins" => Ok(ColumnMergeLaw::LatestWins),
            _ => Err(format!("unknown ColumnMergeLaw '{}'", s)),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColumnDef {
    pub name: String,
    pub col_type: ColType,
    pub nullable: bool,
    pub merge_law: ColumnMergeLaw,
}

impl ColumnDef {
    pub fn new(name: impl Into<String>, col_type: ColType) -> Self {
        Self {
            name: name.into(),
            col_type,
            nullable: false,
            merge_law: ColumnMergeLaw::MaterializeDispute,
        }
    }

    pub fn with_merge_law(mut self, law: ColumnMergeLaw) -> Self {
        self.merge_law = law;
        self
    }

    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("col_type", self.col_type.to_json()),
            ("merge_law", Json::str(self.merge_law.as_str())),
            ("name", Json::str(&self.name)),
            ("nullable", Json::Bool(self.nullable)),
        ])
    }

    pub fn from_json(j: &Json) -> Result<Self, String> {
        Ok(Self {
            name: j
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or("missing col name")?
                .to_string(),
            col_type: ColType::from_json(j.get("col_type").ok_or("missing col_type")?)?,
            nullable: j.get("nullable").and_then(|v| v.as_bool()).unwrap_or(false),
            merge_law: ColumnMergeLaw::parse(
                j.get("merge_law")
                    .and_then(|v| v.as_str())
                    .unwrap_or("materialize_dispute"),
            )?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableSchemaVersion {
    pub version: u32,
    pub columns: Vec<ColumnDef>,
    pub pk_index: usize,
}

impl TableSchemaVersion {
    pub fn col_index(&self, name: &str) -> Option<usize> {
        self.columns.iter().position(|c| c.name == name)
    }

    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            (
                "columns",
                Json::Array(self.columns.iter().map(|c| c.to_json()).collect()),
            ),
            ("pk_index", Json::Int(self.pk_index as i64)),
            ("version", Json::Int(self.version as i64)),
        ])
    }

    pub fn from_json(j: &Json) -> Result<Self, String> {
        let cols = j
            .get("columns")
            .and_then(|v| v.as_array())
            .ok_or("missing schema.columns")?
            .iter()
            .map(ColumnDef::from_json)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            version: j.get("version").and_then(|v| v.as_i64()).unwrap_or(1) as u32,
            columns: cols,
            pk_index: j.get("pk_index").and_then(|v| v.as_i64()).unwrap_or(0) as usize,
        })
    }
}

/// Bidirectional schema evolution lens step (`v -> v+1` and `v+1 -> v`).
#[derive(Clone, Debug, PartialEq)]
pub enum LensOp {
    RenameColumn {
        old_name: String,
        new_name: String,
    },
    AddColumn {
        col: ColumnDef,
        default: Cell,
    },
    DropColumn {
        col_name: String,
        fallback_col: ColumnDef,
        fallback_default: Cell,
    },
    WidenIntToFloat {
        col_name: String,
    },
    SplitColumn {
        source_col: String,
        delimiter: String,
        left_col: String,
        right_col: String,
    },
    JoinColumns {
        left_col: String,
        right_col: String,
        delimiter: String,
        target_col: String,
    },
}

impl LensOp {
    /// Apply schema metadata transition `v -> v+1`.
    pub fn evolve_schema(&self, prev: &TableSchemaVersion) -> Result<TableSchemaVersion, String> {
        let mut next = prev.clone();
        next.version = prev.version + 1;
        match self {
            LensOp::RenameColumn { old_name, new_name } => {
                let idx = next
                    .col_index(old_name)
                    .ok_or_else(|| format!("lens RenameColumn: '{}' not found", old_name))?;
                next.columns[idx].name = new_name.clone();
            }
            LensOp::AddColumn { col, .. } => {
                if next.col_index(&col.name).is_some() {
                    return Err(format!("lens AddColumn: '{}' already exists", col.name));
                }
                next.columns.push(col.clone());
            }
            LensOp::DropColumn { col_name, .. } => {
                let idx = next
                    .col_index(col_name)
                    .ok_or_else(|| format!("lens DropColumn: '{}' not found", col_name))?;
                if idx == next.pk_index {
                    return Err("cannot drop primary key column".to_string());
                }
                next.columns.remove(idx);
                if idx < next.pk_index {
                    next.pk_index -= 1;
                }
            }
            LensOp::WidenIntToFloat { col_name } => {
                let idx = next
                    .col_index(col_name)
                    .ok_or_else(|| format!("lens WidenIntToFloat: '{}' not found", col_name))?;
                next.columns[idx].col_type = ColType::Float64;
            }
            LensOp::SplitColumn {
                source_col,
                delimiter,
                left_col,
                right_col,
            } => {
                if delimiter.is_empty() {
                    return Err("lens SplitColumn: delimiter cannot be empty".to_string());
                }
                if left_col == right_col {
                    return Err("lens SplitColumn: left_col and right_col must differ".to_string());
                }
                let idx = next
                    .col_index(source_col)
                    .ok_or_else(|| format!("lens SplitColumn: '{}' not found", source_col))?;
                if idx == next.pk_index {
                    return Err("cannot split primary key column".to_string());
                }
                let law = next.columns[idx].merge_law;
                next.columns[idx] = ColumnDef::new(left_col, ColType::Text).with_merge_law(law);
                next.columns
                    .insert(idx + 1, ColumnDef::new(right_col, ColType::Text).with_merge_law(law));
                if idx < next.pk_index {
                    next.pk_index += 1;
                }
            }
            LensOp::JoinColumns {
                left_col,
                right_col,
                delimiter,
                target_col,
            } => {
                if delimiter.is_empty() {
                    return Err("lens JoinColumns: delimiter cannot be empty".to_string());
                }
                let l_idx = next
                    .col_index(left_col)
                    .ok_or_else(|| format!("lens JoinColumns: '{}' not found", left_col))?;
                let r_idx = next
                    .col_index(right_col)
                    .ok_or_else(|| format!("lens JoinColumns: '{}' not found", right_col))?;
                if l_idx == r_idx {
                    return Err("lens JoinColumns: left_col and right_col must differ".to_string());
                }
                if l_idx == next.pk_index || r_idx == next.pk_index {
                    return Err("cannot join primary key column".to_string());
                }
                let law = next.columns[l_idx].merge_law;
                next.columns[l_idx] = ColumnDef::new(target_col, ColType::Text).with_merge_law(law);
                next.columns.remove(r_idx);
                if r_idx < next.pk_index {
                    next.pk_index -= 1;
                }
            }
        }
        Ok(next)
    }

    /// Transform a row FORWARD (`v -> v+1`).
    pub fn forward(&self, prev_schema: &TableSchemaVersion, row: &BinaryRow) -> Result<BinaryRow, String> {
        let mut cells = row.cells.clone();
        match self {
            LensOp::RenameColumn { .. } => {}
            LensOp::AddColumn { default, .. } => {
                cells.push(default.clone());
            }
            LensOp::DropColumn { col_name, .. } => {
                if let Some(idx) = prev_schema.col_index(col_name) {
                    if idx < cells.len() {
                        cells.remove(idx);
                    }
                }
            }
            LensOp::WidenIntToFloat { col_name } => {
                if let Some(idx) = prev_schema.col_index(col_name) {
                    if let Some(cell) = cells.get_mut(idx) {
                        *cell = match cell.clone() {
                            Cell::Known(Scalar::Int64(n)) => Cell::Known(Scalar::Float64(n as f64)),
                            Cell::Provisional(Scalar::Int64(n)) => {
                                Cell::Provisional(Scalar::Float64(n as f64))
                            }
                            Cell::Disputed(vals) => Cell::Disputed(
                                vals.into_iter()
                                    .map(|v| match v {
                                        Scalar::Int64(n) => Scalar::Float64(n as f64),
                                        other => other,
                                    })
                                    .collect(),
                            ),
                            other => other,
                        };
                    }
                }
            }
            LensOp::SplitColumn {
                source_col,
                delimiter,
                ..
            } => {
                let idx = prev_schema
                    .col_index(source_col)
                    .ok_or("missing source_col during forward SplitColumn")?;
                let (left_cell, right_cell) = match cells.get(idx) {
                    Some(c) => split_cell(c, delimiter),
                    None => (Cell::Unknown, Cell::Unknown),
                };
                cells[idx] = left_cell;
                cells.insert(idx + 1, right_cell);
            }
            LensOp::JoinColumns {
                left_col,
                right_col,
                delimiter,
                ..
            } => {
                let l_idx = prev_schema
                    .col_index(left_col)
                    .ok_or("missing left_col during forward JoinColumns")?;
                let r_idx = prev_schema
                    .col_index(right_col)
                    .ok_or("missing right_col during forward JoinColumns")?;
                let joined = match (cells.get(l_idx), cells.get(r_idx)) {
                    (Some(l), Some(r)) => join_cells(l, r, delimiter),
                    _ => Cell::Unknown,
                };
                cells[l_idx] = joined;
                cells.remove(r_idx);
            }
        }
        Ok(BinaryRow {
            schema_version: prev_schema.version + 1,
            meta: row.meta.clone(),
            cells,
        })
    }

    /// Transform a row BACKWARD (`v+1 -> v`), allowing legacy clients to read & write live v+1 rows!
    pub fn backward(
        &self,
        prev_schema: &TableSchemaVersion,
        next_schema: &TableSchemaVersion,
        row: &BinaryRow,
    ) -> Result<BinaryRow, String> {
        let mut cells = row.cells.clone();
        match self {
            LensOp::RenameColumn { .. } => {}
            LensOp::AddColumn { col, .. } => {
                if let Some(idx) = next_schema.col_index(&col.name) {
                    if idx < cells.len() {
                        cells.remove(idx);
                    }
                }
            }
            LensOp::DropColumn {
                col_name,
                fallback_default,
                ..
            } => {
                if let Some(idx) = prev_schema.col_index(col_name) {
                    cells.insert(idx, fallback_default.clone());
                }
            }
            LensOp::WidenIntToFloat { col_name } => {
                if let Some(idx) = next_schema.col_index(col_name) {
                    if let Some(cell) = cells.get_mut(idx) {
                        *cell = match cell.clone() {
                            Cell::Known(Scalar::Float64(f)) => {
                                Cell::Known(Scalar::Int64(f.round() as i64))
                            }
                            Cell::Provisional(Scalar::Float64(f)) => {
                                Cell::Provisional(Scalar::Int64(f.round() as i64))
                            }
                            Cell::Disputed(vals) => Cell::Disputed(
                                vals.into_iter()
                                    .map(|v| match v {
                                        Scalar::Float64(f) => Scalar::Int64(f.round() as i64),
                                        other => other,
                                    })
                                    .collect(),
                            ),
                            other => other,
                        };
                    }
                }
            }
            LensOp::SplitColumn {
                delimiter,
                left_col,
                right_col,
                ..
            } => {
                let l_idx = next_schema
                    .col_index(left_col)
                    .ok_or("missing left_col during backward SplitColumn")?;
                let r_idx = next_schema
                    .col_index(right_col)
                    .ok_or("missing right_col during backward SplitColumn")?;
                let joined = match (cells.get(l_idx), cells.get(r_idx)) {
                    (Some(l), Some(r)) => join_cells(l, r, delimiter),
                    _ => Cell::Unknown,
                };
                cells[l_idx] = joined;
                cells.remove(r_idx);
            }
            LensOp::JoinColumns {
                left_col,
                right_col,
                delimiter,
                target_col,
            } => {
                let t_idx = next_schema
                    .col_index(target_col)
                    .ok_or("missing target_col during backward JoinColumns")?;
                let orig_l_idx = prev_schema
                    .col_index(left_col)
                    .ok_or("missing left_col in prev_schema during backward JoinColumns")?;
                let orig_r_idx = prev_schema
                    .col_index(right_col)
                    .ok_or("missing right_col in prev_schema during backward JoinColumns")?;
                let (l_cell, r_cell) = match cells.get(t_idx) {
                    Some(c) => split_cell(c, delimiter),
                    None => (Cell::Unknown, Cell::Unknown),
                };
                // Place left_cell back at t_idx, then re-insert right_cell at its original position.
                cells[t_idx] = l_cell;
                if orig_r_idx <= orig_l_idx {
                    cells.insert(orig_r_idx, r_cell);
                } else {
                    cells.insert(orig_r_idx.min(cells.len()), r_cell);
                }
            }
        }
        Ok(BinaryRow {
            schema_version: prev_schema.version,
            meta: row.meta.clone(),
            cells,
        })
    }

    /// Foster-Pierce asymmetric putback (`put(v_incoming, s_existing) -> s_new`) mapping a
    /// lower-version write (`v`) onto an existing higher-version row (`v+1`) without clobbering
    /// higher-version complement state (e.g., preserving `("Mary Ann", "Smith")` across `SplitColumn`,
    /// preserving fractional `Float64` precision across `WidenIntToFloat`, and preserving `AddColumn`
    /// values whenever the lower-version projection of those columns did not change).
    pub fn put_forward(
        &self,
        prev_schema: &TableSchemaVersion,
        next_schema: &TableSchemaVersion,
        incoming_prev: &BinaryRow,
        existing_next: &BinaryRow,
    ) -> Result<BinaryRow, String> {
        let mut out = self.forward(prev_schema, incoming_prev)?;
        let old_prev = self.backward(prev_schema, next_schema, existing_next)?;
        match self {
            LensOp::RenameColumn { .. } | LensOp::DropColumn { .. } | LensOp::JoinColumns { .. } => {}
            LensOp::AddColumn { col, .. } => {
                if let Some(idx) = next_schema.col_index(&col.name) {
                    if let Some(existing_cell) = existing_next.cells.get(idx) {
                        out.cells[idx] = existing_cell.clone();
                    }
                }
            }
            LensOp::WidenIntToFloat { col_name } => {
                if let (Some(p_idx), Some(n_idx)) = (
                    prev_schema.col_index(col_name),
                    next_schema.col_index(col_name),
                ) {
                    if incoming_prev.cells.get(p_idx) == old_prev.cells.get(p_idx) {
                        if let Some(existing_cell) = existing_next.cells.get(n_idx) {
                            out.cells[n_idx] = existing_cell.clone();
                        }
                    }
                }
            }
            LensOp::SplitColumn {
                source_col,
                left_col,
                right_col,
                ..
            } => {
                if let (Some(s_idx), Some(l_idx), Some(r_idx)) = (
                    prev_schema.col_index(source_col),
                    next_schema.col_index(left_col),
                    next_schema.col_index(right_col),
                ) {
                    if incoming_prev.cells.get(s_idx) == old_prev.cells.get(s_idx) {
                        if let (Some(el), Some(er)) = (
                            existing_next.cells.get(l_idx),
                            existing_next.cells.get(r_idx),
                        ) {
                            out.cells[l_idx] = el.clone();
                            out.cells[r_idx] = er.clone();
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    /// Dual Foster-Pierce putback (`put_backward(v_incoming_next, s_existing_prev) -> s_new_prev`)
    /// preserving lower-version complement state for coarser forward lenses (`DropColumn`, `JoinColumns`).
    pub fn put_backward(
        &self,
        prev_schema: &TableSchemaVersion,
        next_schema: &TableSchemaVersion,
        incoming_next: &BinaryRow,
        existing_prev: &BinaryRow,
    ) -> Result<BinaryRow, String> {
        let mut out = self.backward(prev_schema, next_schema, incoming_next)?;
        let old_next = self.forward(prev_schema, existing_prev)?;
        match self {
            LensOp::DropColumn { col_name, .. } => {
                if let Some(idx) = prev_schema.col_index(col_name) {
                    if let Some(existing_cell) = existing_prev.cells.get(idx) {
                        out.cells[idx] = existing_cell.clone();
                    }
                }
            }
            LensOp::JoinColumns {
                left_col,
                right_col,
                target_col,
                ..
            } => {
                if let (Some(t_idx), Some(l_idx), Some(r_idx)) = (
                    next_schema.col_index(target_col),
                    prev_schema.col_index(left_col),
                    prev_schema.col_index(right_col),
                ) {
                    if incoming_next.cells.get(t_idx) == old_next.cells.get(t_idx) {
                        if let (Some(el), Some(er)) = (
                            existing_prev.cells.get(l_idx),
                            existing_prev.cells.get(r_idx),
                        ) {
                            out.cells[l_idx] = el.clone();
                            out.cells[r_idx] = er.clone();
                        }
                    }
                }
            }
            _ => {}
        }
        Ok(out)
    }

    pub fn to_json(&self) -> Json {
        match self {
            LensOp::RenameColumn { old_name, new_name } => Json::obj(vec![
                ("new_name", Json::str(new_name)),
                ("old_name", Json::str(old_name)),
                ("op", Json::str("rename")),
            ]),
            LensOp::AddColumn { col, default } => {
                let mut enc = Vec::new();
                default.encode(&mut enc);
                Json::obj(vec![
                    ("col", col.to_json()),
                    ("default_hex", Json::str(hex_bytes(&enc))),
                    ("op", Json::str("add")),
                ])
            }
            LensOp::DropColumn {
                col_name,
                fallback_col,
                fallback_default,
            } => {
                let mut enc = Vec::new();
                fallback_default.encode(&mut enc);
                Json::obj(vec![
                    ("col_name", Json::str(col_name)),
                    ("fallback_col", fallback_col.to_json()),
                    ("fallback_hex", Json::str(hex_bytes(&enc))),
                    ("op", Json::str("drop")),
                ])
            }
            LensOp::WidenIntToFloat { col_name } => Json::obj(vec![
                ("col_name", Json::str(col_name)),
                ("op", Json::str("widen_i64_f64")),
            ]),
            LensOp::SplitColumn {
                source_col,
                delimiter,
                left_col,
                right_col,
            } => Json::obj(vec![
                ("delimiter", Json::str(delimiter)),
                ("left_col", Json::str(left_col)),
                ("op", Json::str("split")),
                ("right_col", Json::str(right_col)),
                ("source_col", Json::str(source_col)),
            ]),
            LensOp::JoinColumns {
                left_col,
                right_col,
                delimiter,
                target_col,
            } => Json::obj(vec![
                ("delimiter", Json::str(delimiter)),
                ("left_col", Json::str(left_col)),
                ("op", Json::str("join")),
                ("right_col", Json::str(right_col)),
                ("target_col", Json::str(target_col)),
            ]),
        }
    }

    pub fn from_json(j: &Json) -> Result<Self, String> {
        let op = j.get("op").and_then(|v| v.as_str()).ok_or("missing lens op")?;
        let gs = |k: &str| {
            j.get(k)
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .ok_or_else(|| format!("missing lens field '{}'", k))
        };
        match op {
            "rename" => Ok(LensOp::RenameColumn {
                old_name: gs("old_name")?,
                new_name: gs("new_name")?,
            }),
            "add" => {
                let col = ColumnDef::from_json(j.get("col").ok_or("missing col")?)?;
                let bytes = unhex_bytes(&gs("default_hex")?)?;
                let mut pos = 0;
                let default = Cell::decode(&bytes, &mut pos)?;
                Ok(LensOp::AddColumn { col, default })
            }
            "drop" => {
                let fallback_col =
                    ColumnDef::from_json(j.get("fallback_col").ok_or("missing fallback_col")?)?;
                let bytes = unhex_bytes(&gs("fallback_hex")?)?;
                let mut pos = 0;
                let fallback_default = Cell::decode(&bytes, &mut pos)?;
                Ok(LensOp::DropColumn {
                    col_name: gs("col_name")?,
                    fallback_col,
                    fallback_default,
                })
            }
            "widen_i64_f64" => Ok(LensOp::WidenIntToFloat {
                col_name: gs("col_name")?,
            }),
            "split" => Ok(LensOp::SplitColumn {
                source_col: gs("source_col")?,
                delimiter: gs("delimiter")?,
                left_col: gs("left_col")?,
                right_col: gs("right_col")?,
            }),
            "join" => Ok(LensOp::JoinColumns {
                left_col: gs("left_col")?,
                right_col: gs("right_col")?,
                delimiter: gs("delimiter")?,
                target_col: gs("target_col")?,
            }),
            other => Err(format!("unknown lens op '{}'", other)),
        }
    }
}

#[derive(Clone, Debug)]
pub struct TableCatalogEntry {
    pub name: String,
    pub world_mode: WorldMode,
    pub latest_version: u32,
    pub versions: BTreeMap<u32, TableSchemaVersion>,
    /// Lens transitions `lenses[i]` maps version `(i+1) <-> (i+2)`.
    pub lenses: Vec<LensOp>,
    pub indexed_cols: BTreeSet<String>,
    pub vector_cols: BTreeSet<String>,
}

impl TableCatalogEntry {
    pub fn new(
        name: impl Into<String>,
        world_mode: WorldMode,
        columns: Vec<ColumnDef>,
        pk_index: usize,
    ) -> Result<Self, String> {
        let name = name.into();
        if columns.is_empty() || pk_index >= columns.len() {
            return Err("invalid table schema columns or pk_index".to_string());
        }
        let mut vector_cols = BTreeSet::new();
        for c in &columns {
            if matches!(c.col_type, ColType::Vector(_)) {
                vector_cols.insert(c.name.clone());
            }
        }
        let v1 = TableSchemaVersion {
            version: 1,
            columns,
            pk_index,
        };
        let mut versions = BTreeMap::new();
        versions.insert(1, v1);
        Ok(Self {
            name,
            world_mode,
            latest_version: 1,
            versions,
            lenses: Vec::new(),
            indexed_cols: BTreeSet::new(),
            vector_cols,
        })
    }

    pub fn latest_schema(&self) -> &TableSchemaVersion {
        &self.versions[&self.latest_version]
    }

    pub fn schema_at(&self, version: u32) -> Result<&TableSchemaVersion, String> {
        self.versions
            .get(&version)
            .ok_or_else(|| format!("table '{}' has no schema version v{}", self.name, version))
    }

    /// O(1) schema evolution: appends a bidirectional lens without touching a single stored row!
    pub fn evolve(&mut self, op: LensOp) -> Result<u32, String> {
        let prev = self.latest_schema().clone();
        let next = op.evolve_schema(&prev)?;
        let next_v = next.version;
        if let LensOp::AddColumn { ref col, .. } = op {
            if matches!(col.col_type, ColType::Vector(_)) {
                self.vector_cols.insert(col.name.clone());
            }
        }
        self.versions.insert(next_v, next);
        self.lenses.push(op);
        self.latest_version = next_v;
        Ok(next_v)
    }

    /// Project ANY stored binary row bidirectionally from its stored `schema_version` to `target_version`!
    pub fn project_row(&self, row: &BinaryRow, target_version: u32) -> Result<BinaryRow, String> {
        if row.schema_version == target_version {
            return Ok(row.clone());
        }
        let mut cur = row.clone();
        if cur.schema_version < target_version {
            while cur.schema_version < target_version {
                let v = cur.schema_version;
                let prev_s = self.schema_at(v)?;
                let lens = self
                    .lenses
                    .get((v - 1) as usize)
                    .ok_or_else(|| format!("missing forward lens from v{}", v))?;
                cur = lens.forward(prev_s, &cur)?;
            }
        } else {
            while cur.schema_version > target_version {
                let v_next = cur.schema_version;
                let v_prev = v_next - 1;
                let prev_s = self.schema_at(v_prev)?;
                let next_s = self.schema_at(v_next)?;
                let lens = self
                    .lenses
                    .get((v_prev - 1) as usize)
                    .ok_or_else(|| format!("missing backward lens from v{}", v_next))?;
                cur = lens.backward(prev_s, next_s, &cur)?;
            }
        }
        Ok(cur)
    }

    /// Multi-hop Foster-Pierce putback: apply an incoming write at `incoming.schema_version` on top
    /// of an existing row at `existing.schema_version` while preserving complement data (such as
    /// `("Mary Ann", "Smith")` split boundaries, `Float64` precision, and `AddColumn` fields).
    pub fn put_row_with_existing(
        &self,
        incoming: &BinaryRow,
        existing: &BinaryRow,
    ) -> Result<BinaryRow, String> {
        if incoming.schema_version == existing.schema_version {
            return Ok(incoming.clone());
        }
        if incoming.schema_version < existing.schema_version {
            // Precompute existing row projected down to each intermediate version
            let lo = incoming.schema_version;
            let hi = existing.schema_version;
            let mut existing_at: BTreeMap<u32, BinaryRow> = BTreeMap::new();
            existing_at.insert(hi, existing.clone());
            for v in (lo..hi).rev() {
                let prev_s = self.schema_at(v)?;
                let next_s = self.schema_at(v + 1)?;
                let lens = self
                    .lenses
                    .get((v - 1) as usize)
                    .ok_or_else(|| format!("missing backward lens from v{}", v + 1))?;
                let down = lens.backward(prev_s, next_s, &existing_at[&(v + 1)])?;
                existing_at.insert(v, down);
            }

            let mut cur = incoming.clone();
            for v in lo..hi {
                let prev_s = self.schema_at(v)?;
                let next_s = self.schema_at(v + 1)?;
                let lens = self
                    .lenses
                    .get((v - 1) as usize)
                    .ok_or_else(|| format!("missing forward lens from v{}", v))?;
                cur = lens.put_forward(prev_s, next_s, &cur, &existing_at[&(v + 1)])?;
            }
            Ok(cur)
        } else {
            // `incoming` is at a newer version than `existing`; return `incoming` directly unless
            // a caller explicitly invokes `put_row_backward_with_existing`.
            Ok(incoming.clone())
        }
    }

    /// Multi-hop backward Foster-Pierce putback for coarser forward lenses (`DropColumn`, `JoinColumns`):
    /// maps an incoming write at `incoming.schema_version > existing.schema_version` back to
    /// `existing.schema_version` while preserving dropped/joined complement fields when unchanged.
    pub fn put_row_backward_with_existing(
        &self,
        incoming: &BinaryRow,
        existing: &BinaryRow,
    ) -> Result<BinaryRow, String> {
        if incoming.schema_version <= existing.schema_version {
            return self.put_row_with_existing(incoming, existing);
        }
        let lo = existing.schema_version;
        let hi = incoming.schema_version;
        let mut existing_at: BTreeMap<u32, BinaryRow> = BTreeMap::new();
        existing_at.insert(lo, existing.clone());
        for v in lo..hi {
            let prev_s = self.schema_at(v)?;
            let lens = self
                .lenses
                .get((v - 1) as usize)
                .ok_or_else(|| format!("missing forward lens from v{}", v))?;
            let up = lens.forward(prev_s, &existing_at[&v])?;
            existing_at.insert(v + 1, up);
        }

        let mut cur = incoming.clone();
        for v in (lo..hi).rev() {
            let prev_s = self.schema_at(v)?;
            let next_s = self.schema_at(v + 1)?;
            let lens = self
                .lenses
                .get((v - 1) as usize)
                .ok_or_else(|| format!("missing backward lens from v{}", v + 1))?;
            cur = lens.put_backward(prev_s, next_s, &cur, &existing_at[&v])?;
        }
        Ok(cur)
    }

    pub fn to_json(&self) -> Json {
        let mut vers = BTreeMap::new();
        for (k, v) in &self.versions {
            vers.insert(k.to_string(), v.to_json());
        }
        Json::obj(vec![
            (
                "indexed_cols",
                Json::Array(self.indexed_cols.iter().map(Json::str).collect()),
            ),
            ("latest_version", Json::Int(self.latest_version as i64)),
            (
                "lenses",
                Json::Array(self.lenses.iter().map(|l| l.to_json()).collect()),
            ),
            ("name", Json::str(&self.name)),
            (
                "vector_cols",
                Json::Array(self.vector_cols.iter().map(Json::str).collect()),
            ),
            ("versions", Json::Object(vers)),
            ("world_mode", Json::str(self.world_mode.as_str())),
        ])
    }

    pub fn from_json(j: &Json) -> Result<Self, String> {
        let mut versions = BTreeMap::new();
        if let Some(obj) = j.get("versions").and_then(|v| v.as_object()) {
            for (k, v) in obj {
                let ver = k.parse::<u32>().map_err(|_| "invalid version key")?;
                versions.insert(ver, TableSchemaVersion::from_json(v)?);
            }
        }
        let lenses = j
            .get("lenses")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .map(LensOp::from_json)
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?
            .unwrap_or_default();
        let indexed_cols = j
            .get("indexed_cols")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let vector_cols = j
            .get("vector_cols")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        Ok(Self {
            name: j
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or("missing table name")?
                .to_string(),
            world_mode: WorldMode::parse(
                j.get("world_mode")
                    .and_then(|v| v.as_str())
                    .unwrap_or("closed"),
            )?,
            latest_version: j
                .get("latest_version")
                .and_then(|v| v.as_i64())
                .unwrap_or(1) as u32,
            versions,
            lenses,
            indexed_cols,
            vector_cols,
        })
    }
}

fn split_scalar(s: &Scalar, delimiter: &str) -> (Scalar, Scalar) {
    match s {
        Scalar::Text(txt) => {
            if let Some((l, r)) = txt.split_once(delimiter) {
                (Scalar::Text(l.to_string()), Scalar::Text(r.to_string()))
            } else {
                // No delimiter present (e.g. "Madonna", "Prince", ""): distinguish from trailing
                // delimiter ("Prince ") by setting the right half to Scalar::Null instead of "".
                (Scalar::Text(txt.clone()), Scalar::Null)
            }
        }
        Scalar::Null => (Scalar::Null, Scalar::Null),
        other => (other.clone(), Scalar::Null),
    }
}

fn join_scalars(l: &Scalar, r: &Scalar, delimiter: &str) -> Scalar {
    match (l, r) {
        (Scalar::Text(lt), Scalar::Text(rt)) => {
            Scalar::Text(format!("{}{}{}", lt, delimiter, rt))
        }
        (Scalar::Text(lt), Scalar::Null) => Scalar::Text(lt.clone()),
        (Scalar::Null, Scalar::Null) => Scalar::Null,
        (Scalar::Null, Scalar::Text(rt)) => Scalar::Text(format!("{}{}", delimiter, rt)),
        _ => l.clone(),
    }
}

fn split_cell(cell: &Cell, delimiter: &str) -> (Cell, Cell) {
    match cell {
        Cell::Known(s) => {
            let (l, r) = split_scalar(s, delimiter);
            (Cell::Known(l), Cell::Known(r))
        }
        Cell::Provisional(s) => {
            let (l, r) = split_scalar(s, delimiter);
            (Cell::Provisional(l), Cell::Provisional(r))
        }
        Cell::Disputed(vals) => {
            let mut ls = Vec::with_capacity(vals.len());
            let mut rs = Vec::with_capacity(vals.len());
            for v in vals {
                let (l, r) = split_scalar(v, delimiter);
                ls.push(l);
                rs.push(r);
            }
            (Cell::Disputed(ls), Cell::Disputed(rs))
        }
        Cell::Unknown => (Cell::Unknown, Cell::Unknown),
        Cell::Refuted => (Cell::Refuted, Cell::Refuted),
    }
}

fn join_cells(l: &Cell, r: &Cell, delimiter: &str) -> Cell {
    match (l, r) {
        (Cell::Known(ls), Cell::Known(rs)) => Cell::Known(join_scalars(ls, rs, delimiter)),
        (Cell::Provisional(ls), Cell::Provisional(rs)) => {
            Cell::Provisional(join_scalars(ls, rs, delimiter))
        }
        (Cell::Disputed(lvs), Cell::Disputed(rvs)) if lvs.len() == rvs.len() => Cell::Disputed(
            lvs.iter()
                .zip(rvs.iter())
                .map(|(a, b)| join_scalars(a, b, delimiter))
                .collect(),
        ),
        (Cell::Unknown, Cell::Unknown) => Cell::Unknown,
        (Cell::Refuted, Cell::Refuted) => Cell::Refuted,
        (Cell::Known(Scalar::Text(lt)), Cell::Unknown | Cell::Refuted) => {
            Cell::Known(Scalar::Text(lt.clone()))
        }
        (Cell::Provisional(Scalar::Text(lt)), Cell::Unknown | Cell::Refuted) => {
            Cell::Provisional(Scalar::Text(lt.clone()))
        }
        _ => l.clone(),
    }
}

fn hex_bytes(b: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &byte in b {
        s.push(HEX[(byte >> 4) as usize] as char);
        s.push(HEX[(byte & 0x0f) as usize] as char);
    }
    s
}

fn unhex_bytes(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err("odd hex string".to_string());
    }
    let raw = s.as_bytes();
    let mut out = Vec::with_capacity(raw.len() / 2);
    let nib = |c: u8| -> Result<u8, String> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err("invalid hex char".to_string()),
        }
    };
    for i in (0..raw.len()).step_by(2) {
        out.push((nib(raw[i])? << 4) | nib(raw[i + 1])?);
    }
    Ok(out)
}
