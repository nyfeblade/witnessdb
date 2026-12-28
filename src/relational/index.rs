//! Unified Transactional Secondary Range Indexes, Adaptive Workload Auto-Indexer,
//! and Transactional Vector Similarity Search (`Vec<f32>` inside the exact same Merkle snapshot).

use std::collections::{BTreeMap, HashMap};

use crate::json::Json;
use crate::model::Clearance;
use crate::relational::codec::{decode_order_key_prefix, encode_order_key, BinaryRow, Cell, Scalar};
use crate::relational::schema::TableCatalogEntry;
use crate::storage::TieredStore;

#[derive(Clone, Debug)]
pub struct AutoIndexEvent {
    pub table: String,
    pub column: String,
    pub scan_hits: u32,
    pub rows_indexed: usize,
}

impl AutoIndexEvent {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("column", Json::str(&self.column)),
            ("rows_indexed", Json::Int(self.rows_indexed as i64)),
            ("scan_hits", Json::Int(self.scan_hits as i64)),
            ("table", Json::str(&self.table)),
        ])
    }
}

#[derive(Clone, Debug)]
pub struct VectorHit {
    pub pk_scalar: Scalar,
    pub similarity: f32,
    pub row: BinaryRow,
}

/// Key helpers for secondary indexes and transactional vector projections inside TieredStore.
pub fn sec_index_prefix(table: &str, col: &str) -> Vec<u8> {
    format!("rel/idx/{}/{}/", table, col).into_bytes()
}

pub fn sec_index_key(table: &str, col: &str, val: &Scalar, pk_bytes: &[u8]) -> Vec<u8> {
    let mut k = sec_index_prefix(table, col);
    k.extend_from_slice(&encode_order_key(val));
    k.push(0x01); // separator between order-encoded value and pk
    k.extend_from_slice(pk_bytes);
    k
}

pub fn vector_proj_prefix(table: &str, col: &str) -> Vec<u8> {
    format!("rel/vec/{}/{}/", table, col).into_bytes()
}

pub fn vector_proj_key(table: &str, col: &str, pk_bytes: &[u8]) -> Vec<u8> {
    let mut k = vector_proj_prefix(table, col);
    k.extend_from_slice(pk_bytes);
    k
}

pub fn encode_f32_slice(v: &[f32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len() * 4);
    for &x in v {
        out.extend_from_slice(&x.to_le_bytes());
    }
    out
}

pub fn decode_f32_slice(bytes: &[u8]) -> Vec<f32> {
    let n = bytes.len() / 4;
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let bits = u32::from_le_bytes([
            bytes[4 * i],
            bytes[4 * i + 1],
            bytes[4 * i + 2],
            bytes[4 * i + 3],
        ]);
        out.push(f32::from_bits(bits));
    }
    out
}

#[inline]
pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    let mut dot = 0.0_f32;
    let mut na = 0.0_f32;
    let mut nb = 0.0_f32;
    for i in 0..a.len() {
        dot += a[i] * b[i];
        na += a[i] * a[i];
        nb += b[i] * b[i];
    }
    let denom = na.sqrt() * nb.sqrt();
    if denom == 0.0 {
        0.0
    } else {
        dot / denom
    }
}

/// Zero-allocation cosine similarity directly against raw little-endian f32 bytes.
#[inline]
pub fn cosine_similarity_le_bytes(query: &[f32], query_norm: f32, bytes: &[u8]) -> f32 {
    if query_norm == 0.0 || bytes.len() != query.len() * 4 {
        return 0.0;
    }
    let mut dot = 0.0_f32;
    let mut nb = 0.0_f32;
    for (i, &a) in query.iter().enumerate() {
        let off = i * 4;
        let b = f32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
        dot += a * b;
        nb += b * b;
    }
    let denom = query_norm * nb.sqrt();
    if denom == 0.0 {
        0.0
    } else {
        dot / denom
    }
}

/// Compute index & vector projection mutations for a row insert/update/delete.
pub fn emit_row_index_edits(
    cat: &TableCatalogEntry,
    pk_bytes: &[u8],
    old_row: Option<&BinaryRow>,
    new_row: Option<&BinaryRow>,
    edits: &mut BTreeMap<Vec<u8>, Option<Vec<u8>>>,
) -> Result<(), String> {
    let latest = cat.latest_schema();

    if let Some(old) = old_row {
        let proj = cat.project_row(old, cat.latest_version)?;
        for col_name in &cat.indexed_cols {
            if let Some(idx) = latest.col_index(col_name) {
                if let Some(Cell::Known(s)) = proj.cells.get(idx) {
                    edits.insert(sec_index_key(&cat.name, col_name, s, pk_bytes), None);
                }
            }
        }
        for col_name in &cat.vector_cols {
            edits.insert(vector_proj_key(&cat.name, col_name, pk_bytes), None);
        }
    }

    if let Some(new) = new_row {
        let proj = cat.project_row(new, cat.latest_version)?;
        for col_name in &cat.indexed_cols {
            if let Some(idx) = latest.col_index(col_name) {
                if let Some(Cell::Known(s)) = proj.cells.get(idx) {
                    edits.insert(
                        sec_index_key(&cat.name, col_name, s, pk_bytes),
                        Some(pk_bytes.to_vec()),
                    );
                }
            }
        }
        for col_name in &cat.vector_cols {
            if let Some(idx) = latest.col_index(col_name) {
                if let Some(Cell::Known(Scalar::Vector(v))) = proj.cells.get(idx) {
                    edits.insert(
                        vector_proj_key(&cat.name, col_name, pk_bytes),
                        Some(encode_f32_slice(v)),
                    );
                }
            }
        }
    }
    Ok(())
}

/// Query secondary range index `[lo, hi]` (inclusive/exclusive) in O(log N + K),
/// returning matching primary key byte slices!
pub fn range_scan_index(
    store: &TieredStore,
    table: &str,
    col: &str,
    lo: Option<(&Scalar, bool /* inclusive */)>,
    hi: Option<(&Scalar, bool /* inclusive */)>,
    branch: Option<&str>,
) -> Result<Vec<Vec<u8>>, String> {
    let prefix = sec_index_prefix(table, col);
    let start_bound = match lo {
        Some((s, true)) => {
            let mut k = prefix.clone();
            k.extend_from_slice(&encode_order_key(s));
            Some(k)
        }
        Some((s, false)) => {
            let mut k = prefix.clone();
            k.extend_from_slice(&encode_order_key(s));
            // Any entry for `s` has `0x01` + pk; exclusive `>` starts after `0x02`
            k.push(0x02);
            Some(k)
        }
        None => Some(prefix.clone()),
    };
    let end_bound = match hi {
        Some((s, true)) => {
            let mut k = prefix.clone();
            k.extend_from_slice(&encode_order_key(s));
            // Inclusive `<=`: stop at `0x02` (after all `s || 0x01 || pk`)
            k.push(0x02);
            Some(k)
        }
        Some((s, false)) => {
            let mut k = prefix.clone();
            k.extend_from_slice(&encode_order_key(s));
            Some(k)
        }
        None => decode_order_key_prefix(&prefix),
    };

    let entries = store.scan_range(start_bound.as_deref(), end_bound.as_deref(), branch)?;
    Ok(entries.into_iter().map(|(_, pk)| pk).collect())
}

/// Transactional top-K cosine similarity search over `rel/vec/<table>/<col>/` inside the exact
/// same Merkle snapshot (respecting branch isolation, valid-time, and confidentiality clearance).
pub fn transactional_vector_search(
    store: &TieredStore,
    cat: &TableCatalogEntry,
    col: &str,
    query_vec: &[f32],
    top_k: usize,
    as_of_ts: Option<i64>,
    clearance: &Clearance,
    branch: Option<&str>,
) -> Result<Vec<VectorHit>, String> {
    let prefix = vector_proj_prefix(&cat.name, col);
    let entries = store.scan_prefix(&prefix, branch)?;
    let q_norm = query_vec.iter().map(|&x| x * x).sum::<f32>().sqrt();
    let mut scored: Vec<(f32, Vec<u8>)> = Vec::with_capacity(entries.len());
    for (k, v_bytes) in entries {
        if let Some(pk) = k.strip_prefix(prefix.as_slice()) {
            let sim = cosine_similarity_le_bytes(query_vec, q_norm, &v_bytes);
            scored.push((sim, pk.to_vec()));
        }
    }
    scored.sort_by(|a, b| b.0.total_cmp(&a.0));

    let pk_idx = cat.latest_schema().pk_index;
    let mut hits = Vec::new();
    for (sim, pk) in scored {
        if hits.len() >= top_k {
            break;
        }
        let mut row_key = format!("rel/row/{}/", cat.name).into_bytes();
        row_key.extend_from_slice(&pk);
        let Some(raw) = store.get(&row_key, branch)? else {
            continue;
        };
        let row = BinaryRow::decode_binary(&raw)?;
        if !clearance.can_read(&row.meta.confidentiality) {
            continue;
        }
        if let Some(ts) = as_of_ts {
            if !row.meta.is_valid_at(ts) {
                continue;
            }
        }
        let proj = cat.project_row(&row, cat.latest_version)?;
        let pk_scalar = proj
            .cells
            .get(pk_idx)
            .and_then(|c| c.known_scalar().cloned())
            .unwrap_or(Scalar::Null);
        hits.push(VectorHit {
            pk_scalar,
            similarity: sim,
            row: proj,
        });
    }
    Ok(hits)
}

/// Adaptive Workload Auto-Indexer: tracks unindexed filter predicates and recommends
/// automatic index creation once a column exceeds `threshold` unindexed scans.
pub struct AutoIndexTracker {
    pub threshold: u32,
    counts: HashMap<(String, String), u32>,
    pub events: Vec<AutoIndexEvent>,
}

impl AutoIndexTracker {
    pub fn new(threshold: u32) -> Self {
        Self {
            threshold,
            counts: HashMap::new(),
            events: Vec::new(),
        }
    }

    /// Record an unindexed scan on `(table, col)`. Returns `Some(hits)` when threshold is reached!
    pub fn record_unindexed_scan(&mut self, table: &str, col: &str) -> Option<u32> {
        let key = (table.to_string(), col.to_string());
        let c = self.counts.entry(key).or_insert(0);
        *c += 1;
        if *c >= self.threshold {
            let hits = *c;
            Some(hits)
        } else {
            None
        }
    }

    pub fn reset(&mut self, table: &str, col: &str) {
        self.counts.remove(&(table.to_string(), col.to_string()));
    }
}
