//! Compact Binary Tuple Codec, Zero-Cost Epistemic Cell States, and Order-Preserving Key Encoding.
//!
//! Zero JSON on the hot path:
//! - Ordinary operational rows carry `flags = 0x00` (1 byte overhead, zero temporal/confidentiality bloat).
//! - Contested, unknown, refuted, or provisional cells carry a 1-byte epistemic state tag directly in the cell.
//! - Order-preserving binary keys (sign-flipped i64, IEEE-754 sortable f64, null-escaped UTF-8) allow
//!   secondary Prolly/Memtable range scans (`<`, `<=`, `>`, `>=`, `BETWEEN`) in O(log N + K) raw byte comparisons.

use std::cmp::Ordering;
use std::fmt;

use crate::json::Json;
use crate::model::{Confidentiality, Label};

#[derive(Clone, Debug, PartialEq)]
pub enum Scalar {
    Null,
    Bool(bool),
    Int64(i64),
    Float64(f64),
    Text(String),
    Bytes(Vec<u8>),
    Timestamp(i64),
    Vector(Vec<f32>),
}

impl Scalar {
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Scalar::Int64(n) => Some(*n as f64),
            Scalar::Float64(f) if f.is_finite() => Some(*f),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Scalar::Int64(n) | Scalar::Timestamp(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Scalar::Text(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_vector(&self) -> Option<&[f32]> {
        match self {
            Scalar::Vector(v) => Some(v.as_slice()),
            _ => None,
        }
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        encode_order_key(self)
    }

    pub fn to_json(&self) -> Json {
        match self {
            Scalar::Null => Json::Null,
            Scalar::Bool(b) => Json::Bool(*b),
            Scalar::Int64(n) => Json::Int(*n),
            Scalar::Float64(f) => Json::Float(*f),
            Scalar::Text(s) => Json::Str(s.clone()),
            Scalar::Bytes(b) => Json::Str(format!("0x{}", hex_encode(b))),
            Scalar::Timestamp(ts) => Json::Int(*ts),
            Scalar::Vector(v) => Json::Array(v.iter().map(|&x| Json::Float(x as f64)).collect()),
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Scalar::Null => out.push(0x00),
            Scalar::Bool(false) => out.push(0x01),
            Scalar::Bool(true) => out.push(0x02),
            Scalar::Int64(n) => {
                out.push(0x03);
                out.extend_from_slice(&n.to_be_bytes());
            }
            Scalar::Float64(f) => {
                out.push(0x04);
                out.extend_from_slice(&f.to_bits().to_be_bytes());
            }
            Scalar::Text(s) => {
                out.push(0x05);
                let b = s.as_bytes();
                out.extend_from_slice(&(b.len() as u32).to_be_bytes());
                out.extend_from_slice(b);
            }
            Scalar::Bytes(b) => {
                out.push(0x06);
                out.extend_from_slice(&(b.len() as u32).to_be_bytes());
                out.extend_from_slice(b);
            }
            Scalar::Timestamp(ts) => {
                out.push(0x07);
                out.extend_from_slice(&ts.to_be_bytes());
            }
            Scalar::Vector(v) => {
                out.push(0x08);
                out.extend_from_slice(&(v.len() as u32).to_be_bytes());
                for &x in v {
                    out.extend_from_slice(&x.to_le_bytes());
                }
            }
        }
    }

    pub fn decode(bytes: &[u8], pos: &mut usize) -> Result<Self, String> {
        if *pos >= bytes.len() {
            return Err("truncated scalar tag".to_string());
        }
        let tag = bytes[*pos];
        *pos += 1;
        match tag {
            0x00 => Ok(Scalar::Null),
            0x01 => Ok(Scalar::Bool(false)),
            0x02 => Ok(Scalar::Bool(true)),
            0x03 => Ok(Scalar::Int64(read_i64(bytes, pos)?)),
            0x04 => Ok(Scalar::Float64(f64::from_bits(read_u64(bytes, pos)?))),
            0x05 => {
                let slice = read_bytes(bytes, pos)?;
                let s = String::from_utf8(slice).map_err(|e| e.to_string())?;
                Ok(Scalar::Text(s))
            }
            0x06 => Ok(Scalar::Bytes(read_bytes(bytes, pos)?)),
            0x07 => Ok(Scalar::Timestamp(read_i64(bytes, pos)?)),
            0x08 => {
                let dim = read_u32(bytes, pos)? as usize;
                if *pos + dim * 4 > bytes.len() {
                    return Err("truncated vector payload".to_string());
                }
                let mut v = Vec::with_capacity(dim);
                for _ in 0..dim {
                    let bits = u32::from_le_bytes([
                        bytes[*pos],
                        bytes[*pos + 1],
                        bytes[*pos + 2],
                        bytes[*pos + 3],
                    ]);
                    *pos += 4;
                    v.push(f32::from_bits(bits));
                }
                Ok(Scalar::Vector(v))
            }
            other => Err(format!("unknown scalar binary tag 0x{:02x}", other)),
        }
    }

    pub fn cmp_total(&self, other: &Self) -> Ordering {
        encode_order_key(self).cmp(&encode_order_key(other))
    }
}

impl fmt::Display for Scalar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Scalar::Null => write!(f, "null"),
            Scalar::Bool(b) => write!(f, "{}", b),
            Scalar::Int64(n) => write!(f, "{}", n),
            Scalar::Float64(x) => write!(f, "{}", x),
            Scalar::Text(s) => write!(f, "\"{}\"", s),
            Scalar::Bytes(b) => write!(f, "0x{}", hex_encode(b)),
            Scalar::Timestamp(ts) => write!(f, "ts({})", ts),
            Scalar::Vector(v) => write!(f, "vec[{}]", v.len()),
        }
    }
}

/// Zero-cost tagged cell state: replaces SQL's overloaded `NULL` with explicit epistemic states.
#[derive(Clone, Debug, PartialEq)]
pub enum Cell {
    /// Ordinary settled value (fast path).
    Known(Scalar),
    /// Honest open-world absence (never silently falsified).
    Unknown,
    /// Explicitly negated / refuted value.
    Refuted,
    /// Tentative / hedged / unverified value.
    Provisional(Scalar),
    /// Concurrent conflict materialized directly in the cell (zero information loss).
    Disputed(Vec<Scalar>),
}

impl Cell {
    pub fn known_scalar(&self) -> Option<&Scalar> {
        match self {
            Cell::Known(s) => Some(s),
            _ => None,
        }
    }

    pub fn to_json(&self) -> Json {
        match self {
            Cell::Known(s) => s.to_json(),
            Cell::Unknown => Json::obj(vec![("$state", Json::str("unknown"))]),
            Cell::Refuted => Json::obj(vec![("$state", Json::str("refuted"))]),
            Cell::Provisional(s) => Json::obj(vec![
                ("$state", Json::str("provisional")),
                ("value", s.to_json()),
            ]),
            Cell::Disputed(vals) => Json::obj(vec![
                ("$state", Json::str("disputed")),
                ("values", Json::Array(vals.iter().map(|v| v.to_json()).collect())),
            ]),
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Cell::Known(s) => s.encode(out),
            Cell::Unknown => out.push(0x10),
            Cell::Refuted => out.push(0x11),
            Cell::Provisional(s) => {
                out.push(0x12);
                s.encode(out);
            }
            Cell::Disputed(vals) => {
                out.push(0x13);
                out.extend_from_slice(&(vals.len() as u16).to_be_bytes());
                for v in vals {
                    v.encode(out);
                }
            }
        }
    }

    pub fn decode(bytes: &[u8], pos: &mut usize) -> Result<Self, String> {
        if *pos >= bytes.len() {
            return Err("truncated cell tag".to_string());
        }
        match bytes[*pos] {
            0x10 => {
                *pos += 1;
                Ok(Cell::Unknown)
            }
            0x11 => {
                *pos += 1;
                Ok(Cell::Refuted)
            }
            0x12 => {
                *pos += 1;
                Ok(Cell::Provisional(Scalar::decode(bytes, pos)?))
            }
            0x13 => {
                *pos += 1;
                let count = read_u16(bytes, pos)? as usize;
                let mut vals = Vec::with_capacity(count);
                for _ in 0..count {
                    vals.push(Scalar::decode(bytes, pos)?);
                }
                Ok(Cell::Disputed(vals))
            }
            _ => Ok(Cell::Known(Scalar::decode(bytes, pos)?)),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RowMeta {
    pub valid_from: Option<i64>,
    pub valid_to: Option<i64>,
    pub confidentiality: Confidentiality,
}

impl RowMeta {
    pub fn is_valid_at(&self, ts: i64) -> bool {
        if let Some(vf) = self.valid_from {
            if ts < vf {
                return false;
            }
        }
        if let Some(vt) = self.valid_to {
            if ts >= vt {
                return false;
            }
        }
        true
    }
}

/// Packed binary relational tuple tagged with its `schema_version` for O(1) bidirectional lens projection.
#[derive(Clone, Debug, PartialEq)]
pub struct BinaryRow {
    pub schema_version: u32,
    pub meta: RowMeta,
    pub cells: Vec<Cell>,
}

const FLAG_VALID_FROM: u8 = 0x01;
const FLAG_VALID_TO: u8 = 0x02;
const FLAG_CONF: u8 = 0x04;

impl BinaryRow {
    pub fn plain(schema_version: u32, cells: Vec<Cell>) -> Self {
        Self {
            schema_version,
            meta: RowMeta::default(),
            cells,
        }
    }

    pub fn encode_binary(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + self.cells.len() * 12);
        out.extend_from_slice(&self.schema_version.to_be_bytes());
        let mut flags = 0u8;
        if self.meta.valid_from.is_some() {
            flags |= FLAG_VALID_FROM;
        }
        if self.meta.valid_to.is_some() {
            flags |= FLAG_VALID_TO;
        }
        if !self.meta.confidentiality.is_public() {
            flags |= FLAG_CONF;
        }
        out.push(flags);
        if let Some(vf) = self.meta.valid_from {
            out.extend_from_slice(&vf.to_be_bytes());
        }
        if let Some(vt) = self.meta.valid_to {
            out.extend_from_slice(&vt.to_be_bytes());
        }
        if !self.meta.confidentiality.is_public() {
            let labels: Vec<String> = self
                .meta
                .confidentiality
                .labels()
                .iter()
                .map(|l| l.as_token())
                .collect();
            out.extend_from_slice(&(labels.len() as u16).to_be_bytes());
            for l in labels {
                let b = l.as_bytes();
                out.extend_from_slice(&(b.len() as u16).to_be_bytes());
                out.extend_from_slice(b);
            }
        }
        out.extend_from_slice(&(self.cells.len() as u16).to_be_bytes());
        for c in &self.cells {
            c.encode(&mut out);
        }
        out
    }

    pub fn decode_binary(bytes: &[u8]) -> Result<Self, String> {
        let mut pos = 0usize;
        let schema_version = read_u32(bytes, &mut pos)?;
        if pos >= bytes.len() {
            return Err("truncated row flags".to_string());
        }
        let flags = bytes[pos];
        pos += 1;
        let valid_from = if (flags & FLAG_VALID_FROM) != 0 {
            Some(read_i64(bytes, &mut pos)?)
        } else {
            None
        };
        let valid_to = if (flags & FLAG_VALID_TO) != 0 {
            Some(read_i64(bytes, &mut pos)?)
        } else {
            None
        };
        let confidentiality = if (flags & FLAG_CONF) != 0 {
            let n = read_u16(bytes, &mut pos)? as usize;
            let mut c = Confidentiality::public();
            for _ in 0..n {
                let len = read_u16(bytes, &mut pos)? as usize;
                if pos + len > bytes.len() {
                    return Err("truncated confidentiality label".to_string());
                }
                let s = std::str::from_utf8(&bytes[pos..pos + len]).map_err(|e| e.to_string())?;
                pos += len;
                c.insert(Label::parse(s)?);
            }
            c
        } else {
            Confidentiality::public()
        };
        let col_count = read_u16(bytes, &mut pos)? as usize;
        let mut cells = Vec::with_capacity(col_count);
        for _ in 0..col_count {
            cells.push(Cell::decode(bytes, &mut pos)?);
        }
        Ok(Self {
            schema_version,
            meta: RowMeta {
                valid_from,
                valid_to,
                confidentiality,
            },
            cells,
        })
    }
}

/// Order-preserving binary key encoding so lexicographical byte comparison matches exact
/// mathematical ordering across signed integers, IEEE-754 floats, timestamps, bools, and strings!
pub fn encode_order_key(s: &Scalar) -> Vec<u8> {
    let mut out = Vec::new();
    match s {
        Scalar::Null => out.push(0x00),
        Scalar::Bool(b) => {
            out.push(0x01);
            out.push(if *b { 1 } else { 0 });
        }
        Scalar::Int64(n) => {
            out.push(0x02);
            let sortable = (*n as u64) ^ (1u64 << 63);
            out.extend_from_slice(&sortable.to_be_bytes());
        }
        Scalar::Float64(f) => {
            out.push(0x03);
            let bits = f.to_bits();
            let sortable = if (bits >> 63) != 0 {
                !bits
            } else {
                bits ^ (1u64 << 63)
            };
            out.extend_from_slice(&sortable.to_be_bytes());
        }
        Scalar::Timestamp(ts) => {
            out.push(0x04);
            let sortable = (*ts as u64) ^ (1u64 << 63);
            out.extend_from_slice(&sortable.to_be_bytes());
        }
        Scalar::Text(t) => {
            out.push(0x05);
            for &b in t.as_bytes() {
                if b == 0x00 {
                    out.push(0x00);
                    out.push(0xFF);
                } else {
                    out.push(b);
                }
            }
            out.push(0x00);
            out.push(0x00);
        }
        Scalar::Bytes(bs) => {
            out.push(0x06);
            for &b in bs {
                if b == 0x00 {
                    out.push(0x00);
                    out.push(0xFF);
                } else {
                    out.push(b);
                }
            }
            out.push(0x00);
            out.push(0x00);
        }
        Scalar::Vector(v) => {
            out.push(0x07);
            out.extend_from_slice(&(v.len() as u32).to_be_bytes());
        }
    }
    out
}

/// Increment the last byte of an encoded order key to form an exclusive upper bound for `<=` scans.
pub fn decode_order_key_prefix(key: &[u8]) -> Option<Vec<u8>> {
    let mut out = key.to_vec();
    while let Some(last) = out.pop() {
        if last < 0xFF {
            out.push(last + 1);
            return Some(out);
        }
    }
    None
}

fn read_u16(b: &[u8], pos: &mut usize) -> Result<u16, String> {
    if *pos + 2 > b.len() {
        return Err("truncated u16".to_string());
    }
    let v = u16::from_be_bytes([b[*pos], b[*pos + 1]]);
    *pos += 2;
    Ok(v)
}

fn read_u32(b: &[u8], pos: &mut usize) -> Result<u32, String> {
    if *pos + 4 > b.len() {
        return Err("truncated u32".to_string());
    }
    let v = u32::from_be_bytes([b[*pos], b[*pos + 1], b[*pos + 2], b[*pos + 3]]);
    *pos += 4;
    Ok(v)
}

fn read_u64(b: &[u8], pos: &mut usize) -> Result<u64, String> {
    if *pos + 8 > b.len() {
        return Err("truncated u64".to_string());
    }
    let v = u64::from_be_bytes([
        b[*pos],
        b[*pos + 1],
        b[*pos + 2],
        b[*pos + 3],
        b[*pos + 4],
        b[*pos + 5],
        b[*pos + 6],
        b[*pos + 7],
    ]);
    *pos += 8;
    Ok(v)
}

fn read_i64(b: &[u8], pos: &mut usize) -> Result<i64, String> {
    Ok(read_u64(b, pos)? as i64)
}

fn read_bytes(b: &[u8], pos: &mut usize) -> Result<Vec<u8>, String> {
    let len = read_u32(b, pos)? as usize;
    if *pos + len > b.len() {
        return Err("truncated byte slice".to_string());
    }
    let v = b[*pos..*pos + len].to_vec();
    *pos += len;
    Ok(v)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn order_preserving_keys_sort_correctly() {
        let ints = [i64::MIN, -1000, -1, 0, 1, 42, 1000, i64::MAX];
        for w in ints.windows(2) {
            assert!(
                encode_order_key(&Scalar::Int64(w[0])) < encode_order_key(&Scalar::Int64(w[1]))
            );
        }
        let floats = [-1e12, -10.5, -0.001, 0.0, 0.001, 10.5, 1e12];
        for w in floats.windows(2) {
            assert!(
                encode_order_key(&Scalar::Float64(w[0])) < encode_order_key(&Scalar::Float64(w[1]))
            );
        }
    }
}
