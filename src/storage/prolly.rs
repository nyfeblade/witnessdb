//! Rolling-Hash Content-Addressed Prolly Tree (Merkle Search Tree).
//!
//! Guarantees:
//! - Strictly history-independent canonical root SHA-256: chunk boundaries depend ONLY on
//!   `(level, key)` via pure key-local rolling-hash predicates (zero stateful split counters).
//! - O(log N) point lookup, insert, delete, and range/prefix scans.
//! - O(1) copy-on-write branching (cloning a ProllyTree copies a single 32-byte root hash).
//! - Zero-CAS-read O(changed_chunks) structural Merkle diff skipping identical subtrees.
//! - O(height) RAM `StreamingProllyBuilder` for 10M+ key sorted on-disk bulk loads.

use std::collections::{BTreeMap, HashSet};

use crate::hash::{
    generate_random_seed, prolly_boundary_hash_seeded, ContentHash, DEFAULT_PROLLY_SEED,
};
use crate::json::Json;
use crate::storage::cas::CasStore;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProllyConfig {
    /// 128-bit SipHash-2-4 seed (randomly generated per on-disk DB in `meta.json` to defeat
    /// adversarial key-crafting attacks against rolling-hash boundaries).
    pub hash_seed: [u64; 2],
    /// Bitmask for leaf boundaries (`(hash & leaf_mask) == 0`). Default `0x7F` => avg 128 keys/leaf (~4KB).
    pub leaf_mask: u64,
    /// Bitmask for internal node boundaries. Default `0x3F` => avg 64 children/internal (~3KB).
    pub internal_mask: u64,
    /// Hard upper bound on entries per leaf node (zero-lookahead post-push cap preserving strict
    /// history independence even if an adversary crafts boundary-free keys).
    pub max_leaf_entries: usize,
    /// Hard byte-size flush trigger per leaf node (bounds leaf byte size even with large values).
    pub max_leaf_bytes: usize,
    /// Hard upper bound on children per internal node.
    pub max_internal_entries: usize,
}

impl Default for ProllyConfig {
    fn default() -> Self {
        Self {
            hash_seed: DEFAULT_PROLLY_SEED,
            leaf_mask: 0x7F,
            internal_mask: 0x3F,
            max_leaf_entries: 512,
            max_leaf_bytes: 64 * 1024,
            max_internal_entries: 256,
        }
    }
}

impl ProllyConfig {
    /// Default fanout/caps paired with a fresh cryptographic OS-entropy 128-bit SipHash seed.
    pub fn with_random_seed() -> Self {
        Self {
            hash_seed: generate_random_seed(),
            ..Self::default()
        }
    }

    pub fn with_seed(seed: [u64; 2]) -> Self {
        Self {
            hash_seed: seed,
            ..Self::default()
        }
    }

    /// Tiny fanout (~4 entries per node) and tight caps (12 entries / 512 bytes) that force
    /// height 4-6 trees and constant multi-level natural + size-cap splits/coalesces during fuzzing.
    pub fn small_for_fuzz() -> Self {
        Self {
            hash_seed: DEFAULT_PROLLY_SEED,
            leaf_mask: 0x03,
            internal_mask: 0x03,
            max_leaf_entries: 12,
            max_leaf_bytes: 512,
            max_internal_entries: 12,
        }
    }

    #[inline]
    pub fn is_natural_boundary(&self, level: u8, key: &[u8]) -> bool {
        let mask = if level == 0 {
            self.leaf_mask
        } else {
            self.internal_mask
        };
        (prolly_boundary_hash_seeded(self.hash_seed, level, key) & mask) == 0
    }

    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("hash_seed_k0", Json::str(format!("{:016x}", self.hash_seed[0]))),
            ("hash_seed_k1", Json::str(format!("{:016x}", self.hash_seed[1]))),
            ("internal_mask", Json::Int(self.internal_mask as i64)),
            ("leaf_mask", Json::Int(self.leaf_mask as i64)),
            ("max_internal_entries", Json::Int(self.max_internal_entries as i64)),
            ("max_leaf_bytes", Json::Int(self.max_leaf_bytes as i64)),
            ("max_leaf_entries", Json::Int(self.max_leaf_entries as i64)),
        ])
    }

    pub fn from_json(j: &Json) -> Result<Self, String> {
        let def = Self::default();
        let k0 = match j.get("hash_seed_k0").and_then(|v| v.as_str()) {
            Some(s) => u64::from_str_radix(s, 16).map_err(|e| format!("bad hash_seed_k0: {}", e))?,
            None => def.hash_seed[0],
        };
        let k1 = match j.get("hash_seed_k1").and_then(|v| v.as_str()) {
            Some(s) => u64::from_str_radix(s, 16).map_err(|e| format!("bad hash_seed_k1: {}", e))?,
            None => def.hash_seed[1],
        };
        Ok(Self {
            hash_seed: [k0, k1],
            leaf_mask: j
                .get("leaf_mask")
                .and_then(|v| v.as_i64())
                .map(|n| n as u64)
                .unwrap_or(def.leaf_mask),
            internal_mask: j
                .get("internal_mask")
                .and_then(|v| v.as_i64())
                .map(|n| n as u64)
                .unwrap_or(def.internal_mask),
            max_leaf_entries: j
                .get("max_leaf_entries")
                .and_then(|v| v.as_i64())
                .map(|n| n.max(1) as usize)
                .unwrap_or(def.max_leaf_entries),
            max_leaf_bytes: j
                .get("max_leaf_bytes")
                .and_then(|v| v.as_i64())
                .map(|n| n.max(1) as usize)
                .unwrap_or(def.max_leaf_bytes),
            max_internal_entries: j
                .get("max_internal_entries")
                .and_then(|v| v.as_i64())
                .map(|n| n.max(2) as usize)
                .unwrap_or(def.max_internal_entries),
        })
    }
}

#[inline]
fn leaf_entry_bytes(key: &[u8], val: &[u8]) -> usize {
    8 + key.len() + val.len()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiffEntry {
    Added {
        key: Vec<u8>,
        value: Vec<u8>,
    },
    Removed {
        key: Vec<u8>,
        value: Vec<u8>,
    },
    Modified {
        key: Vec<u8>,
        before: Vec<u8>,
        after: Vec<u8>,
    },
}

#[derive(Clone, Debug)]
pub struct TreeIntegrity {
    pub height: u8,
    pub total_nodes: usize,
    pub leaf_nodes: usize,
    pub total_keys: usize,
    pub max_leaf_entries_seen: usize,
    pub max_leaf_bytes_seen: usize,
    pub max_internal_entries_seen: usize,
}

#[derive(Clone, Debug)]
enum Node {
    Leaf {
        entries: Vec<(Vec<u8>, Vec<u8>)>,
    },
    Internal {
        level: u8,
        /// Each child entry is `(max_key_in_subtree, child_hash)`.
        children: Vec<(Vec<u8>, ContentHash)>,
    },
}

impl Node {
    fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        match self {
            Node::Leaf { entries } => {
                buf.push(0u8);
                buf.push(0u8);
                buf.extend_from_slice(&(entries.len() as u32).to_be_bytes());
                for (k, v) in entries {
                    buf.extend_from_slice(&(k.len() as u32).to_be_bytes());
                    buf.extend_from_slice(k);
                    buf.extend_from_slice(&(v.len() as u32).to_be_bytes());
                    buf.extend_from_slice(v);
                }
            }
            Node::Internal { level, children } => {
                buf.push(1u8);
                buf.push(*level);
                buf.extend_from_slice(&(children.len() as u32).to_be_bytes());
                for (max_k, hash) in children {
                    buf.extend_from_slice(&(max_k.len() as u32).to_be_bytes());
                    buf.extend_from_slice(max_k);
                    buf.extend_from_slice(&hash.0);
                }
            }
        }
        buf
    }

    fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < 6 {
            return Err("truncated Prolly node".to_string());
        }
        let tag = bytes[0];
        let level = bytes[1];
        let count = u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]) as usize;
        let mut pos = 6;
        match tag {
            0 => {
                let mut entries = Vec::with_capacity(count);
                for _ in 0..count {
                    let k = read_len_prefixed(bytes, &mut pos)?;
                    let v = read_len_prefixed(bytes, &mut pos)?;
                    entries.push((k, v));
                }
                Ok(Node::Leaf { entries })
            }
            1 => {
                let mut children = Vec::with_capacity(count);
                for _ in 0..count {
                    let k = read_len_prefixed(bytes, &mut pos)?;
                    if pos + 32 > bytes.len() {
                        return Err("truncated child hash in Prolly internal node".to_string());
                    }
                    let mut h = [0u8; 32];
                    h.copy_from_slice(&bytes[pos..pos + 32]);
                    pos += 32;
                    children.push((k, ContentHash(h)));
                }
                Ok(Node::Internal { level, children })
            }
            _ => Err(format!("unknown Prolly node tag {}", tag)),
        }
    }

    fn level(&self) -> u8 {
        match self {
            Node::Leaf { .. } => 0,
            Node::Internal { level, .. } => *level,
        }
    }
}

fn read_len_prefixed(bytes: &[u8], pos: &mut usize) -> Result<Vec<u8>, String> {
    if *pos + 4 > bytes.len() {
        return Err("truncated length prefix in Prolly node".to_string());
    }
    let len = u32::from_be_bytes([
        bytes[*pos],
        bytes[*pos + 1],
        bytes[*pos + 2],
        bytes[*pos + 3],
    ]) as usize;
    *pos += 4;
    if *pos + len > bytes.len() {
        return Err("truncated payload in Prolly node".to_string());
    }
    let out = bytes[*pos..*pos + len].to_vec();
    *pos += len;
    Ok(out)
}

#[derive(Clone)]
pub struct ProllyTree {
    cas: CasStore,
    root: Option<ContentHash>,
    cfg: ProllyConfig,
}

impl ProllyTree {
    pub fn empty(cas: CasStore) -> Self {
        Self::empty_with_config(cas, ProllyConfig::default())
    }

    pub fn empty_with_config(cas: CasStore, cfg: ProllyConfig) -> Self {
        Self {
            cas,
            root: None,
            cfg,
        }
    }

    pub fn from_root(cas: CasStore, root: Option<ContentHash>) -> Self {
        Self::from_root_with_config(cas, root, ProllyConfig::default())
    }

    pub fn from_root_with_config(
        cas: CasStore,
        root: Option<ContentHash>,
        cfg: ProllyConfig,
    ) -> Self {
        Self { cas, root, cfg }
    }

    pub fn config(&self) -> ProllyConfig {
        self.cfg
    }

    pub fn root_hash(&self) -> ContentHash {
        self.root.unwrap_or(ContentHash::ZERO)
    }

    pub fn root_opt(&self) -> Option<ContentHash> {
        self.root
    }

    pub fn cas(&self) -> &CasStore {
        &self.cas
    }

    pub fn is_empty(&self) -> bool {
        self.root.is_none()
    }

    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, String> {
        let mut cur = match self.root {
            Some(h) => h,
            None => return Ok(None),
        };
        loop {
            // Zero-allocation walk directly over raw node bytes (avoids 256+ mallocs per node!).
            let bytes = self.cas.get(&cur)?;
            if bytes.len() < 6 {
                return Err("truncated Prolly node".to_string());
            }
            let tag = bytes[0];
            let count = u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]) as usize;
            let mut pos = 6usize;
            match tag {
                0 => {
                    // Leaf: sorted (k, v) pairs — stop early once k >= key!
                    for _ in 0..count {
                        if pos + 4 > bytes.len() {
                            return Err("truncated leaf key len".to_string());
                        }
                        let klen = u32::from_be_bytes([
                            bytes[pos],
                            bytes[pos + 1],
                            bytes[pos + 2],
                            bytes[pos + 3],
                        ]) as usize;
                        pos += 4;
                        let k = &bytes[pos..pos + klen];
                        pos += klen;
                        let vlen = u32::from_be_bytes([
                            bytes[pos],
                            bytes[pos + 1],
                            bytes[pos + 2],
                            bytes[pos + 3],
                        ]) as usize;
                        pos += 4;
                        match k.cmp(key) {
                            std::cmp::Ordering::Equal => {
                                return Ok(Some(bytes[pos..pos + vlen].to_vec()));
                            }
                            std::cmp::Ordering::Greater => return Ok(None),
                            std::cmp::Ordering::Less => pos += vlen,
                        }
                    }
                    return Ok(None);
                }
                1 => {
                    // Internal: sorted (max_k, 32B child_hash) — take first child with max_k >= key!
                    let mut next_hash: Option<ContentHash> = None;
                    for _ in 0..count {
                        let klen = u32::from_be_bytes([
                            bytes[pos],
                            bytes[pos + 1],
                            bytes[pos + 2],
                            bytes[pos + 3],
                        ]) as usize;
                        pos += 4;
                        let max_k = &bytes[pos..pos + klen];
                        pos += klen;
                        if max_k >= key {
                            let mut h = [0u8; 32];
                            h.copy_from_slice(&bytes[pos..pos + 32]);
                            next_hash = Some(ContentHash(h));
                            break;
                        }
                        pos += 32;
                    }
                    match next_hash {
                        Some(h) => cur = h,
                        None => return Ok(None),
                    }
                }
                other => return Err(format!("unknown Prolly node tag {}", other)),
            }
        }
    }

    pub fn put(&self, key: Vec<u8>, value: Vec<u8>) -> Result<Self, String> {
        let mut batch = BTreeMap::new();
        batch.insert(key, Some(value));
        self.apply_batch(&batch)
    }

    pub fn delete(&self, key: &[u8]) -> Result<Self, String> {
        let mut batch = BTreeMap::new();
        batch.insert(key.to_vec(), None);
        self.apply_batch(&batch)
    }

    /// Apply a sorted batch of puts (`Some(v)`) and deletes (`None`) in O(K log N),
    /// maintaining exact history-independent Prolly chunk boundaries via multi-level right-spill coalescing.
    pub fn apply_batch(&self, edits: &BTreeMap<Vec<u8>, Option<Vec<u8>>>) -> Result<Self, String> {
        if edits.is_empty() {
            return Ok(self.clone());
        }
        let edits_slice: Vec<(&[u8], Option<&[u8]>)> = edits
            .iter()
            .map(|(k, v)| (k.as_slice(), v.as_deref()))
            .collect();

        let root_hash = match self.root {
            None => {
                let mut builder = StreamingProllyBuilder::with_config(self.cas.clone(), self.cfg);
                for (k, v) in edits_slice {
                    if let Some(val) = v {
                        builder.push(k.to_vec(), val.to_vec())?;
                    }
                }
                return builder.finish();
            }
            Some(h) => {
                let root_node = self.load_node(&h)?;
                let root_level = root_node.level();
                let mut leaf_spill: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
                let mut internal_spills: Vec<Vec<(Vec<u8>, ContentHash)>> =
                    vec![Vec::new(); (root_level as usize) + 1];
                let mut chunks = self.mutate_subtree(
                    root_level,
                    &h,
                    &edits_slice,
                    &mut leaf_spill,
                    &mut internal_spills,
                    true,
                )?;
                debug_assert!(leaf_spill.is_empty());
                debug_assert!(internal_spills.iter().all(|s| s.is_empty()));
                if chunks.is_empty() {
                    return Ok(Self::empty_with_config(self.cas.clone(), self.cfg));
                }
                let mut top = if chunks.len() == 1 {
                    chunks.pop().unwrap().1
                } else {
                    self.build_upper_levels(root_level + 1, chunks)?
                };
                // Collapse single-child internal root levels so height stays strictly canonical.
                loop {
                    let n = self.load_node(&top)?;
                    match n {
                        Node::Internal { children, .. } if children.len() == 1 => {
                            top = children[0].1;
                        }
                        _ => break,
                    }
                }
                top
            }
        };

        Ok(Self {
            cas: self.cas.clone(),
            root: Some(root_hash),
            cfg: self.cfg,
        })
    }

    pub fn scan_prefix(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, String> {
        let mut out = Vec::new();
        if let Some(root) = self.root {
            self.scan_prefix_node(&root, prefix, &mut out)?;
        }
        Ok(out)
    }

    /// Scan all `(key, value)` pairs where `start <= key < end` (unbounded if `None`).
    /// Runs in O(log N + K) by pruning subtrees outside `[start, end)`.
    pub fn scan_range(
        &self,
        start: Option<&[u8]>,
        end: Option<&[u8]>,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, String> {
        let mut out = Vec::new();
        if let Some(root) = self.root {
            self.scan_range_node(&root, start, end, &mut out)?;
        }
        Ok(out)
    }

    fn scan_range_node(
        &self,
        hash: &ContentHash,
        start: Option<&[u8]>,
        end: Option<&[u8]>,
        out: &mut Vec<(Vec<u8>, Vec<u8>)>,
    ) -> Result<(), String> {
        let node = self.load_node(hash)?;
        match node {
            Node::Leaf { entries } => {
                let lo = match start {
                    Some(s) => entries.partition_point(|(k, _)| k.as_slice() < s),
                    None => 0,
                };
                for (k, v) in &entries[lo..] {
                    if let Some(e) = end {
                        if k.as_slice() >= e {
                            break;
                        }
                    }
                    out.push((k.clone(), v.clone()));
                }
            }
            Node::Internal { children, .. } => {
                let lo = match start {
                    Some(s) => children.partition_point(|(max_k, _)| max_k.as_slice() < s),
                    None => 0,
                };
                for (i, (_, ch)) in children[lo..].iter().enumerate() {
                    if let Some(e) = end {
                        if lo + i > 0 && children[lo + i - 1].0.as_slice() >= e {
                            break;
                        }
                    }
                    self.scan_range_node(ch, start, end, out)?;
                }
            }
        }
        Ok(())
    }

    pub fn iter_all(&self) -> Result<Vec<(Vec<u8>, Vec<u8>)>, String> {
        self.scan_prefix(&[])
    }

    /// Walk every reachable node from root, cryptographically verifying CAS SHA-256 digests,
    /// strict sorted key ordering, exact parent `max_key` invariants, and canonical boundaries.
    pub fn verify_integrity(&self) -> Result<TreeIntegrity, String> {
        let Some(root) = self.root else {
            return Ok(TreeIntegrity {
                height: 0,
                total_nodes: 0,
                leaf_nodes: 0,
                total_keys: 0,
                max_leaf_entries_seen: 0,
                max_leaf_bytes_seen: 0,
                max_internal_entries_seen: 0,
            });
        };
        let root_node = self.load_node(&root)?;
        let height = root_node.level();
        let mut stats = TreeIntegrity {
            height,
            total_nodes: 0,
            leaf_nodes: 0,
            total_keys: 0,
            max_leaf_entries_seen: 0,
            max_leaf_bytes_seen: 0,
            max_internal_entries_seen: 0,
        };
        let mut prev_global_key: Option<Vec<u8>> = None;
        let _ = self.verify_node_rec(&root, height, true, &mut prev_global_key, &mut stats)?;
        Ok(stats)
    }

    fn verify_node_rec(
        &self,
        hash: &ContentHash,
        expected_level: u8,
        is_rightmost: bool,
        prev_global_key: &mut Option<Vec<u8>>,
        stats: &mut TreeIntegrity,
    ) -> Result<Vec<u8>, String> {
        let node = self.load_node(hash)?;
        stats.total_nodes += 1;
        if node.level() != expected_level {
            return Err(format!(
                "level mismatch at {}: expected {}, got {}",
                hash.short(),
                expected_level,
                node.level()
            ));
        }
        match node {
            Node::Leaf { entries } => {
                stats.leaf_nodes += 1;
                if entries.is_empty() {
                    return Err(format!("empty leaf node at {}", hash.short()));
                }
                if entries.len() > self.cfg.max_leaf_entries {
                    return Err(format!(
                        "leaf {} exceeds max_leaf_entries ({} > {})",
                        hash.short(),
                        entries.len(),
                        self.cfg.max_leaf_entries
                    ));
                }
                let mut cur_bytes = 0usize;
                for (i, (k, v)) in entries.iter().enumerate() {
                    if let Some(ref prev) = prev_global_key {
                        if k <= prev {
                            return Err(format!("unsorted key in leaf {}", hash.short()));
                        }
                    }
                    cur_bytes += leaf_entry_bytes(k, v);
                    let is_last_in_leaf = i + 1 == entries.len();
                    let should_close = self.cfg.is_natural_boundary(0, k)
                        || (i + 1) >= self.cfg.max_leaf_entries
                        || cur_bytes >= self.cfg.max_leaf_bytes;
                    if !is_last_in_leaf && should_close {
                        return Err(format!(
                            "interior leaf key {:?} missed canonical boundary/cap in {}",
                            k,
                            hash.short()
                        ));
                    }
                    if is_last_in_leaf && !is_rightmost && !should_close {
                        return Err(format!(
                            "non-rightmost leaf {} ended without boundary or size cap",
                            hash.short()
                        ));
                    }
                    *prev_global_key = Some(k.clone());
                    stats.total_keys += 1;
                }
                stats.max_leaf_entries_seen = stats.max_leaf_entries_seen.max(entries.len());
                stats.max_leaf_bytes_seen = stats.max_leaf_bytes_seen.max(cur_bytes);
                Ok(entries.last().unwrap().0.clone())
            }
            Node::Internal { level, children } => {
                if children.is_empty() {
                    return Err(format!("empty internal node at {}", hash.short()));
                }
                if children.len() > self.cfg.max_internal_entries {
                    return Err(format!(
                        "internal node {} exceeds max_internal_entries ({} > {})",
                        hash.short(),
                        children.len(),
                        self.cfg.max_internal_entries
                    ));
                }
                stats.max_internal_entries_seen = stats.max_internal_entries_seen.max(children.len());
                let n = children.len();
                for (i, (max_k, ch)) in children.iter().enumerate() {
                    let child_rightmost = is_rightmost && (i + 1 == n);
                    let actual_max = self.verify_node_rec(
                        ch,
                        level - 1,
                        child_rightmost,
                        prev_global_key,
                        stats,
                    )?;
                    if &actual_max != max_k {
                        return Err(format!(
                            "max_key mismatch in {}: recorded {:?}, actual {:?}",
                            hash.short(),
                            max_k,
                            actual_max
                        ));
                    }
                    let is_last_child = i + 1 == n;
                    let should_close = self.cfg.is_natural_boundary(level, max_k)
                        || (i + 1) >= self.cfg.max_internal_entries;
                    if !is_last_child && should_close {
                        return Err(format!(
                            "interior internal child at level {} missed boundary/cap in {}",
                            level,
                            hash.short()
                        ));
                    }
                    if is_last_child && !is_rightmost && !should_close {
                        return Err(format!(
                            "non-rightmost internal node {} at level {} ended without boundary/cap",
                            hash.short(),
                            level
                        ));
                    }
                }
                Ok(children.last().unwrap().0.clone())
            }
        }
    }

    /// Structural Merkle diff between `self` (before) and `other` (after).
    /// Skips any subtree whose ContentHash matches with ZERO CAS reads!
    pub fn diff(&self, other: &ProllyTree) -> Result<Vec<DiffEntry>, String> {
        if self.root == other.root {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        match (self.root, other.root) {
            (None, None) => {}
            (None, Some(_)) => {
                for (k, v) in other.iter_all()? {
                    out.push(DiffEntry::Added { key: k, value: v });
                }
            }
            (Some(_), None) => {
                for (k, v) in self.iter_all()? {
                    out.push(DiffEntry::Removed { key: k, value: v });
                }
            }
            (Some(h1), Some(h2)) => {
                let mut cur1 = TreeCursor::new(&self.cas, h1)?;
                let mut cur2 = TreeCursor::new(&other.cas, h2)?;
                diff_cursors(&mut cur1, &mut cur2, &mut out)?;
            }
        }
        Ok(out)
    }

    /// Collect all CAS hashes reachable from `self` that are NOT reachable from `remote_have`.
    pub fn collect_missing_hashes(
        &self,
        remote_have: Option<ContentHash>,
    ) -> Result<Vec<ContentHash>, String> {
        let mut remote_hashes = HashSet::new();
        if let Some(rh) = remote_have {
            if !rh.is_zero() && self.cas.has(&rh) {
                self.collect_all_hashes_rec(&rh, &mut remote_hashes)?;
            }
        }
        let mut missing = Vec::new();
        let mut seen = HashSet::new();
        if let Some(lh) = self.root {
            self.collect_diff_hashes_rec(&lh, &remote_hashes, &mut seen, &mut missing)?;
        }
        Ok(missing)
    }

    fn collect_all_hashes_rec(
        &self,
        hash: &ContentHash,
        out: &mut HashSet<ContentHash>,
    ) -> Result<(), String> {
        if !out.insert(*hash) {
            return Ok(());
        }
        if let Ok(Node::Internal { children, .. }) = self.load_node(hash) {
            for (_, ch) in children {
                self.collect_all_hashes_rec(&ch, out)?;
            }
        }
        Ok(())
    }

    fn collect_diff_hashes_rec(
        &self,
        hash: &ContentHash,
        remote_hashes: &HashSet<ContentHash>,
        seen: &mut HashSet<ContentHash>,
        out: &mut Vec<ContentHash>,
    ) -> Result<(), String> {
        if remote_hashes.contains(hash) || !seen.insert(*hash) {
            return Ok(());
        }
        out.push(*hash);
        if let Ok(Node::Internal { children, .. }) = self.load_node(hash) {
            for (_, ch) in children {
                self.collect_diff_hashes_rec(&ch, remote_hashes, seen, out)?;
            }
        }
        Ok(())
    }

    fn load_node(&self, hash: &ContentHash) -> Result<Node, String> {
        let bytes = self.cas.get(hash)?;
        Node::decode(&bytes)
    }

    fn store_node(&self, node: &Node) -> Result<ContentHash, String> {
        self.cas.put(&node.encode())
    }

    fn scan_prefix_node(
        &self,
        hash: &ContentHash,
        prefix: &[u8],
        out: &mut Vec<(Vec<u8>, Vec<u8>)>,
    ) -> Result<(), String> {
        let node = self.load_node(hash)?;
        match node {
            Node::Leaf { entries } => {
                let start = if prefix.is_empty() {
                    0
                } else {
                    entries.partition_point(|(k, _)| k.as_slice() < prefix)
                };
                for (k, v) in &entries[start..] {
                    if !k.starts_with(prefix) {
                        break;
                    }
                    out.push((k.clone(), v.clone()));
                }
            }
            Node::Internal { children, .. } => {
                let start = if prefix.is_empty() {
                    0
                } else {
                    children.partition_point(|(max_k, _)| max_k.as_slice() < prefix)
                };
                let upper_bound = next_prefix_bound(prefix);
                for (i, (_, ch)) in children[start..].iter().enumerate() {
                    if let Some(ref ub) = upper_bound {
                        if start + i > 0 && children[start + i - 1].0.as_slice() >= ub.as_slice() {
                            break;
                        }
                    }
                    self.scan_prefix_node(ch, prefix, out)?;
                }
            }
        }
        Ok(())
    }

    fn mutate_subtree(
        &self,
        level: u8,
        node_hash: &ContentHash,
        edits: &[(&[u8], Option<&[u8]>)],
        leaf_spill: &mut Vec<(Vec<u8>, Vec<u8>)>,
        internal_spills: &mut [Vec<(Vec<u8>, ContentHash)>],
        is_rightmost: bool,
    ) -> Result<Vec<(Vec<u8>, ContentHash)>, String> {
        let node = self.load_node(node_hash)?;
        match node {
            Node::Leaf { entries } => {
                let spill_in = std::mem::take(leaf_spill);
                let merged = merge_leaf_entries(spill_in, entries, edits);
                let (chunks, spill_out) = self.chunk_and_store_leaves(merged, is_rightmost)?;
                *leaf_spill = spill_out;
                Ok(chunks)
            }
            Node::Internal {
                level: node_level,
                children,
            } => {
                debug_assert_eq!(level, node_level);
                let n = children.len();
                let mut new_children: Vec<(Vec<u8>, ContentHash)> =
                    std::mem::take(&mut internal_spills[level as usize]);
                new_children.reserve(n + 2);
                let mut edit_idx = 0usize;

                for (i, (max_key, child_hash)) in children.iter().enumerate() {
                    let child_is_rightmost = is_rightmost && (i + 1 == n);
                    let edit_start = edit_idx;
                    if child_is_rightmost {
                        edit_idx = edits.len();
                    } else {
                        while edit_idx < edits.len() && edits[edit_idx].0 <= max_key.as_slice() {
                            edit_idx += 1;
                        }
                    }
                    let child_edits = &edits[edit_start..edit_idx];
                    let has_lower_spill = !leaf_spill.is_empty()
                        || internal_spills[..(level as usize)]
                            .iter()
                            .any(|s| !s.is_empty());

                    if child_edits.is_empty() && !has_lower_spill {
                        new_children.push((max_key.clone(), *child_hash));
                    } else {
                        let mut updated = self.mutate_subtree(
                            level - 1,
                            child_hash,
                            child_edits,
                            leaf_spill,
                            internal_spills,
                            child_is_rightmost,
                        )?;
                        new_children.append(&mut updated);
                    }
                }

                if new_children.is_empty() {
                    return Ok(Vec::new());
                }
                let (chunks, spill_out) =
                    self.chunk_and_store_internal(level, new_children, is_rightmost)?;
                internal_spills[level as usize] = spill_out;
                Ok(chunks)
            }
        }
    }

    fn chunk_and_store_leaves(
        &self,
        entries: Vec<(Vec<u8>, Vec<u8>)>,
        flush_trailing: bool,
    ) -> Result<(Vec<(Vec<u8>, ContentHash)>, Vec<(Vec<u8>, Vec<u8>)>), String> {
        if entries.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        let mut completed = Vec::new();
        let mut cur: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut cur_bytes = 0usize;

        for (k, v) in entries {
            let natural = self.cfg.is_natural_boundary(0, &k);
            cur_bytes += leaf_entry_bytes(&k, &v);
            cur.push((k, v));
            if natural
                || cur.len() >= self.cfg.max_leaf_entries
                || cur_bytes >= self.cfg.max_leaf_bytes
            {
                self.flush_leaf_chunk(&mut cur, &mut completed)?;
                cur_bytes = 0;
            }
        }

        if flush_trailing && !cur.is_empty() {
            self.flush_leaf_chunk(&mut cur, &mut completed)?;
            Ok((completed, Vec::new()))
        } else {
            Ok((completed, cur))
        }
    }

    fn flush_leaf_chunk(
        &self,
        cur: &mut Vec<(Vec<u8>, Vec<u8>)>,
        completed: &mut Vec<(Vec<u8>, ContentHash)>,
    ) -> Result<(), String> {
        if cur.is_empty() {
            return Ok(());
        }
        let entries = std::mem::take(cur);
        let max_k = entries.last().unwrap().0.clone();
        let h = self.store_node(&Node::Leaf { entries })?;
        completed.push((max_k, h));
        Ok(())
    }

    fn chunk_and_store_internal(
        &self,
        level: u8,
        entries: Vec<(Vec<u8>, ContentHash)>,
        flush_trailing: bool,
    ) -> Result<(Vec<(Vec<u8>, ContentHash)>, Vec<(Vec<u8>, ContentHash)>), String> {
        let mut completed = Vec::new();
        let mut cur: Vec<(Vec<u8>, ContentHash)> = Vec::new();
        for (max_k, ch) in entries {
            let natural = self.cfg.is_natural_boundary(level, &max_k);
            cur.push((max_k, ch));
            if natural || cur.len() >= self.cfg.max_internal_entries {
                let last_k = cur.last().unwrap().0.clone();
                let children = std::mem::take(&mut cur);
                let h = self.store_node(&Node::Internal { level, children })?;
                completed.push((last_k, h));
            }
        }
        if flush_trailing && !cur.is_empty() {
            let last_k = cur.last().unwrap().0.clone();
            let h = self.store_node(&Node::Internal {
                level,
                children: cur,
            })?;
            completed.push((last_k, h));
            Ok((completed, Vec::new()))
        } else {
            Ok((completed, cur))
        }
    }

    fn build_upper_levels(
        &self,
        mut level: u8,
        mut children: Vec<(Vec<u8>, ContentHash)>,
    ) -> Result<ContentHash, String> {
        loop {
            if children.len() == 1 {
                return Ok(children[0].1);
            }
            let (next, _) = self.chunk_and_store_internal(level, children, true)?;
            if next.len() == 1 {
                return Ok(next[0].1);
            }
            children = next;
            level = level.saturating_add(1);
        }
    }
}

/// Constant-memory (`O(height)`) streaming canonical Prolly Tree builder for sorted bulk loads
/// (e.g., 10,000,000+ keys directly onto disk). Produces the EXACT same canonical SHA-256 root
/// hash as incremental `ProllyTree::apply_batch`.
pub struct StreamingProllyBuilder {
    cas: CasStore,
    cfg: ProllyConfig,
    leaf_buf: Vec<(Vec<u8>, Vec<u8>)>,
    leaf_bytes: usize,
    /// `internal_bufs[i]` buffers entries for tree `level = i + 1`.
    internal_bufs: Vec<Vec<(Vec<u8>, ContentHash)>>,
    last_key: Option<Vec<u8>>,
    count: u64,
}

impl StreamingProllyBuilder {
    pub fn new(cas: CasStore) -> Self {
        Self::with_config(cas, ProllyConfig::default())
    }

    pub fn with_config(cas: CasStore, cfg: ProllyConfig) -> Self {
        Self {
            cas,
            cfg,
            leaf_buf: Vec::with_capacity(256),
            leaf_bytes: 0,
            internal_bufs: Vec::new(),
            last_key: None,
            count: 0,
        }
    }

    pub fn count(&self) -> u64 {
        self.count
    }

    pub fn push(&mut self, key: Vec<u8>, value: Vec<u8>) -> Result<(), String> {
        if let Some(ref prev) = self.last_key {
            if &key <= prev {
                return Err("StreamingProllyBuilder requires strictly increasing keys".to_string());
            }
        }
        let natural = self.cfg.is_natural_boundary(0, &key);
        self.leaf_bytes += leaf_entry_bytes(&key, &value);
        self.last_key = Some(key.clone());
        self.leaf_buf.push((key, value));
        self.count += 1;

        if natural
            || self.leaf_buf.len() >= self.cfg.max_leaf_entries
            || self.leaf_bytes >= self.cfg.max_leaf_bytes
        {
            let entries = std::mem::take(&mut self.leaf_buf);
            self.leaf_bytes = 0;
            let max_k = entries.last().unwrap().0.clone();
            let h = self.cas.put(&Node::Leaf { entries }.encode())?;
            self.push_internal(1, max_k, h)?;
        }
        Ok(())
    }

    fn push_internal(
        &mut self,
        level: u8,
        max_k: Vec<u8>,
        child_hash: ContentHash,
    ) -> Result<(), String> {
        let idx = (level - 1) as usize;
        while self.internal_bufs.len() <= idx {
            self.internal_bufs.push(Vec::with_capacity(128));
        }
        let natural = self.cfg.is_natural_boundary(level, &max_k);
        self.internal_bufs[idx].push((max_k, child_hash));
        if natural || self.internal_bufs[idx].len() >= self.cfg.max_internal_entries {
            let children = std::mem::take(&mut self.internal_bufs[idx]);
            let last_k = children.last().unwrap().0.clone();
            let h = self.cas.put(&Node::Internal { level, children }.encode())?;
            self.push_internal(level + 1, last_k, h)?;
        }
        Ok(())
    }

    pub fn finish(mut self) -> Result<ProllyTree, String> {
        if self.count == 0 {
            return Ok(ProllyTree::empty_with_config(self.cas, self.cfg));
        }
        if !self.leaf_buf.is_empty() {
            let entries = std::mem::take(&mut self.leaf_buf);
            let max_k = entries.last().unwrap().0.clone();
            let h = self.cas.put(&Node::Leaf { entries }.encode())?;
            // If no internal levels exist yet, this single leaf IS the root!
            if self.internal_bufs.is_empty() {
                return Ok(ProllyTree {
                    cas: self.cas,
                    root: Some(h),
                    cfg: self.cfg,
                });
            }
            self.push_internal(1, max_k, h)?;
        }

        // Flush remaining partial internal buffers bottom-up until a single root chunk remains.
        let mut idx = 0usize;
        loop {
            if idx >= self.internal_bufs.len() {
                break;
            }
            let level = (idx + 1) as u8;
            let buf = std::mem::take(&mut self.internal_bufs[idx]);
            if buf.is_empty() {
                idx += 1;
                continue;
            }
            let higher_non_empty = self.internal_bufs[idx + 1..].iter().any(|b| !b.is_empty());
            if !higher_non_empty && buf.len() == 1 {
                // This single entry is already the root (no need to wrap in a 1-child internal node).
                let mut top = buf[0].1;
                loop {
                    let bytes = self.cas.get(&top)?;
                    match Node::decode(&bytes)? {
                        Node::Internal { children, .. } if children.len() == 1 => {
                            top = children[0].1;
                        }
                        _ => break,
                    }
                }
                return Ok(ProllyTree {
                    cas: self.cas,
                    root: Some(top),
                    cfg: self.cfg,
                });
            }
            let last_k = buf.last().unwrap().0.clone();
            let h = self.cas.put(&Node::Internal { level, children: buf }.encode())?;
            if !higher_non_empty {
                let mut top = h;
                loop {
                    let bytes = self.cas.get(&top)?;
                    match Node::decode(&bytes)? {
                        Node::Internal { children, .. } if children.len() == 1 => {
                            top = children[0].1;
                        }
                        _ => break,
                    }
                }
                return Ok(ProllyTree {
                    cas: self.cas,
                    root: Some(top),
                    cfg: self.cfg,
                });
            }
            self.push_internal(level + 1, last_k, h)?;
            idx += 1;
        }

        Err("StreamingProllyBuilder finished without producing root".to_string())
    }
}

fn merge_leaf_entries(
    spill_in: Vec<(Vec<u8>, Vec<u8>)>,
    existing: Vec<(Vec<u8>, Vec<u8>)>,
    edits: &[(&[u8], Option<&[u8]>)],
) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut map: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    for (k, v) in spill_in {
        map.insert(k, v);
    }
    for (k, v) in existing {
        map.insert(k, v);
    }
    for (k, v) in edits {
        match v {
            Some(val) => {
                map.insert(k.to_vec(), val.to_vec());
            }
            None => {
                map.remove(*k);
            }
        }
    }
    map.into_iter().collect()
}

fn next_prefix_bound(prefix: &[u8]) -> Option<Vec<u8>> {
    if prefix.is_empty() {
        return None;
    }
    let mut bound = prefix.to_vec();
    while let Some(last) = bound.pop() {
        if last < 0xFF {
            bound.push(last + 1);
            return Some(bound);
        }
    }
    None
}

/// Lazy Merkle cursor supporting ZERO-CAS-READ subtree skipping during structural diffs.
struct TreeCursor<'a> {
    cas: &'a CasStore,
    frames: Vec<CursorFrame>,
}

struct CursorFrame {
    node_hash: ContentHash,
    node: Node,
    idx: usize,
}

impl<'a> TreeCursor<'a> {
    fn new(cas: &'a CasStore, root: ContentHash) -> Result<Self, String> {
        let bytes = cas.get(&root)?;
        let node = Node::decode(&bytes)?;
        Ok(Self {
            cas,
            frames: vec![CursorFrame {
                node_hash: root,
                node,
                idx: 0,
            }],
        })
    }

    fn is_done(&self) -> bool {
        self.frames.is_empty()
    }

    fn is_at_leaf(&self) -> bool {
        matches!(self.frames.last().map(|f| &f.node), Some(Node::Leaf { .. }))
    }

    fn top_level(&self) -> u8 {
        match self.frames.last() {
            Some(f) => f.node.level(),
            None => 0,
        }
    }

    fn current_subtree_hash(&self) -> Option<ContentHash> {
        let top = self.frames.last()?;
        match &top.node {
            Node::Internal { children, .. } => children.get(top.idx).map(|(_, h)| *h),
            Node::Leaf { .. } if top.idx == 0 => Some(top.node_hash),
            Node::Leaf { .. } => None,
        }
    }

    fn current_kv(&self) -> Option<(&[u8], &[u8])> {
        let top = self.frames.last()?;
        match &top.node {
            Node::Leaf { entries } => entries
                .get(top.idx)
                .map(|(k, v)| (k.as_slice(), v.as_slice())),
            Node::Internal { .. } => None,
        }
    }

    fn step_in(&mut self) -> Result<(), String> {
        let child_hash = match self.frames.last() {
            Some(CursorFrame {
                node: Node::Internal { children, .. },
                idx,
                ..
            }) => children[*idx].1,
            _ => return Ok(()),
        };
        let bytes = self.cas.get(&child_hash)?;
        let node = Node::decode(&bytes)?;
        self.frames.push(CursorFrame {
            node_hash: child_hash,
            node,
            idx: 0,
        });
        Ok(())
    }

    fn skip_current_subtree(&mut self) {
        if let Some(top) = self.frames.last() {
            if matches!(top.node, Node::Leaf { .. }) {
                self.frames.pop();
            }
        }
        self.advance_frame();
    }

    fn advance_frame(&mut self) {
        while let Some(top) = self.frames.last_mut() {
            top.idx += 1;
            let len = match &top.node {
                Node::Leaf { entries } => entries.len(),
                Node::Internal { children, .. } => children.len(),
            };
            if top.idx < len {
                return;
            }
            self.frames.pop();
        }
    }

    fn descend_to_leaf(&mut self) -> Result<(), String> {
        while !self.is_done() && !self.is_at_leaf() {
            self.step_in()?;
        }
        Ok(())
    }
}

fn diff_cursors(
    c1: &mut TreeCursor<'_>,
    c2: &mut TreeCursor<'_>,
    out: &mut Vec<DiffEntry>,
) -> Result<(), String> {
    while !c1.is_done() && !c2.is_done() {
        if let (Some(h1), Some(h2)) = (c1.current_subtree_hash(), c2.current_subtree_hash()) {
            if h1 == h2 {
                c1.skip_current_subtree();
                c2.skip_current_subtree();
                continue;
            }
        }

        if !c1.is_at_leaf() || !c2.is_at_leaf() {
            let l1 = c1.top_level();
            let l2 = c2.top_level();
            if !c1.is_at_leaf() && (c2.is_at_leaf() || l1 >= l2) {
                c1.step_in()?;
            }
            if !c2.is_at_leaf() && (c1.is_at_leaf() || l2 >= l1) {
                c2.step_in()?;
            }
            continue;
        }

        let (k1, v1) = c1.current_kv().unwrap();
        let (k2, v2) = c2.current_kv().unwrap();
        match k1.cmp(k2) {
            std::cmp::Ordering::Equal => {
                if v1 != v2 {
                    out.push(DiffEntry::Modified {
                        key: k1.to_vec(),
                        before: v1.to_vec(),
                        after: v2.to_vec(),
                    });
                }
                c1.advance_frame();
                c2.advance_frame();
            }
            std::cmp::Ordering::Less => {
                out.push(DiffEntry::Removed {
                    key: k1.to_vec(),
                    value: v1.to_vec(),
                });
                c1.advance_frame();
            }
            std::cmp::Ordering::Greater => {
                out.push(DiffEntry::Added {
                    key: k2.to_vec(),
                    value: v2.to_vec(),
                });
                c2.advance_frame();
            }
        }
    }

    while !c1.is_done() {
        c1.descend_to_leaf()?;
        if let Some((k1, v1)) = c1.current_kv() {
            out.push(DiffEntry::Removed {
                key: k1.to_vec(),
                value: v1.to_vec(),
            });
            c1.advance_frame();
        }
    }
    while !c2.is_done() {
        c2.descend_to_leaf()?;
        if let Some((k2, v2)) = c2.current_kv() {
            out.push(DiffEntry::Added {
                key: k2.to_vec(),
                value: v2.to_vec(),
            });
            c2.advance_frame();
        }
    }
    Ok(())
}
