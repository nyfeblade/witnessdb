//! Hybrid Tiered Storage: WAL + Per-Branch Memtable Overlay -> Amortized Prolly Tree + Reachability GC.
//!
//! Solves the classic Prolly-Tree OLTP bottleneck:
//! - Hot random writes go to the self-verifying binary WAL + sorted in-memory Memtable in O(log M),
//!   eliminating per-key leaf rewrite amplification.
//! - Reads seamlessly merge the Memtable overlay on top of the immutable Prolly Tree base.
//! - On threshold, `checkpoint()`, `fork_branch()`, `diff()`, or `merge()`, the sorted Memtable
//!   flushes into the Content-Addressed Prolly Tree in ONE O(K log N) canonical batch, committing
//!   atomically to the Commit DAG and truncating the WAL cleanly.
//! - Online Mark-and-Sweep GC walks reachable objects across all active branches and reclaims
//!   dead segment space without downtime.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::ops::Bound;
use std::path::{Path, PathBuf};

use crate::hash::ContentHash;
use crate::storage::cas::GcStats;
use crate::storage::prolly::{DiffEntry, ProllyTree};
use crate::storage::repo::{Commit, Repo};
use crate::storage::wal::{WalReplayStats, WalWriter};

const DEFAULT_FLUSH_THRESHOLD: usize = 8_192;

pub struct TieredStore {
    root_dir: Option<PathBuf>,
    repo: Repo,
    memtables: BTreeMap<String, BTreeMap<Vec<u8>, Option<Vec<u8>>>>,
    wals: BTreeMap<String, WalWriter>,
    pub flush_threshold: usize,
    pub wal_sync_on_commit: bool,
    pub last_wal_replay: WalReplayStats,
}

impl TieredStore {
    pub fn in_memory() -> Result<Self, String> {
        let repo = Repo::in_memory()?;
        Ok(Self {
            root_dir: None,
            repo,
            memtables: BTreeMap::new(),
            wals: BTreeMap::new(),
            flush_threshold: DEFAULT_FLUSH_THRESHOLD,
            wal_sync_on_commit: false,
            last_wal_replay: WalReplayStats::default(),
        })
    }

    pub fn open_disk(dir: impl AsRef<Path>) -> Result<Self, String> {
        let dir = dir.as_ref().to_path_buf();
        let repo = Repo::open_disk(&dir)?;
        let mut store = Self {
            root_dir: Some(dir),
            repo,
            memtables: BTreeMap::new(),
            wals: BTreeMap::new(),
            flush_threshold: DEFAULT_FLUSH_THRESHOLD,
            wal_sync_on_commit: true,
            last_wal_replay: WalReplayStats::default(),
        };
        // Replay any uncheckpointed WAL for every existing branch so SIGKILL loses zero synced writes!
        let branches: Vec<String> = store.repo.list_branches().into_iter().map(|(b, _)| b).collect();
        for b in branches {
            store.ensure_branch_wal(&b)?;
        }
        Ok(store)
    }

    pub fn repo(&self) -> &Repo {
        &self.repo
    }

    pub fn repo_mut(&mut self) -> &mut Repo {
        &mut self.repo
    }

    /// Checkpoint active Memtable (if any), apply Prolly edits atomically onto the active branch's
    /// canonical Prolly Tree, and record a Commit in the Commit DAG. Used by the unified v1/v3 seam
    /// so epistemic sources/assertions/BM25/graph edges share the exact same Prolly Tree as SQL tables!
    pub fn commit_prolly_edits(
        &mut self,
        edits: &BTreeMap<Vec<u8>, Option<Vec<u8>>>,
        author: &str,
        role: &str,
        message: &str,
    ) -> Result<ContentHash, String> {
        let _wlock = self.repo.acquire_write_lock()?;
        let branch = self.repo.current_branch().to_string();
        self.checkpoint(Some(&branch), author, "pre-unified-edit checkpoint")?;
        let base_tree = self.repo.tree_for_branch(&branch)?;
        let new_tree = base_tree.apply_batch(edits)?;
        self.repo
            .commit_on(&branch, &new_tree, Vec::new(), author, role, message)
    }

    pub fn current_branch(&self) -> &str {
        self.repo.current_branch()
    }

    pub fn memtable_len(&self, branch: Option<&str>) -> usize {
        let b = branch.unwrap_or_else(|| self.repo.current_branch());
        self.memtables.get(b).map(|m| m.len()).unwrap_or(0)
    }

    fn ensure_branch_wal(&mut self, branch: &str) -> Result<(), String> {
        let Some(ref root_dir) = self.root_dir else {
            return Ok(());
        };
        if self.wals.contains_key(branch) {
            return Ok(());
        }
        let wal_path = root_dir.join("wal").join(format!("{}.wal", branch));
        let (wal, recovered_mem, stats) = WalWriter::open(wal_path)?;
        if !recovered_mem.is_empty() {
            let entry = self.memtables.entry(branch.to_string()).or_default();
            for (k, v) in recovered_mem {
                entry.insert(k, v);
            }
        }
        if stats.frames_replayed > 0 || stats.truncated_tail_bytes > 0 {
            self.last_wal_replay.frames_replayed += stats.frames_replayed;
            self.last_wal_replay.ops_replayed += stats.ops_replayed;
            self.last_wal_replay.truncated_tail_bytes += stats.truncated_tail_bytes;
            self.last_wal_replay.last_seq = self.last_wal_replay.last_seq.max(stats.last_seq);
        }
        self.wals.insert(branch.to_string(), wal);
        Ok(())
    }

    /// Fast OLTP batch write: appends ONE self-verifying WAL frame + updates in-memory Memtable.
    /// Automatically amortizes into a Prolly Tree checkpoint when `memtable.len() >= flush_threshold`.
    pub fn apply_batch(
        &mut self,
        edits: &BTreeMap<Vec<u8>, Option<Vec<u8>>>,
        author: &str,
        message: &str,
    ) -> Result<u64, String> {
        if edits.is_empty() {
            return Ok(0);
        }
        let branch = self.repo.current_branch().to_string();
        self.ensure_branch_wal(&branch)?;

        let seq = if let Some(wal) = self.wals.get_mut(&branch) {
            wal.append_batch(edits, self.wal_sync_on_commit)?
        } else {
            0
        };

        let mem = self.memtables.entry(branch.clone()).or_default();
        for (k, v) in edits {
            mem.insert(k.clone(), v.clone());
        }
        let should_flush = mem.len() >= self.flush_threshold;
        if should_flush {
            self.checkpoint(Some(&branch), author, message)?;
        }
        Ok(seq)
    }

    /// Flush the branch's sorted Memtable into a canonical Prolly Tree commit on disk and reset its WAL.
    pub fn checkpoint(
        &mut self,
        branch: Option<&str>,
        author: &str,
        message: &str,
    ) -> Result<ContentHash, String> {
        let b = branch
            .map(|s| s.to_string())
            .unwrap_or_else(|| self.repo.current_branch().to_string());
        if self.memtables.get(&b).map_or(true, |m| m.is_empty()) {
            return self.repo.branch_head(&b);
        }
        let _wlock = self.repo.acquire_write_lock()?;
        let edits = self.memtables.remove(&b).unwrap_or_default();
        if edits.is_empty() {
            return self.repo.branch_head(&b);
        }
        let base_tree = self.repo.tree_for_branch(&b)?;
        let new_tree = base_tree.apply_batch(&edits)?;
        let commit_hash =
            self.repo
                .commit_on(&b, &new_tree, Vec::new(), author, "System", message)?;
        if let Some(wal) = self.wals.get_mut(&b) {
            wal.reset_after_checkpoint()?;
        }
        Ok(commit_hash)
    }

    /// Point lookup merging hot Memtable overlay on top of immutable Prolly Tree base.
    pub fn get(&self, key: &[u8], branch: Option<&str>) -> Result<Option<Vec<u8>>, String> {
        let b = branch.unwrap_or_else(|| self.repo.current_branch());
        if let Some(mem) = self.memtables.get(b) {
            if let Some(opt_val) = mem.get(key) {
                return Ok(opt_val.clone());
            }
        }
        let tree = self.repo.tree_for_branch(b)?;
        tree.get(key)
    }

    /// Prefix scan merging Memtable overlay and Prolly base in exact sorted key order.
    pub fn scan_prefix(
        &self,
        prefix: &[u8],
        branch: Option<&str>,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, String> {
        let end = next_prefix_bound(prefix);
        self.scan_range(Some(prefix), end.as_deref(), branch)
    }

    /// Order-preserving range scan `[start, end)` merging Memtable overlay and Prolly base!
    pub fn scan_range(
        &self,
        start: Option<&[u8]>,
        end: Option<&[u8]>,
        branch: Option<&str>,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, String> {
        let b = branch.unwrap_or_else(|| self.repo.current_branch());
        let tree = self.repo.tree_for_branch(b)?;
        let base = tree.scan_range(start, end)?;

        let Some(mem) = self.memtables.get(b) else {
            return Ok(base);
        };
        if mem.is_empty() {
            return Ok(base);
        }

        let lo_bound = match start {
            Some(s) => Bound::Included(s),
            None => Bound::Unbounded,
        };
        let hi_bound = match end {
            Some(e) => Bound::Excluded(e),
            None => Bound::Unbounded,
        };

        // Two-pointer sorted merge of `base` and `mem[start..end)`!
        let mut mem_iter = mem
            .range::<[u8], _>((lo_bound, hi_bound))
            .peekable();
        let mut base_iter = base.into_iter().peekable();
        let mut merged = Vec::new();

        loop {
            match (base_iter.peek(), mem_iter.peek()) {
                (Some((bk, _)), Some((mk, _))) => match bk.as_slice().cmp(mk.as_slice()) {
                    std::cmp::Ordering::Less => {
                        merged.push(base_iter.next().unwrap());
                    }
                    std::cmp::Ordering::Equal => {
                        base_iter.next();
                        let (k, ov) = mem_iter.next().unwrap();
                        if let Some(v) = ov {
                            merged.push((k.clone(), v.clone()));
                        }
                    }
                    std::cmp::Ordering::Greater => {
                        let (k, ov) = mem_iter.next().unwrap();
                        if let Some(v) = ov {
                            merged.push((k.clone(), v.clone()));
                        }
                    }
                },
                (Some(_), None) => merged.push(base_iter.next().unwrap()),
                (None, Some(_)) => {
                    let (k, ov) = mem_iter.next().unwrap();
                    if let Some(v) = ov {
                        merged.push((k.clone(), v.clone()));
                    }
                }
                (None, None) => break,
            }
        }
        Ok(merged)
    }

    /// O(1) copy-on-write branch fork (checkpoints any pending Memtable on source branch first).
    pub fn fork_branch(&mut self, from_branch: Option<&str>, new_branch: &str) -> Result<ContentHash, String> {
        let base = from_branch
            .map(|s| s.to_string())
            .unwrap_or_else(|| self.repo.current_branch().to_string());
        self.checkpoint(Some(&base), "system", "pre-fork checkpoint")?;
        let head = self.repo.fork_branch(&base, new_branch)?;
        self.ensure_branch_wal(new_branch)?;
        Ok(head)
    }

    pub fn checkout(&mut self, branch: &str) -> Result<(), String> {
        self.repo.checkout(branch)?;
        self.ensure_branch_wal(branch)
    }

    pub fn diff_branches(&mut self, base: &str, head: &str) -> Result<Vec<DiffEntry>, String> {
        self.checkpoint(Some(base), "system", "pre-diff checkpoint")?;
        self.checkpoint(Some(head), "system", "pre-diff checkpoint")?;
        let t1 = self.repo.tree_for_branch(base)?;
        let t2 = self.repo.tree_for_branch(head)?;
        t1.diff(&t2)
    }

    pub fn branch_tree_checkpointed(&mut self, branch: &str) -> Result<ProllyTree, String> {
        self.checkpoint(Some(branch), "system", "checkpoint")?;
        self.repo.tree_for_branch(branch)
    }

    pub fn commit_merged_tree(
        &mut self,
        target: &str,
        merged: &ProllyTree,
        source_head: ContentHash,
        author: &str,
        message: &str,
    ) -> Result<ContentHash, String> {
        let h = self.repo.commit_on(
            target,
            merged,
            vec![source_head],
            author,
            "System",
            message,
        )?;
        self.memtables.remove(target);
        if let Some(wal) = self.wals.get_mut(target) {
            wal.reset_after_checkpoint()?;
        }
        Ok(h)
    }

    pub fn log(&self, branch: Option<&str>, limit: usize) -> Result<Vec<(ContentHash, Commit)>, String> {
        let b = branch.unwrap_or_else(|| self.repo.current_branch());
        self.repo.log(b, limit)
    }

    /// Online Mark-and-Sweep Segment Compaction (GC):
    /// Collects all reachable CAS objects from active branch heads (and optionally historical
    /// commits when `keep_history == true`), rewrites live objects into compacted pack segments,
    /// and unlinks dead segments to reclaim disk space!
    pub fn gc_compact(&mut self, keep_history: bool) -> Result<GcStats, String> {
        // Checkpoint all active memtables first so live state is anchored in branch refs.
        let branches: Vec<(String, ContentHash)> = self.repo.list_branches();
        for (b, _) in &branches {
            self.checkpoint(Some(b), "gc", "pre-gc checkpoint")?;
        }

        let mut live: HashSet<ContentHash> = HashSet::new();
        let mut commit_q: VecDeque<ContentHash> = VecDeque::new();
        let heads: Vec<ContentHash> = self
            .repo
            .list_branches()
            .into_iter()
            .map(|(_, h)| h)
            .collect();
        for &head in &heads {
            if live.insert(head) {
                commit_q.push_back(head);
            }
        }
        // Even when `keep_history == false`, preserve pairwise LCAs of active branches (and the
        // lightweight commit-header links connecting branch heads to those LCAs) so 3-way branch
        // merges retain their exact common-ancestor snapshot across GC!
        if !keep_history && heads.len() > 1 {
            let mut lcas: HashSet<ContentHash> = HashSet::new();
            for i in 0..heads.len() {
                for j in (i + 1)..heads.len() {
                    if let Ok(Some(lca)) = self.repo.find_lca(heads[i], heads[j]) {
                        lcas.insert(lca);
                        if live.insert(lca) {
                            commit_q.push_back(lca);
                        }
                    }
                }
            }
            if !lcas.is_empty() {
                // Keep tiny commit-header objects (not intermediate trees) from heads down to LCAs
                let mut hdr_q: VecDeque<ContentHash> = heads.iter().copied().collect();
                let mut hdr_seen: HashSet<ContentHash> = heads.iter().copied().collect();
                while let Some(ch) = hdr_q.pop_front() {
                    if lcas.contains(&ch) {
                        continue;
                    }
                    if let Ok(c) = self.repo.load_commit(&ch) {
                        for p in c.parents {
                            if self.repo.cas().has(&p) && hdr_seen.insert(p) {
                                live.insert(p);
                                hdr_q.push_back(p);
                            }
                        }
                    }
                }
            }
        }

        while let Some(ch) = commit_q.pop_front() {
            let Ok(commit) = self.repo.load_commit(&ch) else {
                continue;
            };
            if !commit.tree_root.is_zero() {
                let tree = ProllyTree::from_root_with_config(
                    self.repo.cas().clone(),
                    Some(commit.tree_root),
                    self.repo.prolly_config(),
                );
                for h in tree.collect_missing_hashes(None)? {
                    live.insert(h);
                }
            }
            if keep_history {
                for p in commit.parents {
                    if live.insert(p) {
                        commit_q.push_back(p);
                    }
                }
            }
        }

        self.repo.cas().gc_compact(&live)
    }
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
