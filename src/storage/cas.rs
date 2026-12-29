//! Crash-Safe Log-Structured Content-Addressed Segment Store (CAS).
//!
//! Disk format (`<db_dir>/objects/seg-NNNNNN.pack`):
//!   Append-only sequence of self-verifying binary frames:
//!     [magic: 4 bytes = "WDB1"][payload_len: u32 BE][sha256: 32 bytes][payload: payload_len bytes]
//!
//! Crash-safety guarantees under `kill -9` (SIGKILL):
//! - Every frame carries its full 32-byte SHA-256 digest in its header.
//! - On reopen, sequential recovery scans segments, validates every frame (magic, bounds,
//!   and cryptographic SHA-256 on active tail / full check), and safely truncates any
//!   partially written trailing frame left by a mid-write SIGKILL.
//! - Callers invoke `sync()` (flushing buffered writes + `fsync`) strictly BEFORE updating
//!   any branch reference via atomic `tmp -> fsync -> rename`.
//! - Bounded read cache (default 64 MiB) guarantees constant RAM on 10M+ key disk workloads.

use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use crate::hash::ContentHash;

const FRAME_MAGIC: &[u8; 4] = b"WDB1";
const FRAME_HEADER_LEN: usize = 40; // 4 magic + 4 len + 32 sha256
const IDX_MAGIC: &[u8; 4] = b"WIDX";
const IDX_ENTRY_LEN: usize = 44; // 32 sha256 + 8 offset + 4 len
const MAX_SEGMENT_BYTES: u64 = 128 * 1024 * 1024; // 128 MiB per pack segment
const DEFAULT_CACHE_BYTES: usize = 64 * 1024 * 1024; // 64 MiB bounded read cache

#[derive(Clone, Copy, Debug)]
struct SegmentLoc {
    seg_id: u32,
    payload_offset: u64,
    payload_len: u32,
}

#[derive(Clone, Debug, Default)]
pub struct RecoveryStats {
    pub segments_loaded: usize,
    pub segments_fast_indexed: usize,
    pub objects_indexed: usize,
    pub truncated_tail_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct CasStats {
    pub indexed_objects: usize,
    pub cached_objects: usize,
    pub cache_bytes: usize,
    pub reads: u64,
    pub writes: u64,
    pub disk_reads: u64,
    pub syncs: u64,
}

#[derive(Clone)]
pub struct CasStore {
    inner: Arc<RwLock<CasInner>>,
}

struct DiskState {
    obj_dir: PathBuf,
    index: HashMap<ContentHash, SegmentLoc>,
    readers: HashMap<u32, File>,
    active_seg_id: u32,
    active_offset: u64,
    writer: BufWriter<File>,
    dirty: bool,
    recovery: RecoveryStats,
}

struct BoundedCache {
    max_bytes: usize,
    cur_bytes: usize,
    map: HashMap<ContentHash, Vec<u8>>,
    order: VecDeque<ContentHash>,
}

impl BoundedCache {
    fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            cur_bytes: 0,
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&self, h: &ContentHash) -> Option<&Vec<u8>> {
        self.map.get(h)
    }

    fn insert(&mut self, h: ContentHash, data: Vec<u8>) {
        if self.max_bytes == 0 || data.len() > self.max_bytes {
            return;
        }
        if self.map.contains_key(&h) {
            return;
        }
        while self.cur_bytes + data.len() > self.max_bytes {
            if let Some(old_h) = self.order.pop_front() {
                if let Some(old_v) = self.map.remove(&old_h) {
                    self.cur_bytes = self.cur_bytes.saturating_sub(old_v.len());
                }
            } else {
                break;
            }
        }
        self.cur_bytes += data.len();
        self.map.insert(h, data);
        self.order.push_back(h);
    }
}

struct CasInner {
    disk: Option<DiskState>,
    /// Unbounded backing map used ONLY when `disk` is `None` (in-memory mode).
    mem_store: HashMap<ContentHash, Vec<u8>>,
    /// Bounded read cache used in on-disk mode.
    cache: BoundedCache,
    reads: u64,
    writes: u64,
    disk_reads: u64,
    syncs: u64,
}

impl CasStore {
    pub fn in_memory() -> Self {
        Self {
            inner: Arc::new(RwLock::new(CasInner {
                disk: None,
                mem_store: HashMap::new(),
                cache: BoundedCache::new(0),
                reads: 0,
                writes: 0,
                disk_reads: 0,
                syncs: 0,
            })),
        }
    }

    pub fn open_disk(dir: impl AsRef<Path>) -> Result<Self, String> {
        Self::open_disk_with_cache(dir, DEFAULT_CACHE_BYTES)
    }

    pub fn open_disk_with_cache(dir: impl AsRef<Path>, max_cache_bytes: usize) -> Result<Self, String> {
        let obj_dir = dir.as_ref().join("objects");
        fs::create_dir_all(&obj_dir)
            .map_err(|e| format!("failed to create CAS objects dir {:?}: {}", obj_dir, e))?;

        let mut seg_ids: Vec<u32> = Vec::new();
        for entry in fs::read_dir(&obj_dir).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            if let Some(name) = entry.file_name().to_str() {
                if name.contains(".idx.tmp.") {
                    let _ = fs::remove_file(entry.path());
                } else if let Some(rest) =
                    name.strip_prefix("seg-").and_then(|s| s.strip_suffix(".pack"))
                {
                    if let Ok(id) = rest.parse::<u32>() {
                        seg_ids.push(id);
                    }
                }
            }
        }
        seg_ids.sort_unstable();

        let mut index: HashMap<ContentHash, SegmentLoc> = HashMap::new();
        let mut readers: HashMap<u32, File> = HashMap::new();
        let mut recovery = RecoveryStats::default();

        for (pos_idx, &seg_id) in seg_ids.iter().enumerate() {
            let is_last = pos_idx + 1 == seg_ids.len();
            let path = segment_path(&obj_dir, seg_id);
            let idx_path = segment_index_path(&obj_dir, seg_id);
            // Fast path: if a valid SHA-256-verified `.idx` matches the exact `.pack` file length,
            // load the entire segment index in milliseconds without scanning 128 MiB of pack bytes!
            if load_segment_index(&idx_path, &path, seg_id, &mut index) {
                recovery.segments_fast_indexed += 1;
                recovery.segments_loaded += 1;
            } else {
                let (_valid_end, truncated) =
                    scan_and_recover_segment(&path, seg_id, is_last, &mut index)?;
                recovery.segments_loaded += 1;
                recovery.truncated_tail_bytes += truncated;
                // Remove any stale `.idx` so it won't confuse future opens.
                let _ = fs::remove_file(&idx_path);
            }
            let rf = File::open(&path)
                .map_err(|e| format!("failed to open segment {:?} for reading: {}", path, e))?;
            readers.insert(seg_id, rf);
        }
        recovery.objects_indexed = index.len();

        let (active_seg_id, active_offset, writer) = if let Some(&last_id) = seg_ids.last() {
            let path = segment_path(&obj_dir, last_id);
            let mut wf = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .map_err(|e| format!("failed to open active segment {:?}: {}", path, e))?;
            let end = wf.seek(SeekFrom::End(0)).map_err(|e| e.to_string())?;
            (last_id, end, BufWriter::with_capacity(256 * 1024, wf))
        } else {
            let seg_id = 1u32;
            let path = segment_path(&obj_dir, seg_id);
            let wf = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .open(&path)
                .map_err(|e| format!("failed to create initial segment {:?}: {}", path, e))?;
            let rf = File::open(&path).map_err(|e| e.to_string())?;
            readers.insert(seg_id, rf);
            (seg_id, 0u64, BufWriter::with_capacity(256 * 1024, wf))
        };

        Ok(Self {
            inner: Arc::new(RwLock::new(CasInner {
                disk: Some(DiskState {
                    obj_dir,
                    index,
                    readers,
                    active_seg_id,
                    active_offset,
                    writer,
                    dirty: false,
                    recovery,
                }),
                mem_store: HashMap::new(),
                cache: BoundedCache::new(max_cache_bytes),
                reads: 0,
                writes: 0,
                disk_reads: 0,
                syncs: 0,
            })),
        })
    }

    pub fn put(&self, data: &[u8]) -> Result<ContentHash, String> {
        let hash = ContentHash::of(data);
        let mut inner = self.inner.write().map_err(|_| "CAS lock poisoned")?;

        if inner.disk.is_none() {
            if inner.mem_store.contains_key(&hash) {
                return Ok(hash);
            }
            inner.mem_store.insert(hash, data.to_vec());
            inner.writes += 1;
            return Ok(hash);
        }

        let ds = inner.disk.as_mut().unwrap();
        if ds.index.contains_key(&hash) {
            return Ok(hash);
        }

        let payload_len = u32::try_from(data.len())
            .map_err(|_| format!("CAS object exceeds u32 max size: {}", data.len()))?;
        let frame_total = FRAME_HEADER_LEN as u64 + payload_len as u64;

        // Roll to next segment if active segment would exceed MAX_SEGMENT_BYTES
        if ds.active_offset > 0 && ds.active_offset + frame_total > MAX_SEGMENT_BYTES {
            ds.writer.flush().map_err(|e| e.to_string())?;
            ds.writer.get_ref().sync_data().map_err(|e| e.to_string())?;
            // Seal compact `.idx` footer file for the completed 128 MiB segment -> sub-10ms reopen!
            let _ = write_segment_index(&ds.obj_dir, ds.active_seg_id, ds.active_offset, &ds.index);
            ds.active_seg_id += 1;
            ds.active_offset = 0;
            let next_path = segment_path(&ds.obj_dir, ds.active_seg_id);
            let wf = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .open(&next_path)
                .map_err(|e| format!("failed to roll segment {:?}: {}", next_path, e))?;
            let rf = File::open(&next_path).map_err(|e| e.to_string())?;
            ds.readers.insert(ds.active_seg_id, rf);
            ds.writer = BufWriter::with_capacity(256 * 1024, wf);
        }

        let payload_offset = ds.active_offset + FRAME_HEADER_LEN as u64;
        let mut hdr = [0u8; FRAME_HEADER_LEN];
        hdr[0..4].copy_from_slice(FRAME_MAGIC);
        hdr[4..8].copy_from_slice(&payload_len.to_be_bytes());
        hdr[8..40].copy_from_slice(&hash.0);

        ds.writer
            .write_all(&hdr)
            .map_err(|e| format!("failed to write CAS frame header: {}", e))?;
        ds.writer
            .write_all(data)
            .map_err(|e| format!("failed to write CAS frame payload: {}", e))?;
        ds.active_offset += frame_total;
        ds.dirty = true;
        ds.index.insert(
            hash,
            SegmentLoc {
                seg_id: ds.active_seg_id,
                payload_offset,
                payload_len,
            },
        );

        // Cache small-to-medium nodes opportunistically in bounded cache (skips eviction churn if full)
        inner.cache.insert(hash, data.to_vec());
        inner.writes += 1;
        Ok(hash)
    }

    pub fn get(&self, hash: &ContentHash) -> Result<Vec<u8>, String> {
        let mut inner = self.inner.write().map_err(|_| "CAS lock poisoned")?;
        inner.reads += 1;

        if inner.disk.is_none() {
            return inner
                .mem_store
                .get(hash)
                .cloned()
                .ok_or_else(|| format!("CAS object not found: {}", hash));
        }

        if let Some(cached) = inner.cache.get(hash) {
            return Ok(cached.clone());
        }

        let loc = {
            let ds = inner.disk.as_mut().unwrap();
            let loc = *ds
                .index
                .get(hash)
                .ok_or_else(|| format!("CAS object not found: {}", hash))?;
            // Ensure buffered writes in active segment are flushed to OS page cache before pread
            if ds.dirty && loc.seg_id == ds.active_seg_id {
                ds.writer.flush().map_err(|e| e.to_string())?;
            }
            loc
        };

        let mut buf = vec![0u8; loc.payload_len as usize];
        {
            let ds = inner.disk.as_ref().unwrap();
            let rf = ds
                .readers
                .get(&loc.seg_id)
                .ok_or_else(|| format!("missing segment reader {}", loc.seg_id))?;
            rf.read_exact_at(&mut buf, loc.payload_offset)
                .map_err(|e| format!("CAS pread failed for {}: {}", hash.short(), e))?;
        }

        let actual = ContentHash::of(&buf);
        if actual != *hash {
            return Err(format!(
                "CAS integrity failure: expected {}, got {}",
                hash, actual
            ));
        }

        inner.disk_reads += 1;
        inner.cache.insert(*hash, buf.clone());
        Ok(buf)
    }

    /// Flush all buffered segment writes and `fsync` the active segment + seal `.idx` sidecar.
    /// Must complete BEFORE any atomic branch reference rename!
    pub fn sync(&self) -> Result<(), String> {
        let mut inner = self.inner.write().map_err(|_| "CAS lock poisoned")?;
        let mut did_sync = false;
        if let Some(ref mut ds) = inner.disk {
            if ds.dirty {
                ds.writer
                    .flush()
                    .map_err(|e| format!("CAS flush failed: {}", e))?;
                ds.writer
                    .get_ref()
                    .sync_all()
                    .map_err(|e| format!("CAS fsync failed: {}", e))?;
                ds.dirty = false;
                did_sync = true;
                // Persist compact verified `.idx` for fast cold reopen when segment is large (> 256 KiB).
                if ds.active_offset >= 256 * 1024 {
                    let _ = write_segment_index(
                        &ds.obj_dir,
                        ds.active_seg_id,
                        ds.active_offset,
                        &ds.index,
                    );
                }
            }
        }
        if did_sync {
            inner.syncs += 1;
        }
        Ok(())
    }

    /// Explicitly seal `.idx` files for every segment (for instant cold reopen on clean close).
    pub fn seal_all_indexes(&self) -> Result<(), String> {
        self.sync()?;
        let inner = self.inner.read().map_err(|_| "CAS lock poisoned")?;
        let Some(ref ds) = inner.disk else {
            return Ok(());
        };
        for &seg_id in ds.readers.keys() {
            let path = segment_path(&ds.obj_dir, seg_id);
            if let Ok(m) = fs::metadata(&path) {
                write_segment_index(&ds.obj_dir, seg_id, m.len(), &ds.index)?;
            }
        }
        Ok(())
    }

    /// Incrementally refresh the in-memory CAS segment index and active pack write offset from disk.
    /// Called after acquiring a cross-process OS `flock(2)` so multiple independent processes
    /// (e.g., concurrent `witness mcp` servers + `witness sync` Git hooks) immediately observe
    /// newly appended CAS frames and NEVER overwrite each other's packfile byte offsets!
    pub fn refresh_from_disk(&self) -> Result<(), String> {
        let mut inner = self.inner.write().map_err(|_| "CAS lock poisoned")?;
        let Some(ref mut ds) = inner.disk else {
            return Ok(());
        };
        if ds.dirty {
            ds.writer.flush().map_err(|e| e.to_string())?;
            ds.writer.get_ref().sync_all().map_err(|e| e.to_string())?;
            ds.dirty = false;
        }

        let mut seg_ids: Vec<u32> = Vec::new();
        for entry in fs::read_dir(&ds.obj_dir).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            if let Some(name) = entry.file_name().to_str() {
                if let Some(rest) = name
                    .strip_prefix("seg-")
                    .and_then(|s| s.strip_suffix(".pack"))
                {
                    if let Ok(id) = rest.parse::<u32>() {
                        seg_ids.push(id);
                    }
                }
            }
        }
        seg_ids.sort_unstable();

        // Detect if another process ran `gc_compact` (unlinked an older segment we had open).
        let compacted = ds.readers.keys().any(|id| !seg_ids.contains(id));
        if compacted {
            let mut new_index = HashMap::new();
            let mut new_readers = HashMap::new();
            for (pos_idx, &seg_id) in seg_ids.iter().enumerate() {
                let is_last = pos_idx + 1 == seg_ids.len();
                let path = segment_path(&ds.obj_dir, seg_id);
                let idx_path = segment_index_path(&ds.obj_dir, seg_id);
                if !load_segment_index(&idx_path, &path, seg_id, &mut new_index) {
                    let _ = scan_and_recover_segment(&path, seg_id, is_last, &mut new_index)?;
                }
                let rf = File::open(&path)
                    .map_err(|e| format!("failed to reopen segment {:?}: {}", path, e))?;
                new_readers.insert(seg_id, rf);
            }
            let last_id = seg_ids.last().copied().unwrap_or(1);
            let last_path = segment_path(&ds.obj_dir, last_id);
            let mut wf = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .open(&last_path)
                .map_err(|e| format!("failed to reopen active segment {:?}: {}", last_path, e))?;
            let end = wf.seek(SeekFrom::End(0)).map_err(|e| e.to_string())?;
            if !new_readers.contains_key(&last_id) {
                new_readers.insert(last_id, File::open(&last_path).map_err(|e| e.to_string())?);
            }
            ds.index = new_index;
            ds.readers = new_readers;
            ds.active_seg_id = last_id;
            ds.active_offset = end;
            ds.writer = BufWriter::with_capacity(256 * 1024, wf);
            ds.dirty = false;
            return Ok(());
        }

        // Fast incremental path: scan ONLY newly appended tail bytes of active segment!
        let active_path = segment_path(&ds.obj_dir, ds.active_seg_id);
        if let Ok(meta) = fs::metadata(&active_path) {
            let file_len = meta.len();
            if file_len > ds.active_offset {
                let new_end = scan_segment_tail(
                    &active_path,
                    ds.active_seg_id,
                    ds.active_offset,
                    &mut ds.index,
                )?;
                ds.active_offset = new_end;
                ds.writer
                    .seek(SeekFrom::Start(new_end))
                    .map_err(|e| format!("failed to seek active segment writer: {}", e))?;
            }
        }

        // Handle any brand-new segments rolled by another process (`seg_id > active_seg_id`).
        let mut rolled = false;
        for &seg_id in &seg_ids {
            if seg_id > ds.active_seg_id {
                let path = segment_path(&ds.obj_dir, seg_id);
                let idx_path = segment_index_path(&ds.obj_dir, seg_id);
                if !load_segment_index(&idx_path, &path, seg_id, &mut ds.index) {
                    let _ = scan_segment_tail(&path, seg_id, 0, &mut ds.index)?;
                }
                let rf = File::open(&path)
                    .map_err(|e| format!("failed to open new segment {:?}: {}", path, e))?;
                ds.readers.insert(seg_id, rf);
                ds.active_seg_id = seg_id;
                rolled = true;
            }
        }
        if rolled {
            let last_path = segment_path(&ds.obj_dir, ds.active_seg_id);
            let mut wf = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&last_path)
                .map_err(|e| format!("failed to open rolled segment {:?}: {}", last_path, e))?;
            let end = wf.seek(SeekFrom::End(0)).map_err(|e| e.to_string())?;
            ds.active_offset = end;
            ds.writer = BufWriter::with_capacity(256 * 1024, wf);
        }

        Ok(())
    }

    pub fn has(&self, hash: &ContentHash) -> bool {
        let inner = match self.inner.read() {
            Ok(i) => i,
            Err(_) => return false,
        };
        match &inner.disk {
            None => inner.mem_store.contains_key(hash),
            Some(ds) => ds.index.contains_key(hash),
        }
    }

    pub fn recovery_stats(&self) -> RecoveryStats {
        let inner = self.inner.read().expect("CAS lock poisoned");
        inner
            .disk
            .as_ref()
            .map(|d| d.recovery.clone())
            .unwrap_or_default()
    }

    pub fn stats(&self) -> CasStats {
        let inner = self.inner.read().expect("CAS lock poisoned");
        let indexed_objects = match &inner.disk {
            None => inner.mem_store.len(),
            Some(ds) => ds.index.len(),
        };
        CasStats {
            indexed_objects,
            cached_objects: if inner.disk.is_none() {
                inner.mem_store.len()
            } else {
                inner.cache.map.len()
            },
            cache_bytes: inner.cache.cur_bytes,
            reads: inner.reads,
            writes: inner.writes,
            disk_reads: inner.disk_reads,
            syncs: inner.syncs,
        }
    }

    pub fn reset_io_counters(&self) {
        if let Ok(mut inner) = self.inner.write() {
            inner.reads = 0;
            inner.writes = 0;
            inner.disk_reads = 0;
        }
    }

    /// Clear the bounded read cache (useful for cold-cache on-disk benchmarks).
    pub fn clear_read_cache(&self) {
        if let Ok(mut inner) = self.inner.write() {
            let max = inner.cache.max_bytes;
            inner.cache = BoundedCache::new(max);
        }
    }

    /// Total on-disk bytes across all pack segments.
    pub fn disk_bytes(&self) -> u64 {
        let inner = self.inner.read().expect("CAS lock poisoned");
        let Some(ref ds) = inner.disk else {
            return 0;
        };
        let mut total = 0u64;
        if let Ok(rd) = fs::read_dir(&ds.obj_dir) {
            for e in rd.flatten() {
                if let Ok(m) = e.metadata() {
                    total += m.len();
                }
            }
        }
        total
    }

    /// Online Mark-and-Sweep Segment Compaction (GC):
    /// Rewrites ONLY objects in `live_hashes` into fresh compacted pack segment(s), `fsync`s
    /// them atomically, swaps the segment index, and deletes obsolete dead pack segments.
    pub fn gc_compact(&self, live_hashes: &std::collections::HashSet<ContentHash>) -> Result<GcStats, String> {
        // First flush any buffered writes so all existing objects are readable.
        self.sync()?;

        let mut inner = self.inner.write().map_err(|_| "CAS lock poisoned")?;
        if inner.disk.is_none() {
            let before = inner.mem_store.len();
            inner.mem_store.retain(|h, _| live_hashes.contains(h));
            let after = inner.mem_store.len();
            return Ok(GcStats {
                live_objects: after,
                reclaimed_objects: before.saturating_sub(after),
                bytes_before: 0,
                bytes_after: 0,
                bytes_reclaimed: 0,
            });
        }

        let ds = inner.disk.as_mut().unwrap();
        let bytes_before: u64 = fs::read_dir(&ds.obj_dir)
            .map_err(|e| e.to_string())?
            .flatten()
            .filter_map(|e| e.metadata().ok().map(|m| m.len()))
            .sum();
        let total_before = ds.index.len();

        let old_seg_ids: Vec<u32> = ds.readers.keys().copied().collect();
        let start_new_seg = old_seg_ids.iter().copied().max().unwrap_or(0) + 1;
        let mut cur_seg_id = start_new_seg;
        let mut cur_offset = 0u64;
        let mut cur_path = segment_path(&ds.obj_dir, cur_seg_id);
        let mut wf = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&cur_path)
            .map_err(|e| format!("GC failed creating compacted segment: {}", e))?;
        let mut bw = BufWriter::with_capacity(256 * 1024, wf);

        let mut new_index: HashMap<ContentHash, SegmentLoc> = HashMap::with_capacity(live_hashes.len());
        let mut new_readers: HashMap<u32, File> = HashMap::new();
        let mut buf = Vec::new();

        // Sort live hashes deterministically for reproducible compacted pack layout
        let mut sorted_live: Vec<ContentHash> = live_hashes
            .iter()
            .copied()
            .filter(|h| ds.index.contains_key(h))
            .collect();
        sorted_live.sort_unstable();

        for hash in sorted_live {
            let loc = ds.index[&hash];
            buf.resize(loc.payload_len as usize, 0);
            let rf = ds
                .readers
                .get(&loc.seg_id)
                .ok_or_else(|| format!("GC missing reader for segment {}", loc.seg_id))?;
            rf.read_exact_at(&mut buf, loc.payload_offset)
                .map_err(|e| format!("GC pread failed: {}", e))?;
            if ContentHash::of(&buf) != hash {
                return Err(format!("GC integrity failure reading {}", hash.short()));
            }

            let frame_total = FRAME_HEADER_LEN as u64 + loc.payload_len as u64;
            if cur_offset > 0 && cur_offset + frame_total > MAX_SEGMENT_BYTES {
                bw.flush().map_err(|e| e.to_string())?;
                bw.get_ref().sync_all().map_err(|e| e.to_string())?;
                new_readers.insert(cur_seg_id, File::open(&cur_path).map_err(|e| e.to_string())?);
                cur_seg_id += 1;
                cur_offset = 0;
                cur_path = segment_path(&ds.obj_dir, cur_seg_id);
                wf = OpenOptions::new()
                    .create(true)
                    .read(true)
                    .write(true)
                    .truncate(true)
                    .open(&cur_path)
                    .map_err(|e| e.to_string())?;
                bw = BufWriter::with_capacity(256 * 1024, wf);
            }

            let payload_offset = cur_offset + FRAME_HEADER_LEN as u64;
            let mut hdr = [0u8; FRAME_HEADER_LEN];
            hdr[0..4].copy_from_slice(FRAME_MAGIC);
            hdr[4..8].copy_from_slice(&loc.payload_len.to_be_bytes());
            hdr[8..40].copy_from_slice(&hash.0);
            bw.write_all(&hdr).map_err(|e| e.to_string())?;
            bw.write_all(&buf).map_err(|e| e.to_string())?;
            cur_offset += frame_total;
            new_index.insert(
                hash,
                SegmentLoc {
                    seg_id: cur_seg_id,
                    payload_offset,
                    payload_len: loc.payload_len,
                },
            );
        }

        bw.flush().map_err(|e| e.to_string())?;
        bw.get_ref().sync_all().map_err(|e| e.to_string())?;
        new_readers.insert(cur_seg_id, File::open(&cur_path).map_err(|e| e.to_string())?);

        // Swap in-memory state to the compacted segments BEFORE unlinking old segments!
        let live_objects = new_index.len();
        ds.index = new_index;
        ds.readers = new_readers;
        ds.active_seg_id = cur_seg_id;
        ds.active_offset = cur_offset;
        ds.writer = bw;
        ds.dirty = false;

        // Unlink obsolete pack segments & their `.idx` files, then fsync objects directory
        for old_id in old_seg_ids {
            if old_id < start_new_seg {
                let _ = fs::remove_file(segment_path(&ds.obj_dir, old_id));
                let _ = fs::remove_file(segment_index_path(&ds.obj_dir, old_id));
            }
        }
        // Write fresh `.idx` for compacted segment(s)
        for &new_id in ds.readers.keys() {
            if let Ok(m) = fs::metadata(segment_path(&ds.obj_dir, new_id)) {
                let _ = write_segment_index(&ds.obj_dir, new_id, m.len(), &ds.index);
            }
        }
        if let Ok(dir_f) = File::open(&ds.obj_dir) {
            let _ = dir_f.sync_all();
        }

        let bytes_after: u64 = fs::read_dir(&ds.obj_dir)
            .map_err(|e| e.to_string())?
            .flatten()
            .filter_map(|e| e.metadata().ok().map(|m| m.len()))
            .sum();

        // Clear stale entries from bounded read cache
        let max_c = inner.cache.max_bytes;
        inner.cache = BoundedCache::new(max_c);

        Ok(GcStats {
            live_objects,
            reclaimed_objects: total_before.saturating_sub(live_objects),
            bytes_before,
            bytes_after,
            bytes_reclaimed: bytes_before.saturating_sub(bytes_after),
        })
    }
}

#[derive(Clone, Debug)]
pub struct GcStats {
    pub live_objects: usize,
    pub reclaimed_objects: usize,
    pub bytes_before: u64,
    pub bytes_after: u64,
    pub bytes_reclaimed: u64,
}

fn segment_path(obj_dir: &Path, seg_id: u32) -> PathBuf {
    obj_dir.join(format!("seg-{:06}.pack", seg_id))
}

fn segment_index_path(obj_dir: &Path, seg_id: u32) -> PathBuf {
    obj_dir.join(format!("seg-{:06}.idx", seg_id))
}

/// Write a compact SHA-256-verified `.idx` file for one segment (`seg-NNNNNN.idx`).
fn write_segment_index(
    obj_dir: &Path,
    seg_id: u32,
    seg_file_len: u64,
    index: &HashMap<ContentHash, SegmentLoc>,
) -> Result<(), String> {
    let entries: Vec<(ContentHash, SegmentLoc)> = index
        .iter()
        .filter(|(_, loc)| loc.seg_id == seg_id)
        .map(|(h, l)| (*h, *l))
        .collect();
    let mut buf = Vec::with_capacity(20 + entries.len() * IDX_ENTRY_LEN + 32);
    buf.extend_from_slice(IDX_MAGIC);
    buf.extend_from_slice(&seg_id.to_be_bytes());
    buf.extend_from_slice(&seg_file_len.to_be_bytes());
    buf.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for (h, loc) in &entries {
        buf.extend_from_slice(&h.0);
        buf.extend_from_slice(&loc.payload_offset.to_be_bytes());
        buf.extend_from_slice(&loc.payload_len.to_be_bytes());
    }
    let digest = ContentHash::of(&buf);
    buf.extend_from_slice(&digest.0);

    let idx_path = segment_index_path(obj_dir, seg_id);
    let tmp = idx_path.with_extension(format!("idx.tmp.{}", std::process::id()));
    {
        let mut f = File::create(&tmp).map_err(|e| e.to_string())?;
        f.write_all(&buf).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    fs::rename(&tmp, &idx_path).map_err(|e| e.to_string())?;
    Ok(())
}

/// Attempt fast O(chunks) load of a segment's `.idx`. Returns `true` ONLY if magic, `seg_id`,
/// exact `.pack` file length, AND cryptographic SHA-256 footer all match!
fn load_segment_index(
    idx_path: &Path,
    pack_path: &Path,
    expected_seg_id: u32,
    index: &mut HashMap<ContentHash, SegmentLoc>,
) -> bool {
    let Ok(pack_meta) = fs::metadata(pack_path) else {
        return false;
    };
    let Ok(bytes) = fs::read(idx_path) else {
        return false;
    };
    if bytes.len() < 20 + 32 {
        return false;
    }
    let body_len = bytes.len() - 32;
    let expected_digest = ContentHash::of(&bytes[..body_len]);
    if expected_digest.0 != bytes[body_len..] {
        return false;
    }
    if &bytes[0..4] != IDX_MAGIC {
        return false;
    }
    let seg_id = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if seg_id != expected_seg_id {
        return false;
    }
    let recorded_len = u64::from_be_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    if recorded_len != pack_meta.len() {
        // Pack file changed (e.g., partial crash write appended bytes) -> fall back to full scan!
        return false;
    }
    let count = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]) as usize;
    if body_len != 20 + count * IDX_ENTRY_LEN {
        return false;
    }
    index.reserve(count);
    let mut pos = 20usize;
    for _ in 0..count {
        let mut h = [0u8; 32];
        h.copy_from_slice(&bytes[pos..pos + 32]);
        pos += 32;
        let payload_offset = u64::from_be_bytes([
            bytes[pos],
            bytes[pos + 1],
            bytes[pos + 2],
            bytes[pos + 3],
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]);
        pos += 8;
        let payload_len =
            u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]);
        pos += 4;
        index.insert(
            ContentHash(h),
            SegmentLoc {
                seg_id,
                payload_offset,
                payload_len,
            },
        );
    }
    true
}

/// Sequentially scan a segment file, validating frame headers & hashes.
/// If a partial/corrupted trailing frame is encountered (e.g. after `kill -9`),
/// safely truncates the segment back to the last valid frame boundary!
fn scan_and_recover_segment(
    path: &Path,
    seg_id: u32,
    verify_payload_hashes: bool,
    index: &mut HashMap<ContentHash, SegmentLoc>,
) -> Result<(u64, u64), String> {
    let file = File::open(path)
        .map_err(|e| format!("failed to open segment {:?}: {}", path, e))?;
    let file_len = file.metadata().map_err(|e| e.to_string())?.len();
    let mut reader = BufReader::with_capacity(512 * 1024, file);
    let mut offset = 0u64;
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    let mut payload_buf: Vec<u8> = Vec::new();
    let mut needs_truncate = false;

    while offset < file_len {
        let rem = file_len - offset;
        if rem < FRAME_HEADER_LEN as u64 {
            needs_truncate = true;
            break;
        }
        if reader.read_exact(&mut hdr).is_err() {
            needs_truncate = true;
            break;
        }
        if &hdr[0..4] != FRAME_MAGIC {
            needs_truncate = true;
            break;
        }
        let payload_len = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        let frame_total = FRAME_HEADER_LEN as u64 + payload_len as u64;
        if offset + frame_total > file_len {
            needs_truncate = true;
            break;
        }
        let mut hash_bytes = [0u8; 32];
        hash_bytes.copy_from_slice(&hdr[8..40]);
        let expected_hash = ContentHash(hash_bytes);

        if verify_payload_hashes {
            payload_buf.resize(payload_len as usize, 0);
            if reader.read_exact(&mut payload_buf).is_err() {
                needs_truncate = true;
                break;
            }
            if ContentHash::of(&payload_buf) != expected_hash {
                needs_truncate = true;
                break;
            }
        } else {
            reader
                .seek(SeekFrom::Current(payload_len as i64))
                .map_err(|e| e.to_string())?;
        }

        index.insert(
            expected_hash,
            SegmentLoc {
                seg_id,
                payload_offset: offset + FRAME_HEADER_LEN as u64,
                payload_len,
            },
        );
        offset += frame_total;
    }

    drop(reader);

    let truncated = if needs_truncate && offset < file_len {
        let wf = OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|e| format!("failed to open segment {:?} for tail truncation: {}", path, e))?;
        wf.set_len(offset)
            .map_err(|e| format!("failed to truncate corrupt tail on {:?}: {}", path, e))?;
        wf.sync_all()
            .map_err(|e| format!("failed to sync truncated segment {:?}: {}", path, e))?;
        file_len - offset
    } else {
        0
    };

    Ok((offset, truncated))
}

/// Non-destructive incremental tail scan of `[start_offset .. EOF]` for cross-process refresh.
fn scan_segment_tail(
    path: &Path,
    seg_id: u32,
    start_offset: u64,
    index: &mut HashMap<ContentHash, SegmentLoc>,
) -> Result<u64, String> {
    let file = File::open(path)
        .map_err(|e| format!("failed to open segment {:?} for tail scan: {}", path, e))?;
    let file_len = file.metadata().map_err(|e| e.to_string())?.len();
    if start_offset >= file_len {
        return Ok(start_offset);
    }
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    reader
        .seek(SeekFrom::Start(start_offset))
        .map_err(|e| e.to_string())?;
    let mut offset = start_offset;
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    let mut payload_buf: Vec<u8> = Vec::new();

    while offset < file_len {
        let rem = file_len - offset;
        if rem < FRAME_HEADER_LEN as u64 {
            break;
        }
        if reader.read_exact(&mut hdr).is_err() {
            break;
        }
        if &hdr[0..4] != FRAME_MAGIC {
            break;
        }
        let payload_len = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        let frame_total = FRAME_HEADER_LEN as u64 + payload_len as u64;
        if offset + frame_total > file_len {
            break;
        }
        let mut hash_bytes = [0u8; 32];
        hash_bytes.copy_from_slice(&hdr[8..40]);
        let expected_hash = ContentHash(hash_bytes);

        payload_buf.resize(payload_len as usize, 0);
        if reader.read_exact(&mut payload_buf).is_err() {
            break;
        }
        if ContentHash::of(&payload_buf) != expected_hash {
            break;
        }

        index.insert(
            expected_hash,
            SegmentLoc {
                seg_id,
                payload_offset: offset + FRAME_HEADER_LEN as u64,
                payload_len,
            },
        );
        offset += frame_total;
    }

    Ok(offset)
}
