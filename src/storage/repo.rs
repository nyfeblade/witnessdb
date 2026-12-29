//! Content-Addressed Commit DAG, O(1) Branch References, LCA lookup, and Peer Delta Sync.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use crate::hash::ContentHash;
use crate::json::Json;
use crate::storage::cas::CasStore;
use crate::storage::lock::DbFileLock;
use crate::storage::prolly::{ProllyConfig, ProllyTree};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Commit {
    pub tree_root: ContentHash,
    pub parents: Vec<ContentHash>,
    pub author: String,
    pub role: String,
    pub message: String,
    pub timestamp_ms: u64,
    pub branch: String,
}

impl Commit {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("author", Json::str(&self.author)),
            ("branch", Json::str(&self.branch)),
            ("message", Json::str(&self.message)),
            (
                "parents",
                Json::Array(self.parents.iter().map(|h| Json::str(h.to_hex())).collect()),
            ),
            ("role", Json::str(&self.role)),
            ("timestamp_ms", Json::Int(self.timestamp_ms as i64)),
            ("tree_root", Json::str(self.tree_root.to_hex())),
        ])
    }

    pub fn from_json(j: &Json) -> Result<Self, String> {
        let tree_root = ContentHash::from_hex(
            j.get("tree_root")
                .and_then(|v| v.as_str())
                .ok_or("missing commit.tree_root")?,
        )?;
        let parents = j
            .get("parents")
            .and_then(|v| v.as_array())
            .ok_or("missing commit.parents")?
            .iter()
            .map(|p| ContentHash::from_hex(p.as_str().ok_or("non-string parent hash")?))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Commit {
            tree_root,
            parents,
            author: j
                .get("author")
                .and_then(|v| v.as_str())
                .unwrap_or("system")
                .to_string(),
            role: j
                .get("role")
                .and_then(|v| v.as_str())
                .unwrap_or("System")
                .to_string(),
            message: j
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            timestamp_ms: j
                .get("timestamp_ms")
                .and_then(|v| v.as_i64())
                .unwrap_or(0) as u64,
            branch: j
                .get("branch")
                .and_then(|v| v.as_str())
                .unwrap_or("main")
                .to_string(),
        })
    }
}

/// Current on-disk metadata schema version (`meta.json`).
/// Opening an older DB triggers an automatic pre-migration snapshot under `<db_dir>/migrations/`
/// before atomically upgrading `meta.json`.
pub const CURRENT_SCHEMA_VERSION: u32 = 3;

/// Portable content-addressed chunk bundle for local-first peer delta replication.
#[derive(Clone, Debug)]
pub struct DeltaBundle {
    pub branch: String,
    pub head_commit: ContentHash,
    pub prolly_config: ProllyConfig,
    pub objects: Vec<(ContentHash, Vec<u8>)>,
}

/// Re-entrant owned RAII write lock guard holding `<db_dir>/LOCK` (`LOCK_EX`).
pub struct RepoWriteGuard {
    _lock: Option<DbFileLock>,
    depth: Arc<AtomicUsize>,
}

impl Drop for RepoWriteGuard {
    fn drop(&mut self) {
        self.depth.fetch_sub(1, Ordering::SeqCst);
    }
}

pub struct Repo {
    root_dir: Option<PathBuf>,
    cas: CasStore,
    prolly_config: ProllyConfig,
    refs: BTreeMap<String, ContentHash>,
    /// Cached `tree_root` per branch head so hot `get()` calls avoid re-parsing Commit JSON!
    tree_roots: HashMap<String, Option<ContentHash>>,
    current_branch: String,
    write_lock_depth: Arc<AtomicUsize>,
}

impl Repo {
    pub fn in_memory() -> Result<Self, String> {
        Self::in_memory_with_config(ProllyConfig::default())
    }

    pub fn in_memory_with_config(prolly_config: ProllyConfig) -> Result<Self, String> {
        let cas = CasStore::in_memory();
        let mut repo = Self {
            root_dir: None,
            cas,
            prolly_config,
            refs: BTreeMap::new(),
            tree_roots: HashMap::new(),
            current_branch: "main".to_string(),
            write_lock_depth: Arc::new(AtomicUsize::new(0)),
        };
        let init = Commit {
            tree_root: ContentHash::ZERO,
            parents: Vec::new(),
            author: "system".to_string(),
            role: "System".to_string(),
            message: "init repository".to_string(),
            timestamp_ms: now_ms(),
            branch: "main".to_string(),
        };
        let h = repo.store_commit(&init)?;
        repo.refs.insert("main".to_string(), h);
        repo.tree_roots.insert("main".to_string(), None);
        Ok(repo)
    }

    pub fn open_disk(dir: impl AsRef<Path>) -> Result<Self, String> {
        Self::open_disk_inner(dir, None)
    }

    pub fn open_disk_with_config(
        dir: impl AsRef<Path>,
        cfg: ProllyConfig,
    ) -> Result<Self, String> {
        Self::open_disk_inner(dir, Some(cfg))
    }

    fn open_disk_inner(
        dir: impl AsRef<Path>,
        explicit_cfg: Option<ProllyConfig>,
    ) -> Result<Self, String> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(dir.join("refs/heads"))
            .map_err(|e| format!("failed to create refs/heads: {}", e))?;
        // Serialize cold initialization / recovery across concurrent processes opening the same DB!
        let _init_lock = DbFileLock::exclusive(&dir)?;
        let cas = CasStore::open_disk(&dir)?;

        // Load persisted ProllyConfig + explicit `schema_version` from `meta.json`.
        // If an existing DB has an older `schema_version`, create an automatic pre-migration
        // snapshot backup under `<db_dir>/migrations/` BEFORE upgrading `meta.json`!
        let meta_path = dir.join("meta.json");
        let prolly_config = if meta_path.exists() {
            let txt = fs::read_to_string(&meta_path)
                .map_err(|e| format!("failed to read meta.json: {}", e))?;
            let j = Json::parse(&txt)?;
            let stored_schema = j
                .get("schema_version")
                .or_else(|| j.get("format_version"))
                .and_then(|v| v.as_i64())
                .unwrap_or(2) as u32;
            if stored_schema > CURRENT_SCHEMA_VERSION {
                return Err(format!(
                    "database schema_version {} is newer than this witness binary (supports up to {}); please upgrade witness",
                    stored_schema, CURRENT_SCHEMA_VERSION
                ));
            }
            let cfg = if let Some(pc) = j.get("prolly_config") {
                ProllyConfig::from_json(pc)?
            } else {
                explicit_cfg.unwrap_or_default()
            };
            if stored_schema < CURRENT_SCHEMA_VERSION {
                create_pre_migration_snapshot(&dir, stored_schema, CURRENT_SCHEMA_VERSION)?;
                write_meta_atomic_with_migration(&meta_path, &cfg, Some(stored_schema))?;
            }
            cfg
        } else {
            let cfg = explicit_cfg.unwrap_or_else(ProllyConfig::with_random_seed);
            write_meta_atomic(&meta_path, &cfg)?;
            cfg
        };
        let mut refs = BTreeMap::new();
        read_refs_recursive(&dir.join("refs/heads"), "", true, &mut refs)?;
        let head_path = dir.join("HEAD");
        let current_branch = if head_path.exists() {
            fs::read_to_string(&head_path)
                .map_err(|e| e.to_string())?
                .trim()
                .to_string()
        } else {
            "main".to_string()
        };

        let mut repo = Self {
            root_dir: Some(dir.clone()),
            cas,
            prolly_config,
            refs,
            tree_roots: HashMap::new(),
            current_branch,
            write_lock_depth: Arc::new(AtomicUsize::new(0)),
        };

        // Pre-populate tree_roots cache for all existing branches on open.
        let existing_refs: Vec<(String, ContentHash)> =
            repo.refs.iter().map(|(k, v)| (k.clone(), *v)).collect();
        for (b, ch) in existing_refs {
            if let Ok(c) = repo.load_commit(&ch) {
                let r = if c.tree_root.is_zero() {
                    None
                } else {
                    Some(c.tree_root)
                };
                repo.tree_roots.insert(b, r);
            }
        }

        if !repo.refs.contains_key(&repo.current_branch) {
            let init = Commit {
                tree_root: ContentHash::ZERO,
                parents: Vec::new(),
                author: "system".to_string(),
                role: "System".to_string(),
                message: "init repository".to_string(),
                timestamp_ms: now_ms(),
                branch: repo.current_branch.clone(),
            };
            let h = repo.store_commit(&init)?;
            let branch = repo.current_branch.clone();
            repo.write_ref(&branch, h)?;
            repo.write_head(&branch)?;
        }

        Ok(repo)
    }

    pub fn cas(&self) -> &CasStore {
        &self.cas
    }

    pub fn root_dir(&self) -> Option<&Path> {
        self.root_dir.as_deref()
    }

    /// Acquire a cross-process exclusive file lock (`LOCK_EX`) on `<db_dir>/LOCK`.
    /// Returns `Ok(None)` for in-memory repositories.
    pub fn lock_exclusive(&self) -> Result<Option<DbFileLock>, String> {
        match &self.root_dir {
            Some(dir) => Ok(Some(DbFileLock::exclusive(dir)?)),
            None => Ok(None),
        }
    }

    /// Acquire a cross-process shared file lock (`LOCK_SH`) on `<db_dir>/LOCK`.
    /// Returns `Ok(None)` for in-memory repositories.
    pub fn lock_shared(&self) -> Result<Option<DbFileLock>, String> {
        match &self.root_dir {
            Some(dir) => Ok(Some(DbFileLock::shared(dir)?)),
            None => Ok(None),
        }
    }

    /// Re-entrant cross-process exclusive write lock + automatic CAS/ref refresh from disk.
    /// Guarantees two independent OS processes writing to the same `.witnessdb` directory
    /// serialize cleanly, reload fresh HEAD & CAS offsets, and lose zero writes.
    pub fn acquire_write_lock(&mut self) -> Result<RepoWriteGuard, String> {
        let prev = self.write_lock_depth.fetch_add(1, Ordering::SeqCst);
        if prev > 0 {
            return Ok(RepoWriteGuard {
                _lock: None,
                depth: self.write_lock_depth.clone(),
            });
        }
        let lock = match self.lock_exclusive() {
            Ok(l) => l,
            Err(e) => {
                self.write_lock_depth.fetch_sub(1, Ordering::SeqCst);
                return Err(e);
            }
        };
        if let Err(e) = self.refresh_from_disk() {
            self.write_lock_depth.fetch_sub(1, Ordering::SeqCst);
            return Err(e);
        }
        Ok(RepoWriteGuard {
            _lock: lock,
            depth: self.write_lock_depth.clone(),
        })
    }

    /// Re-entrant cross-process shared read lock + automatic CAS/ref refresh from disk.
    /// If this repo already holds an exclusive write lock, reuses it with zero deadlock.
    pub fn acquire_read_lock(&mut self) -> Result<Option<DbFileLock>, String> {
        if self.write_lock_depth.load(Ordering::SeqCst) > 0 {
            return Ok(None);
        }
        let lock = self.lock_shared()?;
        self.refresh_from_disk()?;
        Ok(lock)
    }

    /// Refresh CAS segments and branch refs from disk so this process observes all commits made
    /// by concurrent processes before reading or writing! Must be called while holding a lock.
    pub fn refresh_from_disk(&mut self) -> Result<(), String> {
        let Some(ref dir) = self.root_dir else {
            return Ok(());
        };
        self.cas.refresh_from_disk()?;
        let mut new_refs = BTreeMap::new();
        let refs_dir = dir.join("refs/heads");
        if refs_dir.exists() {
            read_refs_recursive(&refs_dir, "", false, &mut new_refs)?;
        }
        // Invalidate cached `tree_roots` for any branch whose HEAD advanced or disappeared.
        let mut changed_branches = Vec::new();
        for (b, h) in &new_refs {
            if self.refs.get(b) != Some(h) {
                changed_branches.push(b.clone());
            }
        }
        for b in self.refs.keys() {
            if !new_refs.contains_key(b) {
                changed_branches.push(b.clone());
            }
        }
        for b in &changed_branches {
            self.tree_roots.remove(b);
        }
        self.refs = new_refs;
        // Refresh cached tree_roots for changed branches immediately.
        for b in changed_branches {
            if let Some(&ch) = self.refs.get(&b) {
                if let Ok(c) = self.load_commit(&ch) {
                    let r = if c.tree_root.is_zero() {
                        None
                    } else {
                        Some(c.tree_root)
                    };
                    self.tree_roots.insert(b, r);
                }
            }
        }
        if !self.refs.contains_key(&self.current_branch) && self.refs.contains_key("main") {
            self.current_branch = "main".to_string();
        }
        Ok(())
    }

    pub fn prolly_config(&self) -> ProllyConfig {
        self.prolly_config
    }

    pub fn current_branch(&self) -> &str {
        &self.current_branch
    }

    pub fn list_branches(&self) -> Vec<(String, ContentHash)> {
        self.refs.iter().map(|(k, v)| (k.clone(), *v)).collect()
    }

    pub fn branch_head(&self, branch: &str) -> Result<ContentHash, String> {
        self.refs
            .get(branch)
            .copied()
            .ok_or_else(|| format!("branch '{}' does not exist", branch))
    }

    pub fn load_commit(&self, hash: &ContentHash) -> Result<Commit, String> {
        let bytes = self.cas.get(hash)?;
        let s = std::str::from_utf8(&bytes).map_err(|e| format!("invalid UTF-8 in commit: {}", e))?;
        let j = Json::parse(s)?;
        Commit::from_json(&j)
    }

    pub fn store_commit(&self, commit: &Commit) -> Result<ContentHash, String> {
        let bytes = commit.to_json().to_compact_string().into_bytes();
        self.cas.put(&bytes)
    }

    pub fn tree_for_branch(&self, branch: &str) -> Result<ProllyTree, String> {
        if let Some(&root_opt) = self.tree_roots.get(branch) {
            return Ok(ProllyTree::from_root_with_config(
                self.cas.clone(),
                root_opt,
                self.prolly_config,
            ));
        }
        let head = self.branch_head(branch)?;
        self.tree_for_commit(&head)
    }

    pub fn tree_for_commit(&self, commit_hash: &ContentHash) -> Result<ProllyTree, String> {
        let commit = self.load_commit(commit_hash)?;
        let root_opt = if commit.tree_root.is_zero() {
            None
        } else {
            Some(commit.tree_root)
        };
        Ok(ProllyTree::from_root_with_config(
            self.cas.clone(),
            root_opt,
            self.prolly_config,
        ))
    }

    /// O(1) copy-on-write branch fork: writes a single 64-byte commit pointer!
    pub fn fork_branch(&mut self, from_branch: &str, new_branch: &str) -> Result<ContentHash, String> {
        validate_branch_name(new_branch)?;
        if self.refs.contains_key(new_branch) {
            return Err(format!("branch '{}' already exists", new_branch));
        }
        let head = self.branch_head(from_branch)?;
        self.write_ref(new_branch, head)?;
        Ok(head)
    }

    pub fn checkout(&mut self, branch: &str) -> Result<(), String> {
        if !self.refs.contains_key(branch) {
            return Err(format!("branch '{}' does not exist", branch));
        }
        self.current_branch = branch.to_string();
        self.write_head(branch)
    }

    pub fn commit_on(
        &mut self,
        branch: &str,
        tree: &ProllyTree,
        extra_parents: Vec<ContentHash>,
        author: &str,
        role: &str,
        message: &str,
    ) -> Result<ContentHash, String> {
        let parent = self.branch_head(branch)?;
        let mut parents = vec![parent];
        for p in extra_parents {
            if !parents.contains(&p) {
                parents.push(p);
            }
        }
        let commit = Commit {
            tree_root: tree.root_hash(),
            parents,
            author: author.to_string(),
            role: role.to_string(),
            message: message.to_string(),
            timestamp_ms: now_ms(),
            branch: branch.to_string(),
        };
        let hash = self.store_commit(&commit)?;
        self.write_ref(branch, hash)?;
        Ok(hash)
    }

    pub fn log(&self, branch: &str, limit: usize) -> Result<Vec<(ContentHash, Commit)>, String> {
        let mut out = Vec::new();
        let mut cur = self.branch_head(branch)?;
        let mut visited = HashSet::new();
        while out.len() < limit && visited.insert(cur) {
            if !self.cas.has(&cur) {
                break;
            }
            let c = self.load_commit(&cur)?;
            let next = c.parents.first().copied();
            out.push((cur, c));
            match next {
                Some(p) => cur = p,
                None => break,
            }
        }
        Ok(out)
    }

    /// Find the Lowest Common Ancestor (LCA) of two commits in the DAG via dual BFS.
    /// Gracefully stops walking past any historical parent pruned by `gc_compact(false)`.
    pub fn find_lca(&self, a: ContentHash, b: ContentHash) -> Result<Option<ContentHash>, String> {
        if a == b {
            return Ok(Some(a));
        }
        let mut dist_a: HashMap<ContentHash, usize> = HashMap::new();
        let mut q = VecDeque::new();
        dist_a.insert(a, 0);
        q.push_back(a);
        while let Some(cur) = q.pop_front() {
            let d = dist_a[&cur];
            let Ok(commit) = self.load_commit(&cur) else {
                continue;
            };
            for p in commit.parents {
                if self.cas.has(&p) && !dist_a.contains_key(&p) {
                    dist_a.insert(p, d + 1);
                    q.push_back(p);
                }
            }
        }

        let mut visited_b = HashSet::new();
        let mut qb = VecDeque::new();
        visited_b.insert(b);
        qb.push_back((b, 0usize));
        let mut best: Option<(usize, ContentHash)> = None;
        while let Some((cur, db)) = qb.pop_front() {
            if let Some(&da) = dist_a.get(&cur) {
                let score = da + db;
                if best.map_or(true, |(bs, _)| score < bs) {
                    best = Some((score, cur));
                }
                continue;
            }
            let Ok(commit) = self.load_commit(&cur) else {
                continue;
            };
            for p in commit.parents {
                if self.cas.has(&p) && visited_b.insert(p) {
                    qb.push_back((p, db + 1));
                }
            }
        }
        Ok(best.map(|(_, h)| h))
    }

    /// Export only the CAS chunks and commits missing since `remote_head` (local-first delta sync).
    pub fn export_delta(
        &self,
        branch: &str,
        remote_head: Option<ContentHash>,
    ) -> Result<DeltaBundle, String> {
        let local_head = self.branch_head(branch)?;
        let local_commit = self.load_commit(&local_head)?;
        let remote_tree_root = match remote_head {
            Some(rh) if self.cas.has(&rh) => {
                let rc = self.load_commit(&rh)?;
                if rc.tree_root.is_zero() {
                    None
                } else {
                    Some(rc.tree_root)
                }
            }
            _ => None,
        };
        let tree = self.tree_for_commit(&local_head)?;
        let mut hashes = tree.collect_missing_hashes(remote_tree_root)?;

        // Also include missing commit objects and referenced raw artifact blobs.
        let mut seen: HashSet<ContentHash> = hashes.iter().copied().collect();
        let mut q = VecDeque::new();
        q.push_back(local_head);
        while let Some(ch) = q.pop_front() {
            if Some(ch) == remote_head || !seen.insert(ch) {
                continue;
            }
            hashes.push(ch);
            if let Ok(c) = self.load_commit(&ch) {
                for p in c.parents {
                    q.push_back(p);
                }
            }
        }

        // Include raw source artifact blobs referenced by `src/` keys.
        for (_, val) in tree.scan_prefix(b"src/")? {
            if let Ok(s) = std::str::from_utf8(&val) {
                if let Ok(j) = Json::parse(s) {
                    if let Some(bh) = j.get("content_hash").and_then(|v| v.as_str()) {
                        if let Ok(h) = ContentHash::from_hex(bh) {
                            if !h.is_zero() && self.cas.has(&h) && seen.insert(h) {
                                hashes.push(h);
                            }
                        }
                    }
                }
            }
        }

        let mut objects = Vec::with_capacity(hashes.len());
        for h in hashes {
            objects.push((h, self.cas.get(&h)?));
        }

        let _ = local_commit;
        Ok(DeltaBundle {
            branch: branch.to_string(),
            head_commit: local_head,
            prolly_config: self.prolly_config,
            objects,
        })
    }

    /// Import a content-addressed DeltaBundle from a peer and update the target branch pointer.
    pub fn import_delta(&mut self, bundle: &DeltaBundle) -> Result<usize, String> {
        let mut imported = 0usize;
        for (expected_hash, bytes) in &bundle.objects {
            let actual = self.cas.put(bytes)?;
            if actual != *expected_hash {
                return Err(format!(
                    "delta sync hash mismatch: expected {}, got {}",
                    expected_hash, actual
                ));
            }
            imported += 1;
        }
        if self.prolly_config != bundle.prolly_config {
            self.prolly_config = bundle.prolly_config;
            if let Some(ref root) = self.root_dir {
                write_meta_atomic(&root.join("meta.json"), &self.prolly_config)?;
            }
        }
        self.write_ref(&bundle.branch, bundle.head_commit)?;
        Ok(imported)
    }

    fn write_ref(&mut self, branch: &str, hash: ContentHash) -> Result<(), String> {
        validate_branch_name(branch)?;
        // Prevent Git-style ref/directory prefix collisions (e.g., `agent` vs `agent/task-1`).
        for existing in self.refs.keys() {
            if existing == branch {
                continue;
            }
            if branch.starts_with(&format!("{}/", existing))
                || existing.starts_with(&format!("{}/", branch))
            {
                return Err(format!(
                    "branch '{}' conflicts with existing branch prefix '{}'",
                    branch, existing
                ));
            }
        }
        if let Some(ref root) = self.root_dir {
            // Ordering invariant for SIGKILL crash-safety:
            // 1. Durably fsync all CAS objects (Prolly nodes + Commit object) FIRST.
            self.cas.sync()?;
            // 2. Write temp ref file inside parent dir and fsync it.
            let refs_dir = root.join("refs/heads");
            let path = refs_dir.join(branch);
            let parent_dir = path.parent().unwrap_or(&refs_dir);
            fs::create_dir_all(parent_dir)
                .map_err(|e| format!("failed to create ref parent dir for {}: {}", branch, e))?;
            let leaf = path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| format!("invalid branch leaf '{}'", branch))?;
            let tmp = parent_dir.join(format!("{}.tmp.{}", leaf, std::process::id()));
            {
                use std::io::Write;
                let mut f = fs::File::create(&tmp)
                    .map_err(|e| format!("failed to create temp ref {}: {}", branch, e))?;
                f.write_all(format!("{}\n", hash.to_hex()).as_bytes())
                    .map_err(|e| format!("failed to write temp ref {}: {}", branch, e))?;
                f.sync_all()
                    .map_err(|e| format!("failed to fsync temp ref {}: {}", branch, e))?;
            }
            // 3. Atomic POSIX rename into refs/heads/<branch>.
            fs::rename(&tmp, &path)
                .map_err(|e| format!("failed to rename ref {}: {}", branch, e))?;
            // 4. Sync parent directory so rename is durable.
            if let Ok(dir_f) = fs::File::open(parent_dir) {
                let _ = dir_f.sync_all();
            }
        }
        self.refs.insert(branch.to_string(), hash);
        if let Ok(c) = self.load_commit(&hash) {
            let r = if c.tree_root.is_zero() {
                None
            } else {
                Some(c.tree_root)
            };
            self.tree_roots.insert(branch.to_string(), r);
        }
        Ok(())
    }

    fn write_head(&self, branch: &str) -> Result<(), String> {
        if let Some(ref root) = self.root_dir {
            fs::write(root.join("HEAD"), format!("{}\n", branch))
                .map_err(|e| format!("failed to write HEAD: {}", e))?;
        }
        Ok(())
    }
}

fn write_meta_atomic(meta_path: &Path, cfg: &ProllyConfig) -> Result<(), String> {
    write_meta_atomic_with_migration(meta_path, cfg, None)
}

fn write_meta_atomic_with_migration(
    meta_path: &Path,
    cfg: &ProllyConfig,
    migrated_from: Option<u32>,
) -> Result<(), String> {
    use std::io::Write;
    let mut fields = vec![
        ("engine", Json::str("WitnessDB")),
        ("format_version", Json::Int(2)),
        ("prolly_config", cfg.to_json()),
        ("schema_version", Json::Int(CURRENT_SCHEMA_VERSION as i64)),
    ];
    if let Some(old_v) = migrated_from {
        fields.push(("migrated_from", Json::Int(old_v as i64)));
        fields.push(("migrated_at_ms", Json::Int(now_ms() as i64)));
    }
    let meta = Json::obj(fields);
    let tmp = meta_path.with_extension(format!("json.tmp.{}", std::process::id()));
    {
        let mut f = fs::File::create(&tmp).map_err(|e| format!("create meta tmp: {}", e))?;
        f.write_all(meta.to_pretty_string().as_bytes())
            .map_err(|e| format!("write meta tmp: {}", e))?;
        f.sync_all().map_err(|e| format!("fsync meta tmp: {}", e))?;
    }
    fs::rename(&tmp, meta_path).map_err(|e| format!("rename meta.json: {}", e))?;
    if let Some(parent) = meta_path.parent() {
        if let Ok(df) = fs::File::open(parent) {
            let _ = df.sync_all();
        }
    }
    Ok(())
}

/// Automatically copy `meta.json`, `HEAD`, `refs/`, `objects/`, and `wal/` into a crash-safe
/// pre-migration snapshot directory before upgrading an older DB schema version!
fn create_pre_migration_snapshot(
    db_dir: &Path,
    from_ver: u32,
    to_ver: u32,
) -> Result<PathBuf, String> {
    use std::io::Write;
    let snap_dir = db_dir
        .join("migrations")
        .join(format!("pre-v{}-to-v{}-{}", from_ver, to_ver, now_ms()));
    fs::create_dir_all(&snap_dir)
        .map_err(|e| format!("create pre-migration snapshot dir {:?}: {}", snap_dir, e))?;

    for file_name in ["meta.json", "HEAD"] {
        let src = db_dir.join(file_name);
        if src.is_file() {
            fs::copy(&src, snap_dir.join(file_name))
                .map_err(|e| format!("snapshot copy {}: {}", file_name, e))?;
        }
    }
    for sub_dir in ["refs", "objects", "wal"] {
        let src = db_dir.join(sub_dir);
        if src.is_dir() {
            copy_dir_recursive(&src, &snap_dir.join(sub_dir))?;
        }
    }
    let marker = snap_dir.join("SNAPSHOT_OK");
    let mut f = fs::File::create(&marker).map_err(|e| format!("write SNAPSHOT_OK: {}", e))?;
    writeln!(f, "pre-migration snapshot v{} -> v{}", from_ver, to_ver)
        .map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
    Ok(snap_dir)
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("mkdir {:?}: {}", dst, e))?;
    for entry in fs::read_dir(src).map_err(|e| format!("readdir {:?}: {}", src, e))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let sp = entry.path();
        let dp = dst.join(entry.file_name());
        if sp.is_dir() {
            copy_dir_recursive(&sp, &dp)?;
        } else if sp.is_file() {
            fs::copy(&sp, &dp).map_err(|e| format!("copy {:?} -> {:?}: {}", sp, dp, e))?;
        }
    }
    Ok(())
}

fn read_refs_recursive(
    dir: &Path,
    prefix: &str,
    cleanup_tmp: bool,
    out: &mut BTreeMap<String, ContentHash>,
) -> Result<(), String> {
    for entry in fs::read_dir(dir).map_err(|e| format!("failed to list {:?}: {}", dir, e))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if path.is_dir() {
            let sub = if prefix.is_empty() {
                name.to_string()
            } else {
                format!("{}/{}", prefix, name)
            };
            read_refs_recursive(&path, &sub, cleanup_tmp, out)?;
        } else if path.is_file() {
            // Skip (and optionally clean up on cold open) stray temp refs left by a mid-write SIGKILL.
            if name.contains(".tmp.") {
                if cleanup_tmp {
                    let _ = fs::remove_file(&path);
                }
                continue;
            }
            let full_branch = if prefix.is_empty() {
                name.to_string()
            } else {
                format!("{}/{}", prefix, name)
            };
            let hex = fs::read_to_string(&path).map_err(|e| e.to_string())?;
            let hash = ContentHash::from_hex(hex.trim())?;
            out.insert(full_branch, hash);
        }
    }
    Ok(())
}

fn validate_branch_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.starts_with('/')
        || name.ends_with('/')
        || name.contains("//")
        || name.contains("..")
        || name.contains(".tmp.")
    {
        return Err(format!("invalid branch name '{}'", name));
    }
    for seg in name.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg.starts_with('.')
            || !seg
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(format!("invalid branch name '{}'", name));
        }
    }
    Ok(())
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
