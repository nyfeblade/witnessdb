# WitnessDB

**WitnessDB — Persistent memory for AI agents that knows when it's wrong.**

When a policy doc, code file, watched directory, test run, or upstream assumption changes, WitnessDB doesn't silently serve stale facts—it tracks every claim across four orthogonal axes (`evidence`, `freshness`, `agreement`, `lifecycle`) and five explicit evidence types (`direct`, `derived`, `structural`, `empirical`, `declared`), excludes stale claims from trusted recall with explainable token-budget receipts, and ripples staleness through downstream conclusions automatically.

### The "All → Enterprise" Causal Ripple & Token-Budgeted Recall

```sql
-- 1. Ground a belief chain in a policy document (captures quote + SHA-256 governing clause hash)
REGISTER SOURCE 'adr:refund-v1' BODY 'All customers are eligible for a refund within 30 days.';
PROPOSE policy.refund_scope = 'all_customers' SOURCE 'adr:refund-v1' QUOTE 'eligible for a refund within 30 days' LANE 1 EVIDENCE_TYPE 'direct'; -- A-0001
PROPOSE customer_x.qualifies_30d_refund = true DERIVED_FROM 'A-0001' LANE 0 EVIDENCE_TYPE 'derived';                                             -- A-0002

-- 2. Reality changes: the quote substring still matches, but the governing qualifier flipped!
SUPERSEDE SOURCE 'adr:refund-v1' WITH 'adr:refund-v2' BODY 'Enterprise customers are eligible for a refund within 30 days.';
-- => A-0001: evidence=verified, freshness=stale ("All" -> "Enterprise") | A-0002: freshness=stale@hop1

-- 3. Any agent recalls strictly within budget and gets an explainable receipt excluding stale truth
RECALL 'refund policy' FIT 1200 TOKENS;
-- => RECEIPT .../1200 tok | pinned=... verified=... historical=... disputes=... session=... | omitted=... | stale_excluded=2 [A-0001,A-0002]

-- 4. Evaluate ONLY the minimal diff and record the semantic verdict + explanation
RESOLVE RECHECK A-0001 AS refuted REASON 'Policy narrowed from All to Enterprise; Customer X is on Free tier.';
```

### Memory-State Engine (P0 / P1 / P2)

- **4-Axis Orthogonal Epistemic State:** `evidence` (`inferred | verified | declared`) × `freshness` (`current | stale | expired`) × `agreement` (`uncontested | disputed | resolved`) × `lifecycle` (`active | superseded | archived`) — so a claim can be simultaneously `verified`, `stale`, `disputed`, and `active`.
- **5 Evidence Types with Distinct Invalidation Rules:** `direct` (clause hash), `derived` (parent cascade), `structural` (watched file/dir globs via read-only `witness sync-git`), `empirical` (test/run + watched code paths / TTL), and `declared` (human invariant immune to automated drift).
- **Read-Only Git-Branch & Context Tagging:** Optional `git_branch` and `env` tags classify differences into `contradiction`, `branch_diff`, `historical_diff`, or `env_diff` so `feature/auth` vs. `main` never raises fake disputes.
- **Explainable `RECALL ... FIT <N> TOKENS` Receipts:** Sub-millisecond deterministic 5-bucket packing (`pinned`, `verified`, `historical`, `disputes`, `session`) across composable scope mounts (`global -> project -> subproject -> agent -> session`, `R` / `RW`) with per-bucket token accounting, omitted counts, stale exclusions, and selection reasons.
- **Roadmap:** **P0** local MCP + composable mounts + 4-axis claims/evidence types + `RECALL` receipts + read-only `witness sync-git` → **P1** upward promotion (`session -> project`), Memory Explorer UI, lifecycle hooks → **P2** **HTTPS-only** `DeltaBundle` sync (zero SSH anywhere).

See [ARCHITECTURE.md](./ARCHITECTURE.md) for the full systems specification.

---

## Three Strategic Pillars

1. **"Git for Truth" (Agent Memory Layer):**
   - **Hierarchical Slash Branches & 100% Atomic Full-Keyspace 3-Way Merges (`src/storage/repo.rs`, `src/relational/engine.rs`, `src/engine/merge.rs`):** Supports `/` branch names (`agent/hotl-run-1`, `team/eval-7`) with Git-style prefix-collision guards. `MERGE BRANCH` merges **both** relational rows/schemas/indexes/vectors/DBSP views (`rel/*`) **and** epistemic assertions/sources/causal edges/BM25 postings (`a/*`, `src/*`, `idx/*`, `tok/*`, `meta/seq`) atomically in a single Prolly Tree commit.
   - **Lane 2 Governed Proposals, Cross-Process Locking & Multi-Agent Write Coalescing (`src/storage/lock.rs`, `src/unified.rs`, `src/relational/concurrent.rs`, `src/mcp.rs`):** Agents safely branch memory, propose facts in Lane 2 (`PROPOSE ... LANE 2`), and await Reviewer acceptance (`SHOW PROPOSALS`, `ACCEPT PROPOSAL`, `REJECT PROPOSAL`). Independent OS processes opening the same `.witness` / `.witnessdb` directory (concurrent stdio `witness mcp` sessions, `witness sync-git` Git hooks, and CLI commands) coordinate cleanly via POSIX `flock(2)` on `<db_dir>/LOCK` + incremental CAS tail/ref reload-on-access so zero facts are lost. `witness mcp` enforces server-side `--role` / `WITNESS_ROLE` pinning (defaulting to least-privilege `Contributor`, rejecting self-declared `"role": "Owner"`). Under heavy in-process agent fleets (10–16+ writers), `GroupCommitHandle` (`spawn_group_commit_writer`) coalesces concurrent writes into single atomic WAL batches with jittered `commit_with_retry`.
2. **Live Self-Consistent World Model (`src/engine/world.rs`, `src/git_sync.rs`):**
   - **Clause-Level Context Hashing & Causal Ripple (`SUPERSEDE SOURCE`, `RESOLVE RECHECK`):** Reverse source index (`idx/src/*`) locates every active assertion citing an updated source. Exact governing clause unchanged → `still_backed` (re-anchored for multi-commit chains). Quote substring intact but governing sentence/qualifier changed → `needs_recheck` with minimal `old_clause` vs `new_clause` diff + transitive `cascaded_stale` across `idx/dep/*` with hop depth. Quote removed → `directly_invalidated` / `premise_tainted`. External agents or humans resolve only the minimal diff via `RESOLVE RECHECK <id> AS still_backed|refuted|disputed REASON "..."`.
   - **Read-Only Git Staleness Listener (`witness sync-git`):** Listens to Git without managing Git (never wraps `git commit`, never duplicates code history in WitnessDB, keeps `.witness/` gitignored). Diffs changed files via read-only `git diff-tree` / `git show`, matches tracked `repo:<path>@<commit>` sources in WitnessDB, and fires `SUPERSEDE SOURCE` automatically.
   - **Live World Health (`WORLD HEALTH` / `world_health`):** Reports active beliefs, pending proposals, disputed conflicts, pending `needs_recheck` diffs, premise-tainted beliefs, stale recheck-due beliefs, and open knowledge gaps.
3. **Auditable AI System of Record (`src/crypto.rs`, `src/engine/audit.rs`, `src/enterprise.rs`, `src/backup.rs`, `sdks/`):**
   - **Cryptographic Forensic Audit Certificates (`AUDIT BELIEF ... AS OF COMMIT ... AT VALID ...`):** Answers *"what did the AI believe on Tuesday, and which exact quote backed it?"* with live byte-level CAS quote re-verification and a tamper-evident SHA-256 `certificate_hash` (`verify_seal()`).
   - **GDPR Right-to-be-Forgotten Crypto-Shredding (`REGISTER SOURCE ... ENCRYPT SUBJECT`, `SHRED SUBJECT`):** Per-subject envelope encryption (`WDB_ENV1:...`) backed by un-Merkle'd `keystore.json` (excluded from backups by default; omitted from BM25 postings). Shredding destroys a subject's 256-bit DEK in `O(1)` across all historical snapshots while preserving 100% of historical Merkle Commit hashes. *(Note: `WDB_ENV1` is a proof-of-architecture; regulated production deployments handling live PII should replace the cipher/keystore backend with an audited AEAD such as AES-256-GCM or ChaCha20-Poly1305 plus an external KMS/HSM.)*
   - **Enterprise IAM, Audit Log, Metrics, PITR Backups & Portable `.wdb`:** Default-deny `ClaimMapper` (`role`, `teams`, `private`, `secret` over Postgres startup options), structured `audit.jsonl`, lock-free `EngineMetrics` (`SHOW METRICS`), incremental S3-layout PITR mirrors (`witness backup` / `restore`), and single-file SHA-256-sealed `.wdb` archives (`witness export-wdb` / `import-wdb`).
   - **Client SDKs:** Pure stdlib Python ([sdks/python/witnessdb.py](./sdks/python/witnessdb.py)) and Node/TypeScript ([sdks/typescript/witnessdb.ts](./sdks/typescript/witnessdb.ts)) clients over `witness serve --pg`.

---

## Core Architecture & Engineering Traits

- **Zero-Dependency Pure Rust Engine:** Compiles offline with `std` only—no external Rust crates, no native C bindings, single static binary covering storage, SQL, PgWire, MCP, vectors, BM25, and epistemic resolution.

- **PostgreSQL v3.0 Wire Protocol TCP Server & Full SQL Engine (`src/pgwire.rs`, `src/sql/`):**
  - Speaks real PostgreSQL Frontend/Backend Protocol v3.0 (`SSLRequest`, `StartupMessage`, Simple `'Q'` and Extended `'P'/'B'/'D'/'E'/'C'/'S'` with `$1..$N` parameter binding, SQLSTATE error codes `40001`/`23514`/`42601`/`25P02`, per-connection `SessionState`).
  - Standard relational SQL (`CREATE TABLE/INDEX`, `INSERT`, `UPDATE`, `DELETE`, `SELECT`, Hash `JOIN`, `GROUP BY`, `ORDER BY`, `LIMIT`, `EXPLAIN`, `BEGIN/COMMIT/ROLLBACK`) **plus additive WitnessDB extensions:**
    - `CREATE/USE/MERGE/DIFF/SHOW BRANCH` — `O(1)` copy-on-write branches & per-column algebraic 3-way merges (`MERGE SUM`, `MERGE MATERIALIZE_DISPUTE`, `MERGE STRICT_ABORT`, `MERGE LATEST_WINS`)
    - `SELECT ... AS OF COMMIT '<hash>' [AT VALID <ts>]` — zero-mutation cryptographic time-travel & bi-temporal queries
    - `ALTER TABLE ... EVOLVE (RENAME|ADD|DROP|WIDEN|SPLIT ...)` + `SET schema_version.<table> = N` — `O(1)` zero-rewrite bidirectional schema lenses live across concurrent sessions
    - `CREATE INCREMENTAL VIEW ...` & `CREATE INVARIANT ... CHECK SUM >= N` — persistent DBSP standing views (`O(1)` reads) and `O(|delta|)` commit-time invariants surviving restarts
    - `WORLD OPEN` + `UNKNOWN`, `REFUTED`, `PROVISIONAL(x)`, `DISPUTED(a, b)` + `IS DISPUTED / IS UNKNOWN` — first-class epistemic cell states
    - `ORDER BY emb <-> [1.0, 0.0, ...] LIMIT k` — transactional vector top-k search inside the same Merkle snapshot
    - `CHECKPOINT` and `VACUUM GC` — explicit Prolly materialization and online mark-and-sweep segment compaction
- **Hybrid WAL + Memtable → Amortized Prolly Tree + Sealed `.idx` Footers + Reachability GC (`src/storage/`):**
  - Self-verifying binary WAL (`WWAL`, SHA-256 per frame, torn-tail truncation recovery) + per-branch sorted Memtable overlay for fast random OLTP writes (`~131k–167k random writes/s` on disk).
  - Strictly history-independent rolling-hash **Prolly Tree** using keyed SipHash-2-4 boundaries (128-bit per-DB OS-entropy seed in `meta.json` — note: `hash_seed` is part of repository identity, so cross-repo root equality requires a shared `ProllyConfig` or `DeltaBundle` sync) plus zero-lookahead hard node caps (`max_leaf_entries = 512`, `max_leaf_bytes = 64 KiB`, `max_internal_entries = 256`), backed by 128 MiB crash-safe segment packfiles (`seg-*.pack`) with SHA-256-verified `.idx` sidecar footers (`27.4 ms` cold reopen on 10,000,000 keys), bounded 64 MiB read cache, zero-allocation raw-slice `get()`, `O(1)` branch forks, `O(changed)` Merkle diffs (`99.89%` subtree skip on 10M keys), peer delta sync, and LCA-preserving online mark-and-sweep segment GC (`93.3%` reclamation on 15× overwrite churn).
- **Compact Binary Typed Relations & Zero-Cost Epistemic Cells (`src/relational/codec.rs`):**
  - Zero JSON on the hot path (`i64`, `f64`, `bool`, `text`, `bytes`, `timestamp`, `vec<f32>`), per-table `Closed` vs `Open` world modes, native bi-temporal `[valid_from, valid_to)` and confidentiality lattice labels (`flags = 0x00` = 1-byte overhead when unused).
- **O(1) Bidirectional Versioned Schema Lenses (`src/relational/schema.rs`):**
  - `RenameColumn`, `AddColumn`, `DropColumn`, `WidenIntToFloat`, `SplitColumn`, `JoinColumns` (`v1 ↔ v2 ↔ v3 ↔ v4`). Instant `O(1)` schema evolution with zero rows rewritten; legacy and modern clients read & write the exact same live rows concurrently.
- **Persistent DBSP / Z-Set Incremental Dataflow & Commit Invariants (`src/relational/ivm.rs`):**
  - Standing `IncrementalEquiJoin` (`Δ(L ⋈ R) = ΔL ⋈ R + L ⋈ ΔR + ΔL ⋈ ΔR` with confidentiality lattice join), `IncrementalGroupByAgg` (COUNT/SUM/MIN/MAX/AVG + Provenance Semiring disputed intervals + ref-counted confidentiality), and `O(|delta|)` commit-time cross-row invariants persisted across disk reopens.
- **Unified Transactional Indexes, Adaptive Auto-Indexing & Vectors (`src/relational/index.rs`):**
  - Order-preserving binary secondary range indexes (`<`, `<=`, `>`, `>=`, `BETWEEN`), workload-driven **Adaptive Auto-Indexer**, and transactional `Vec<f32>` cosine similarity search inside the exact same Merkle snapshot.
- **Unified v1/v3 Harness Seam, Canonical `SourceRef`s & Bounded Graph Walk (`src/unified.rs`, `src/engine/graph.rs`, `src/model/source_ref.rs`):**
  - `WitnessHarness` exposes SQL, vectors, branching, transactional BM25 search, 5-stage Proof Witnesses, and causal/conflict/supersession edges (`idx/dep/*`, `idx/conf/*`, `idx/repl_by/*`) over **one shared `TieredStore` / Prolly Tree** (also exposed directly in SQL via `SEARCH BM25 '...'`, `WITNESS entity.attr`, and `GRAPH WALK '<id>' MAX_HOPS 2 MAX_NODES 20`).
  - Locked canonical `SourceRef` ID convention (`repo:<path>@<commit>`, `adr:<id>`, `run:<id>`, `eval:<id>`) with immutable content-hash binding so every `ProofBundle` / Proof Witness resolves back to exact file commits, ADRs, runs, or evals.
  - Deterministic bounded BFS `walk_graph(start_ids, GraphWalkOptions { max_hops, max_nodes, allowed_edges, clearance, .. })` for 1–2 hop context packing with clearance enforcement.
- **Multi-Thread MVCC/OCC Transactions & Epistemic KB Kernel (`src/relational/concurrent.rs`, `src/engine/`, `src/query/`, `src/mcp.rs`):**
  - Shared `ConcurrentRelationalDB` (`RwLock` + per-session `SessionState` + serializable OCC read/write-set validation), plus the v1 6-valued open-world epistemic kernel, WQL REPL, and 10-tool stdio MCP server (`witness mcp`).

---

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option.

---

## Quickstart & Benchmarks

```bash
# Build release binary (zero external crates, compiles offline)
cargo build --release

# Run all 58 unit, integration, pgwire TCP, unified harness, clause-recheck, real Git sync/hooks,
# multi-process MCP flock/role-pinning, CanonBench, Prolly & DBSP fuzz, SIGKILL crash, 40-seed DST, and OCC tests
cargo test --release

# Read-only Git staleness sync: auto-fires SUPERSEDE SOURCE on changed tracked `repo:<path>@<commit>` files
cargo run --release -- --db ./.witness sync-git --repo . --from HEAD~1 --to HEAD
cargo run --release -- --db ./.witness install-git-hook --repo .   # opt-in non-blocking post-commit & post-merge hooks
cargo run --release -- uninstall-git-hook --repo .                  # cleanly removes hook blocks

# Launch the PostgreSQL v3.0 wire protocol TCP server (connect with psql, Python/TS SDK, or any Postgres driver)
cargo run --release -- --db ./my.witnessdb serve --pg 127.0.0.1:5432

# Incremental S3-layout PITR backup / verified restore, and single-file SHA-256-sealed .wdb portability
cargo run --release -- --db ./my.witnessdb backup ./backup-mirror
cargo run --release -- restore ./backup-mirror ./restored.witnessdb
cargo run --release -- --db ./my.witnessdb export-wdb ./snapshot.wdb
cargo run --release -- import-wdb ./snapshot.wdb ./imported.witnessdb

# Run one-shot SQL or start the interactive SQL REPL
cargo run --release -- --db ./my.witnessdb sql "SELECT version();"
cargo run --release -- --db ./my.witnessdb sql-repl

# Run the v2 general-purpose benchmark (WAL OLTP, DBSP IVM, Schema Lenses, Auto-Index, Vector, Segment GC)
cargo run --release -- bench-v2

# Run the real 10,000,000-key (10M) on-disk scale benchmark (stream build + fsync + 27.4ms .idx reopen + Merkle diff)
cargo run --release -- bench-10m

# Benchmark worst-case forced-split ripple write amplification on boundary-free runs (known vs. random seed)
cargo run --release -- bench-ripple

# Benchmark linear cosine top-10 vector search at 10k-50k embeddings (64, 384, and 1536 dims)
cargo run --release -- bench-vec

# Run the interactive epistemic feature demo, v1 benchmarks, WQL REPL, or stdio MCP server
cargo run --release -- demo
cargo run --release -- bench
cargo run --release -- --db ./my.witnessdb repl
cargo run --release -- --db ./my.witnessdb --role contributor mcp   # default least-privilege agent role (use --role reviewer/owner to promote)
```

## Opt-In Read-Only Git `post-commit` Hook

WitnessDB listens to Git strictly read-only—never wrap `git commit`, never copy code history into WitnessDB, and keep `.witness/` in `.gitignore`. Drop this into `.git/hooks/post-commit` (or run `witness install-git-hook`):

```sh
#!/bin/sh
# Silent unless a tracked repo:<path>@<commit> belief went stale; never blocks git commit
witness --db .witness sync-git --repo . --from HEAD~1 --to HEAD --quiet || true
```

## Example Python SDK Session (`sdks/python/witnessdb.py`)

```python
from witnessdb import SourceRef, WitnessClient

with WitnessClient(host="127.0.0.1", port=5432, user="alice", role="reviewer", teams=["eng"]) as db:
    db.branch_fork("agent/hotl-run-1", from_branch="main")
    db.branch_use("agent/hotl-run-1")
    src = SourceRef.adr("refund-policy-v1")
    db.register_source(src, body="Customers receive a 30-day full refund.")
    prop = db.propose("policy", "refund_days", 30, source_ref=src, quote="30-day full refund", lane=2)
    db.branch_use("main")
    db.branch_merge("agent/hotl-run-1", into="main")
    db.accept_proposal(prop.dicts()[0]["assertion_id"])

    # Live causal ripple when source changes + Forensic Audit Certificate
    db.supersede_source(src, SourceRef.adr("refund-policy-v2"), body="Customers receive a 14-day refund.")
    print(db.world_health())
    print(db.audit_belief("policy", "refund_days"))
```

## Example WQL Session

```sql
-- Lane 0 operational commit (microseconds)
ASSERT deal_beta.arr = 100000 LANE 0

-- Register raw source document into CAS + transactional BM25 index
SOURCE "Docs" URL "https://docs.example.com" TYPE official_doc BODY "lamp.on_time = 09:00."

-- Lazy progressive crystallization (memoized by content hash)
CRYSTALLIZE "lamp" BUDGET 5 STAGE

-- Counterfactual "what-if" query without mutating canonical state
GET lamp.on_time WITH PROPOSAL A-0002

-- Uncertainty-preserving aggregation
AGG SUM(arr)

-- O(1) agent sandbox branch, diff, and conflict-tolerant 3-way merge
BRANCH FORK experiment FROM main
BRANCH CHECKOUT experiment
ASSERT svc.limit = 1000 LANE 0
BRANCH CHECKOUT main
DIFF main experiment
MERGE experiment INTO main
```
