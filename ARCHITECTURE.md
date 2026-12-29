# WitnessDB Architecture

**WitnessDB — Persistent memory for AI agents that knows when it's wrong.**

WitnessDB is **one cohesive, opinionated, zero-dependency Rust engine** with **only two optional plug-in seams**—never a bag of disconnected toolboxes.

---

## 0. Cohesive Product Boundary & The Only Two Plug-In Seams

### Built In Out of the Box (`src/memory/`, `src/engine/`, `src/git_sync.rs`, `src/mcp.rs`, `src/sql/`)
- **4-Axis Epistemic Claims (`src/model/types.rs`, `src/model/record.rs`):** Orthogonal `evidence` (`inferred | verified | declared`), `freshness` (`current | stale | expired`), `agreement` (`uncontested | disputed | resolved`), and `lifecycle` (`active | superseded | archived`).
- **5 Explicit `EvidenceType` Invalidation Rules (`src/engine/world.rs`, `src/git_sync.rs`, `src/memory/glob.rs`):**
  - `direct`: SHA-256 governing clause hash (`ClauseAnchor`); flips `stale` + `needs_recheck` with minimal word diff on source change.
  - `derived`: reverse lineage (`idx/dep/*`); cascades `stale` when any parent degrades.
  - `structural`: pure-Rust `*`/`**`/`?` file/directory globs (`idx/watch_glob/*`); flagged `stale` on matching read-only `witness sync-git` diffs.
  - `empirical`: `run:`/`eval:` reference + watched code globs + optional TTL expiry.
  - `declared`: human invariant immune to automated Git/source/TTL drift.
- **Read-Only Git Listener & 4-Way Conflict Classification:** `witness sync-git` reads `git diff-tree` / `git show` without ever wrapping `git commit` or duplicating repo history. Optional `git_branch` and `env` metadata drive `classify_conflict` (`contradiction` vs. `branch_diff`, `historical_diff`, `env_diff`).
- **Composable Scope Mounts & Ephemeral Session Leases (`src/memory/mounts.rs`, `src/memory/promote.rs`):** Priority stack `global -> project -> subproject -> agent -> session` with explicit `R`/`RW` enforcement. Ephemeral Swarm workers are NOT a separate subsystem—they are simply `ScopeKind::Session` mounts with a `lease_ttl_ms` TTL lease (`mount_session_lease`) and a single batch exit commit (`commit_session_exit` / MCP `commit_session` / CLI `witness session-commit`).
- **Explainable `RECALL ... FIT <N> TOKENS` (`src/memory/recall.rs`):** Sub-millisecond 5-bucket packing (`pinned`, `verified`, `historical`, `disputes`, `session`) strictly within `token_budget`, emitting a `RecallReceipt` with per-bucket token accounting, omitted counts, concrete `stale_excluded` reasons, and `selection_reasons`.
- **Local MCP Server & Portable Setup (`src/mcp.rs`, `src/memory/harness_setup.rs`):** Cross-process `flock(2)`-serialized stdio MCP with server-side `--role` pinning + `witness setup` emitting copy-ready MCP JSON, portable `SKILL.md`, and an optional T3 Code `runOnWorktreeCreate` snippet (zero core coupling).

### The Only Two Plug-In Seams (`src/memory/seams.rs`)
1. **Embeddings / Vector Slot (`Embedder` trait):** Optional pluggable embedder (`Option<Arc<dyn Embedder>>`, default `None`) so no ML model or native runtime is ever forced into the Rust binary. When attached, `recall_snapshots_with_embedder` blends cosine similarity into candidate ranking while preserving strict `FIT <N> TOKENS` and 4-axis stale exclusion.
2. **Sync Transport (`SyncTransport` trait, P2):** Optional **HTTPS-only** content-addressed `DeltaBundle` sync (`SyncEndpointKind::TailscaleServe`, `S3CompatibleHttps`, `StatelessHttpsRelay`). `SyncEndpoint::parse` strictly forbids SSH (`ssh://`, `git@`, `scp://`, `sftp://`) and plain `http://`. Local-only users leave it unattached and pay zero complexity cost.

### Hard Gate Before P2 Sync
The 8-step multi-agent workflow (`tests/v5_acceptance_multi_agent.rs` and `scripts/demo_8_step_gate.sh` — Claude saves 40 claims → close → Codex recalls in 1,200 tokens → code changes → ripple flags → 3rd agent gets updated state + explanation) is the required gate before implementing P2 HTTPS transport adapters.

---

## 1. Unified Storage & Epistemic Kernel Primitives

Everything in WitnessDB reduces to three orthogonal building blocks:

### Primitive A: Content-Addressed Prolly-Tree Storage (`src/storage/`)
- Every persisted object lives in a content-addressed store (`CAS`, keyed by SHA-256).
- All state for a branch—primary assertions, secondary indexes, symmetric conflict edges, causal dependency graphs, transactional BM25 full-text postings, memoized crystallizations, and gap queues—lives inside **one unified Rolling-Hash Merkle Search Tree (Prolly Tree)**.
- **Properties & Explicit Trade-Offs:**
  - **History independence (scoped to `ProllyConfig`):** Within a repository—and across any replicas sharing the same `ProllyConfig` (`hash_seed`, masks, and node caps)—identical logical state produces the exact same 32-byte Merkle root hash regardless of insertion/deletion order.
  - **Per-DB seed as repository identity:** Fresh on-disk databases generate a random 128-bit OS-entropy SipHash-2-4 `hash_seed` persisted in `meta.json` to defeat adversarial key-crafting DoS. Consequently, **the `hash_seed` (and `ProllyConfig`) is part of a repository's canonical identity**: two independently initialized DBs containing identical logical data will NOT share a root hash or CAS chunks unless initialized with a shared `ProllyConfig` (`Repo::open_disk_with_config`) or synced from a common origin via `DeltaBundle` (which propagates `prolly_config`).
  - **Bounded nodes & forced-split ripple cost:** Zero-lookahead post-push caps (`max_leaf_entries = 512`, `max_leaf_bytes = 64 KiB`, `max_internal_entries = 256`) strictly bound node size even under boundary-free key runs while keeping strict history independence. Trade-off: an edit inside a boundary-free run shifts every subsequent forced-cap leaf until the next natural boundary (`O(L / max_leaf_entries)` rewrites). Under an unknown random seed, natural runs rarely exceed 512 keys (`P = (127/128)^512 ≈ 1.8%`) and `TieredStore` amortizes edits across WAL checkpoints; under a known/shared seed with adversarial keys, run `witness bench-ripple` to measure the exact linear ripple cost (`~51 KiB / 0.53 ms` at `L = 1k` up to `~2.55 MiB / 24.4 ms` at `L = 50k`).
  - **`O(1)` copy-on-write branching:** Forking an entire database for an agent sandbox writes a single 64-char hex commit pointer.
  - **`O(changed_chunks)` structural Merkle diff:** Comparing two branches or commits within the same repo/seed skips identical subtrees in `O(1)`.
  - **Zero-sidecar transactional indexes:** Full-text postings, conflict graphs, and causal links branch and roll back atomically with the data.
  - **Local-first delta sync:** Export/import only the CAS chunks missing between two Merkle roots (`DeltaBundle` carries `prolly_config`).

### Primitive B: Open-World Epistemic Algebra & Provenance Semirings (`src/model/`, `src/engine/resolver.rs`, `src/engine/semiring.rs`)
- **Six-Valued Open-World Verdicts:** Every query returns a typed verdict (`Yes`, `No`, `Disputed`, `Hedged`, `NotStated`, `Hypothetical`) accompanied by a machine-verifiable **Proof Witness** (exact assertion IDs, quotes, source links, resolution trail, and warnings).
- **Strict Open-World Default + Scoped Closed-World Witnesses:** Missing data is `NotStated`, never `No`. `No` is only derivable from:
  1. An explicit negative assertion (`Polarity::Negative`)
  2. A functional key (`KeySpec`) with a single active unhedged value
  3. An explicit scoped `CompletenessWitness` (`CLOSE ON <keys> WHERE <scope>`)
  4. Failing the query's own equality filter
- **Deterministic 5-Stage Read Resolution Pipeline:**
  `Replacement DAG (cycle guard + valid-time splicing)` -> `Scoped Non-Transitive Precedence` -> `Dispute Detection (symmetric conflict edges + functional key collisions)` -> `Functional Key Exclusion` -> `Scoped Completeness Closure`.
- **Four Orthogonal Clocks:** `source_time`, `valid_window ([start, end))`, `verified_time` (drives computed `recheck_due` staleness), and `tx_time` (write metadata). The engine forbids conflating them.
- **Evidence Grounding & Categorical Provenance:** Assertions anchor to content-addressed `SourceArtifact` blobs via verbatim `EvidenceSpan`s (`Full`, `Partial`, `Unquotable`, `Axiomatic`, or `MarkedMissingQuote`). Confidence is categorical (`Axiomatic`, `Recorded`, `Seen`, `Reported`) with per-kind minimum thresholds—never uncalibrated floats.
- **Tri-State Attestation:** Qualifiers such as `hedged` are `AttestedTrue`, `AttestedFalse { by, at }`, or `Unattested`, eliminating the boolean-default lie.
- **Uncertainty-Preserving Math (Provenance Semirings):** Aggregations (`COUNT`, `SUM`, `MIN`, `MAX`, `AVG`) never ban math and never lie with fake precision. They return `{ confirmed_floor, disputed_interval: [min, max], hedged_delta, bound: Exact(witness) | OpenWorldLowerBound, confidentiality_join, proofs }`.
- **Safe Open-World Procedure Execution:** Branch conditions evaluate against the epistemic engine. An `otherwise` branch fires only when every prior branch is proven `No`; on `NotStated` or `Disputed`, execution explicitly **suspends (`Waiting`)** with the blocking predicate.
- **Information-Flow Confidentiality Lattice:** Every assertion and artifact carries a label set (`Public`, `Team(x)`, `Private(x)`, `Secret`). Any join, aggregate, or derived assertion automatically inherits the lattice join (`L1 ⊔ L2`). The commit kernel rejects leaking higher-classified derivations into lower-classified scopes.

### Primitive C: Multi-Lane Commit Kernel, Causal Truth Maintenance & Progressive Crystallization (`src/engine/`)
- **Multi-Lane Commits:**
  - **Lane 0 (Axiomatic):** Authorized operational events commit directly to `InEffect` in microseconds (the signed event is its own source).
  - **Lane 1 (Autonomous):** Invariant-checked automated writes auto-commit if evidence thresholds pass and no key collision arises (or follow the attribute's `MergePolicy`).
  - **Lane 2 (Governed):** Full separation-of-powers enforcement (`Contributor` append-only proposals; `Reviewer` content/hedged/sources/accept/reject/merge; `Maintainer` verified_time/supersession/conflicts; causal `approved_at < committed_at` checks for owner-gated kinds).
- **Conflict-Tolerant 3-Way Branch Merge:** Using the Commit DAG's lowest common ancestor (LCA), each predicate merges according to its `MergePolicy`: `StrictAbort`, `MaterializeDispute` (zero data loss—concurrent contradictions materialize as a symmetric `Disputed` pair!), `CrdtCounter`, `CrdtAddSet`, or `LatestAxiomatic`.
- **Counterfactual Overlays (`WITH PROPOSAL`):** Apply proposed records onto an ephemeral in-memory Prolly snapshot without mutating branch refs, tagging all derived verdicts `Hypothetical` and surfacing prospective conflicts before acceptance.
- **Incremental Causal Truth Maintenance (TMS):** Derived assertions record their `derived_from` read-set. When an upstream assertion is superseded, rejected, hedged, or enters `Disputed`, reverse-index BFS immediately marks downstream derivations `StalePremise` with the exact root cause.
- **Standing Epistemic Triggers (`WATCH`):** Fire only on meaningful epistemic state transitions (`NotStated -> Yes`, `Yes -> Disputed`, `Fresh -> Stale`, `Clean -> Tainted`).
- **Read-Driven Gap Telemetry:** Queries returning `NotStated`, `Disputed`, `Duplicate`, or `Stale` automatically emit privacy-safe `GapEvent` records into the branch's maintenance queue.
- **Progressive Crystallization:** Raw unstructured documents ingest immediately into CAS and the transactional BM25 index. Budgeted extractors run lazily over matching spans, memoized by `(artifact_hash, extractor_id)`, automatically verifying verbatim quote grounding and emitting candidate assertions.

---

## 2. On-Disk Layout

```
<db_path>/
├── objects/
│   ├── seg-NNNNNN.pack  # 128 MiB crash-safe append-only CAS frames ("WDB1" + len + SHA-256 + payload)
│   └── seg-NNNNNN.idx   # SHA-256-verified sealed segment index sidecar ("WIDX", sub-25ms cold reopen)
├── wal/
│   └── <branch>.wal     # Self-verifying binary WAL ("WWAL" + SHA-256 per tx batch; supports slash paths)
├── refs/
│   └── heads/
│       └── <branch>     # 64-char hex Commit hash (hierarchical `/` branches like `agent/task-1`)
├── HEAD                 # Current active branch name
├── meta.json            # Format version, random 128-bit SipHash seed, & ProllyConfig
├── keystore.json        # Un-Merkle'd GDPR per-subject DEKs (excluded from PITR backups by default)
└── audit.jsonl          # Structured append-only enterprise security & query audit log
```

## 3. Unified Prolly Keyspace

All state for a single branch commit lives in one Prolly Tree keyed by structured prefixes:

| Prefix | Contents |
|---|---|
| `a/<id>` | Canonical `Assertion` JSON |
| `idx/ea/<entity>\0<attr>\0<id>` | Secondary lookup index by `(entity, attribute)` |
| `idx/key/<spec>\0<key_tuple>\0<id>` | Functional key index |
| `idx/conf/<id_a>\0<id_b>` | Symmetric conflict adjacency (stored in both directions) |
| `idx/repl_by/<old_id>\0<new_id>` | Forward supersession edge |
| `idx/dep/<upstream_id>\0<downstream_id>` | Reverse causal lineage index for TMS propagation |
| `idx/src/<source_id>\0<assertion_id>` | Reverse source-to-assertion index for `SUPERSEDE SOURCE` live ripple |
| `src/<source_id>` | `SourceArtifact` metadata + CAS blob hash |
| `prec/<rule_id>` | Scoped non-transitive `PrecedenceRule` |
| `comp/<witness_id>` | Scoped `CompletenessWitness` |
| `keyspec/<name>` | `KeySpec` (functional key fields, merge policy, min provenance) |
| `proc/<proc_id>` | Checkable `Procedure` |
| `tok/<term>\0<doc_id>` | Transactional BM25 inverted index posting |
| `doclen/<doc_id>` | Document token length for BM25 scoring |
| `crys/<artifact_hash>\0<extractor>` | Memoized progressive crystallization output |
| `gap/<gap_id>` | Read-driven `GapEvent` |
| `appr/<approval_id>` | `ApprovalRecord` (`approved_at`, approver, scope) |
| `watch/<watch_id>` | Standing reactive `WatchSpec` |
| `meta/seq` | Monotonic ID allocator state |

---

## 4. WitnessDB v2: General-Purpose Relational, Storage & Dataflow Architecture (`src/relational/`, `src/storage/{wal,tiered}.rs`)

Beyond knowledge bases, v2 generalizes WitnessDB into a full general-purpose transactional, analytical, and reactive engine built directly on top of the Content-Addressed Prolly Tree:

1. **Hybrid WAL + Memtable → Amortized Prolly Tree + Online Segment GC (`src/storage/{wal,tiered,cas}.rs`):**
   - Append-only self-verifying binary WAL (`WWAL`, SHA-256 per batch frame) + per-branch sorted `BTreeMap` Memtable absorbs random OLTP writes in `O(log M)` without per-key leaf rewrite amplification.
   - Merged range scans (`scan_range`) combine Memtable + Prolly base in sorted order; checkpoints amortize into one `O(K log N)` canonical Prolly batch and truncate the WAL cleanly.
   - `CasStore::gc_compact` performs online mark-and-sweep compaction across live branch roots into fresh pack segments and unlinks obsolete dead segments.
2. **Compact Binary Tuples & Zero-Cost Epistemic Cells (`src/relational/codec.rs`):**
   - Raw binary encoding (`i64`, `f64`, `bool`, `text`, `bytes`, `timestamp`, `vec<f32>`), 1-byte zero-overhead metadata flags when valid-time and confidentiality are default, order-preserving binary index keys (sign-flipped `i64`, IEEE-754 sortable `f64`, null-escaped UTF-8), and tagged cell states (`Known | Unknown | Refuted | Provisional | Disputed`).
3. **O(1) Bidirectional Versioned Schema Lenses (`src/relational/schema.rs`):**
   - Every binary row carries its `schema_version: u32`. Composable bidirectional lenses (`RenameColumn`, `AddColumn`, `DropColumn`, `WidenIntToFloat`, `SplitColumn`, `JoinColumns`) allow `O(1)` schema evolution with zero table rewrites while `v1` and `vN` clients concurrently read and write live rows.
4. **DBSP / Z-Set Incremental Dataflow & Commit Invariants (`src/relational/ivm.rs`):**
   - Standing `IncrementalEquiJoin` (`Δ(L ⋈ R) = ΔL ⋈ R + L ⋈ ΔR + ΔL ⋈ ΔR`), `IncrementalGroupByAgg` (with exact Provenance Semiring disputed intervals and ref-counted confidentiality), and `O(|delta|)` commit-time `IvmInvariant` validation before WAL/storage writes.
5. **Unified Transactional Range, Adaptive Auto-Index, and Vector Search (`src/relational/index.rs`):**
   - Secondary range indexes (`rel/idx/<table>/<col>/<order_key>/<pk>`) and vector projections (`rel/vec/<table>/<col>/<pk>`) live inside the exact same Merkle snapshot. `AutoIndexTracker` promotes hot unindexed filter predicates to transactional indexes automatically.
6. **OCC Transactions & Per-Column Algebraic 3-Way Merge (`src/relational/engine.rs`):**
   - Serializable Snapshot OCC (`begin_tx` / `commit_tx` / `rollback_tx`) for short OLTP; `O(1)` branches with per-column merge laws (`StrictAbort`, `MaterializeDispute`, `CrdtCounter`, `LatestWins`) for concurrent long-lived workflows.

---

## 5. WitnessDB v3: Drop-In PostgreSQL Adoption Layer, Sealed `.idx` Footers & DST (`src/sql/`, `src/pgwire.rs`, `src/relational/concurrent.rs`)

v3 makes WitnessDB directly consumable by existing SQL applications, drivers, and concurrent multi-session workloads without sacrificing any v2 storage or semantic breakthroughs:

1. **Sealed Cryptographic `.idx` Segment Footers (`src/storage/cas.rs`):**
   - On segment rollover, `sync()` (`>= 256 KiB`), and `gc_compact()`, WitnessDB atomically writes a compact `"WIDX"` `.idx` sidecar (`seg-NNNNNN.idx`) recording `(pack_len, entry_count, entries[], sha256_footer)`.
   - On cold reopen, `open_disk()` verifies BOTH the SHA-256 footer AND exact `.pack` file length before fast-loading the entire segment index—cutting 10M-key cold reopen from `1,603.4 ms` to **`22.5 ms` (`71×` faster)** while falling back cleanly to full sequential frame scan + torn-tail truncation on any crash or corruption.
2. **LCA-Preserving Online Segment GC (`src/storage/tiered.rs`, `src/storage/repo.rs`):**
   - Even when `gc_compact(keep_history = false)` purges obsolete overwrite history, WitnessDB automatically preserves pairwise branch LCAs and their lightweight commit-header links so active 3-way branch merges retain their exact common-ancestor snapshot across arbitrary GC cycles.
3. **Persistent DBSP Views & Commit Invariants (`src/relational/{ivm,engine}.rs`):**
   - Standing DBSP view definitions (`rel/ivm/def/<name>`) and invariants (`rel/ivm/inv/<name>`) persist inside the branch snapshot and automatically restore on `RelationalDB::open_disk()` and `checkout()`.
4. **Full SQL Engine + Cost-Based Planner (`src/sql/`):**
   - Zero-dependency SQL lexer, recursive-descent parser, and cost-based planner choosing `O(1)` DBSP `IncrementalViewScan`, `TimeTravelCommitScan`, `TransactionalVectorTopKScan`, `PrimaryKeySeek`, `SecondaryIndexRangeScan` (with Adaptive Auto-Indexing), `HashJoin`, and `SemiringGroupBy`.
5. **Zero-Dependency PostgreSQL v3.0 Wire Protocol TCP Server (`src/pgwire.rs`, `witness serve --pg`):**
   - Speaks real Postgres Frontend/Backend Protocol v3.0 (Simple `'Q'` and Extended `'P'/'B'/'D'/'E'/'C'/'S'` with `$1..$N` binding, SQLSTATE errors, multi-thread `ConcurrentRelationalDB` with per-connection `SessionState` isolating branch, schema-version pins, clearance, and active OCC transaction).
6. **Deterministic Simulation Testing & Multi-Thread Concurrency Verification (`tests/v3_dst_simulator.rs`):**
   - 40-seed fault-injection simulator interleaving ledger transfers, branch forks/merges, schema evolutions, online GC, and torn WAL/pack/corrupt-`.idx` faults—plus 8-worker + 2-reader real multi-thread OCC stress testing verifying strict serializable conservation.

---

## 6. WitnessDB v4: Three Strategic Pillars & Enterprise Architecture

### Pillar 1: "Git for Truth" (Agent Memory Layer)
- **Hierarchical Slash Branches (`src/storage/repo.rs`, `src/sql/parser.rs`):** Full support for `/` branch paths (e.g. `agent/hotl-run-1`, `team/eval-7`) with Git-style file/directory prefix collision prevention (`agent` vs `agent/hotl-run-1`), recursive `refs/heads/**` loading, and parent-dir fsync durability.
- **100% Atomic Full-Keyspace 3-Way Merge (`src/relational/engine.rs`, `src/engine/merge.rs`):** `RelationalDB::merge_branch` merges BOTH relational state (`rel/meta/*`, `rel/row/*`, `rel/idx/*`, `rel/vec/*`, `rel/ivm/*`) AND epistemic state (`a/*`, `src/*` with immutable content-hash validation, `idx/*`, BM25 `tok/*`/`doclen/*` re-indexed on remapped IDs, internal edge remapping on ID collision, and max-merged `meta/seq`) in **one single atomic Prolly Tree commit**, then refreshes catalogs and DBSP standing views.
- **Lane 2 Governed Proposals, Cross-Process `flock` Reload & Multi-Agent Write Coalescing (`src/storage/lock.rs`, `src/unified.rs`, `src/relational/concurrent.rs`, `src/mcp.rs`):** Multiple independent OS processes opening the same `.witnessdb` directory (concurrent stdio `witness mcp` agents + `witness sync` Git hooks) serialize via POSIX `flock(2)` (`<db_dir>/LOCK`) + incremental CAS tail scan & ref reload before reads/writes, eliminating cross-process lost updates without requiring a daemon. `witness mcp` enforces server-side `--role` / `WITNESS_ROLE` pinning (default `Contributor`), rejecting agent attempts to self-declare `Owner` or escalate via WQL. For high-concurrency server deployments, `GroupCommitHandle` (`spawn_group_commit_writer`) batches queued writes into atomic WAL commits paired with jittered `commit_with_retry`.

### Pillar 2: Live Self-Consistent World Model (`src/engine/world.rs`)
- **Reverse Source Index (`idx/src/<source_id>\0<assertion_id>`):** Maintained automatically on assertion writes and unified merges.
- **Live Source Supersession Ripple (`SUPERSEDE SOURCE` / `supersede_source`):** When an upstream source changes (a commit lands, an ADR updates, a benchmark shifts), `plan_source_supersede_ripple` stores the new versioned `SourceArtifact`, locates every active citing assertion via `idx/src/*`, re-verifies each verbatim quote against the updated source body, re-anchors intact assertions (`still_backed`) to the new source ID for multi-commit chains, marks broken assertions `premise_tainted` (`directly_invalidated`), cascades transitive taint across `idx/dep/*` with hop depth (`cascaded_stale`), and evaluates standing `WatchSpec` triggers—all inside one atomic commit.
- **Read-Only Git Listener (`src/git_sync.rs`, `witness sync`, `witness install-git-hook`):** Strictly read-only integration (`git rev-parse`, `git diff-tree -z`, `git show`, `git cat-file`) that never wraps `git commit`, never copies code history into WitnessDB, and never touches Git branches or PRs. Matches changed files against active tracked `repo:<path>@<commit>` sources and fires `supersede_source` silently via opt-in non-blocking `post-commit` (`HEAD~1..HEAD`) and `post-merge` (`ORIG_HEAD..HEAD`) hook blocks.
- **Live World Health Telemetry (`WORLD HEALTH` / `world_health`):** Reports active beliefs, pending Lane 2 proposals, disputed pairs, premise-tainted beliefs, stale recheck-due beliefs, and open knowledge gaps.

### Pillar 3: Auditable AI System of Record (`src/crypto.rs`, `src/engine/audit.rs`, `src/enterprise.rs`, `src/backup.rs`, `sdks/`)
- **Cryptographic Forensic Audit Certificates (`AUDIT BELIEF` / `audit_belief`):** Answers *"what did the AI believe on Tuesday, and which exact quote backed it?"* by resolving `(entity, attribute)` at any historical commit prefix or wall-clock `as_of_tx_ms` timestamp and bi-temporal `valid_date`, re-verifying every cited quote byte-for-byte against content-addressed CAS blobs (or marking `RedactedGdprShredded`), and sealing the canonical JSON body with a tamper-evident SHA-256 `certificate_hash` (`verify_seal()`).
- **GDPR Right-to-be-Forgotten Crypto-Shredding (`src/crypto.rs`):** Pure-Rust RFC 2104 HMAC-SHA256 + SHA-256 CTR authenticated envelope encryption (`WDB_ENV1:...`) keyed by per-subject 256-bit DEKs stored in un-Merkle'd `keystore.json` (excluded from PITR backups and `.wdb` exports by default; plaintext omitted from BM25 postings). Calling `shred_subject(subject)` destroys the DEK in `O(1)` across all historical snapshots and branches while preserving 100% of historical Prolly Merkle Commit SHA-256 hashes. *(Production caveat: `WDB_ENV1` proves the zero-dependency crypto-shredding architecture; regulated deployments with live PII should plug in a standard audited AEAD such as AES-256-GCM or ChaCha20-Poly1305 and an external KMS/HSM.)*
- **Enterprise IAM, Audit Log & Metrics (`src/enterprise.rs`, `src/pgwire.rs`):** Default-deny `ClaimMapper` maps OIDC/IAM claims or PostgreSQL startup `options` (`role=...;teams=...;private=...;secret=true`) into `(Role, Clearance)` enforced on every SQL/epistemic read and write. Structured append-only `audit.jsonl` + lock-free `EngineMetrics` (`SHOW METRICS`).
- **Incremental PITR Backup Mirror & Portable `.wdb` Archives (`src/backup.rs`):** `witness backup` performs incremental S3-layout mirrors (skipping unchanged sealed `seg-*.pack`/`.idx`, excluding `keystore.json` by default, writing PITR manifests); `witness restore` verifies every branch with `ProllyTree::verify_integrity()`; `witness export-wdb` / `import-wdb` package/unpack single-file SHA-256-sealed `"WDBZ"` archives for SQLite-like portability.
- **Zero-Dependency Client SDKs (`sdks/python/witnessdb.py`, `sdks/typescript/witnessdb.ts`):** Pure stdlib Python and Node/TypeScript clients speaking PostgreSQL v3.0 wire protocol directly against `witness serve --pg` with ergonomic helpers for all three pillars.
