# WitnessDB

**WitnessDB — Persistent memory for AI agents that knows when it's wrong.**

WitnessDB is one cohesive, opinionated, zero-dependency Rust memory engine for AI agents. When a policy doc, source file, watched directory, test run, or upstream assumption changes, WitnessDB doesn't silently serve stale facts—it flags affected and derived claims, excludes stale truth from token-budgeted recall, and explains exactly why in a compact receipt.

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

---

## One Cohesive Engine, Two Optional Plug-In Seams

WitnessDB is designed as **one unified product**—not a pile of loosely wired toolboxes. Everything agents need day-to-day ships built in, zero-dependency, and working together out of the box:

### Built-In Out of the Box
1. **4-Axis Epistemic Claims + 5 Evidence Types:**
   - Independent axes: `evidence` (`inferred | verified | declared`) × `freshness` (`current | stale | expired`) × `agreement` (`uncontested | disputed | resolved`) × `lifecycle` (`active | superseded | archived`) — so a claim can be simultaneously `verified`, `stale`, `disputed`, and `active`.
   - Distinct invalidation rules by `evidence_type`:
     - `direct` — anchored to a governing clause SHA-256 hash; flips `stale` + `needs_recheck` with minimal word diff on change.
     - `derived` — linked via `derived_from` (`idx/dep/*`); cascades `stale` when any parent turns `stale` / `expired` / `superseded`.
     - `structural` — tied to watched file/directory globs (`watch_globs`, e.g. `src/store/**`); flagged `stale` when matching files change in `witness sync-git`.
     - `empirical` — tied to `run:<id>` / `eval:<id>` + watched code paths / optional TTL; invalidates on code change or TTL expiry.
     - `declared` — human-established invariant; immune to automated Git/source/TTL drift, changes only on explicit human edit.
2. **Read-Only Git Change Detection & Context Tagging:**
   - `witness sync-git` (and opt-in non-blocking `post-commit` / `post-merge` hooks via `witness install-git-hook`) listens to Git strictly read-only—never wraps `git commit`, never duplicates code history inside WitnessDB, and keeps `.witnessdb/` gitignored.
   - Optional `git_branch` and `env` metadata drive 4-way conflict classification (`contradiction`, `branch_diff`, `historical_diff`, `env_diff`) so `feature/auth` vs. `main` or `staging` vs. `prod` never raises fake disputes.
3. **Composable Scope Mounts + Ephemeral Session Leases:**
   - Priority stack `global -> project -> subproject -> agent -> session` with explicit `R` / `RW` permissions, non-mutating higher-scope overrides, and upward promotion (`promote`).
   - **Ephemeral Swarm workers are NOT a separate subsystem:** they are simply `session` scopes with a TTL lease (`mount_session_lease` / `ttl_ms`) and a single batch exit commit (`commit_session` / `witness session-commit`). Verified findings promote upward in one batch; unpromoted scratch notes expire automatically when the lease lapses.
4. **Explainable `RECALL ... FIT <N> TOKENS`:**
   - Deterministic, sub-millisecond (`~409 µs` median across 300+ claims / 3 mounts) 5-bucket packing (`pinned`, `verified`, `historical`, `disputes`, `session`) strictly inside `token_budget`, returning a `RecallReceipt` with per-bucket tokens, omitted counts, itemized `stale_excluded` explanations, and `selection_reasons`.
5. **Local MCP Server + Portable `SKILL.md` Setup:**
   - Cross-process `flock(2)`-safe stdio MCP server (`witness mcp`) with server-side `--role` pinning (default least-privilege `contributor`; `--role reviewer` for trusted threads).
   - Built-in `witness setup` emits copy-ready MCP config JSON, a portable `SKILL.md` for any harness, and an optional **T3 Code `runOnWorktreeCreate` preset snippet** (pure config output, zero core coupling).

### The Only Two Plug-In Seams (`src/memory/seams.rs`)
1. **Embeddings / Vector Slot (`Embedder` trait):** Optional pluggable embedder so WitnessDB never forces an ML model into the Rust binary. Defaults to `None` (pure BM25 + lexical + graph + scope recall); attach an `Embedder` when semantic synonym recall is desired.
2. **Sync Transport (`SyncTransport` trait, P2):** Optional **HTTPS-only** delta sync over content-addressed `DeltaBundle` chunks (`tailscale serve`, S3-compatible HTTPS, or stateless HTTPS relay; **strictly zero SSH anywhere**). Local-only users leave it unattached and pay zero complexity cost.

### Hard Gate Before P2 Sync: The 8-Step Demo

Before adding P2 remote sync adapters, every change must pass the 8-step multi-agent acceptance gate (**Claude saves 40 claims → close Claude → Codex recalls in 1,200 tokens → code changes → read-only `sync-git` ripples staleness → 3rd agent recalls updated state + concrete explanations → recheck resolution + ephemeral session batch exit commit**):

```bash
# Automated Rust E2E acceptance test (real `witness mcp` processes + real Git repo)
cargo test --release --test v5_acceptance_multi_agent -- --nocapture

# Runnable terminal demo (auto-cleans temp repo & DB on exit)
./scripts/demo_8_step_gate.sh
```

See [ARCHITECTURE.md](./ARCHITECTURE.md) for the full storage, Prolly Tree, SQL/PgWire, DBSP, and forensic audit specification.

---

## Quickstart

```bash
# Build & install single static binary (pure Rust stdlib, zero external crates)
cargo build --release
cargo install --path . --force

# Run the full regression suite (unit, Prolly/DBSP fuzz, SIGKILL crash, 40-seed DST, PgWire, MCP, Git sync, & 8-step gate)
cargo test --release

# Generate copy-ready MCP config, portable SKILL.md, and optional T3 Code worktree preset
witness --db ./.witnessdb setup --format all
witness --db ./.witnessdb setup --format skill --write-skill ./SKILL.md
witness --db ./.witnessdb setup --format t3

# Run local stdio MCP server (default least-privilege contributor; use --role reviewer for trusted threads)
witness --db ./.witnessdb --role contributor mcp

# Install opt-in read-only Git post-commit & post-merge hooks (never blocks or wraps git commit)
witness --db ./.witnessdb install-git-hook --repo .
witness --db ./.witnessdb sync-git --repo . --from HEAD~1 --to HEAD

# Layered multi-mount recall strictly within 1,200 tokens
witness \
  --mount "global:R:global:$HOME/.local/share/witnessdb/global" \
  --mount "project:RW:repo:./.witnessdb" \
  --git-branch main \
  --fit 1200 \
  recall "refund policy store wal"

# Batch exit commit for an ephemeral worker session scope
witness \
  --mount "project:RW:repo:./.witnessdb" \
  --mount "session:RW:worker-1:$HOME/.local/share/witnessdb/sessions/worker-1" \
  --role reviewer \
  session-commit --from session:worker-1 --to project
```

## SQL, PgWire, Portability & Benchmarks

Beneath the Memory-State Engine sits one unified content-addressed Prolly Tree + self-verifying WAL + SQL/PgWire v3.0 engine (zero external crates), so structured tables, DBSP incremental views, bidirectional schema lenses, GDPR crypto-shredding, forensic SHA-256 audit certificates (`AUDIT BELIEF ... AS OF COMMIT`), and `.wdb` single-file snapshots all share the exact same Merkle store:

```bash
# Launch PostgreSQL v3.0 wire protocol server (Python SDK: sdks/python/witnessdb.py, TS SDK: sdks/typescript/witnessdb.ts)
witness --db ./.witnessdb serve --pg 127.0.0.1:5432

# One-shot SQL / RECALL / WORLD HEALTH / RESOLVE RECHECK / AUDIT BELIEF
witness --db ./.witnessdb sql "WORLD HEALTH;"

# Incremental PITR backup mirror & single-file SHA-256-sealed .wdb portability
witness backup ./.witnessdb ./backup-mirror
witness restore ./backup-mirror ./restored.witnessdb
witness export-wdb ./.witnessdb ./snapshot.wdb
witness import-wdb ./snapshot.wdb ./imported.witnessdb

# Benchmarks (10M-key Prolly tree, OLTP WAL/DBSP/GC, forced-split ripple, linear vector cosine)
witness bench-v2
witness bench-10m
witness bench-ripple
witness bench-vec
```

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option.
