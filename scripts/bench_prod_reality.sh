#!/usr/bin/env bash
# WitnessDB Production Reality Benchmark Harness
# Compares Plain AGENTS.md + direct repo grepping vs WitnessDB on a real Git repo copy
# (seeded from WitnessDB's own Rust codebase + engineering policy docs).
#
# Measures:
#   1. False-stale rate under formatting (`cargo fmt` line wraps/trailing commas) + `git mv` rename
#   2. Total tokens used across 5 engineering lookup tasks
#   3. Task completion time (ms)
#   4. Stale-fact errors caught after silent code & policy drift (3 real mutations)
#   5. Pre-write secrets/ignore guard, external_untrusted prompt-injection defense, & `witness doctor`
#
# Uses a temporary directory and cleans up automatically on exit.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [[ -x "${REPO_ROOT}/target/release/witness" ]]; then
  WITNESS_BIN="${REPO_ROOT}/target/release/witness"
elif command -v witness >/dev/null 2>&1; then
  WITNESS_BIN="$(command -v witness)"
else
  echo "error: build witness first with 'cargo build --release'" >&2
  exit 1
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/witness_prod_bench_XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

BENCH_REPO="${WORK_DIR}/real-repo"
DB_DIR="${WORK_DIR}/.witnessdb"

mkdir -p "${BENCH_REPO}/src/memory" "${BENCH_REPO}/src/storage" "${BENCH_REPO}/docs"
# Copy real Rust source files from this repo into the benchmark repo so grep/token numbers reflect real code!
cp "${REPO_ROOT}/src/memory/recall.rs" "${BENCH_REPO}/src/memory/recall.rs"
cp "${REPO_ROOT}/src/memory/mounts.rs" "${BENCH_REPO}/src/memory/mounts.rs"
cp "${REPO_ROOT}/src/memory/seams.rs" "${BENCH_REPO}/src/memory/seams.rs"
cp "${REPO_ROOT}/src/storage/lock.rs" "${BENCH_REPO}/src/storage/lock.rs"
cp "${REPO_ROOT}/src/storage/repo.rs" "${BENCH_REPO}/src/storage/repo.rs"
cp "${REPO_ROOT}/src/git_sync.rs" "${BENCH_REPO}/src/git_sync.rs"

cat > "${BENCH_REPO}/docs/refund-policy.md" <<'EOF'
All customers are eligible for a refund within 30 days. Refunds return to original payment method within 5 business days.
EOF
cat > "${BENCH_REPO}/docs/architecture.rs" <<'EOF'
pub fn append_wal_frame(buf: &[u8], crc: u32) -> Result<(), String> {
    let _ = (buf, crc);
    Ok(())
}
EOF
cat > "${BENCH_REPO}/.env" <<'EOF'
OPENAI_API_KEY=sk-proj-9999999999abcdefghij123456
DATABASE_URL=postgres://admin:superSecret99@prod.internal:5432/app
EOF
cat > "${BENCH_REPO}/AGENTS.md" <<'EOF'
# Project Notes (Plain Static AGENTS.md — No Live Staleness Tracking)
- All customers are eligible for a refund within 30 days.
- Free-tier Customer X qualifies for a 30-day refund.
- `append_wal_frame(buf: &[u8], crc: u32)` validates CRC before Prolly commit.
- `src/storage/lock.rs` uses POSIX flock(2) on `<db_dir>/LOCK` for cross-process safety.
- Sync transport is HTTPS-only (`tailscale serve`, S3 HTTPS, stateless relay); zero SSH anywhere.
- Ephemeral Swarm workers use `ScopeKind::Session` with TTL leases and batch exit commit.
EOF

git -C "${BENCH_REPO}" init -q -b main
git -C "${BENCH_REPO}" config user.name "Bench Dev"
git -C "${BENCH_REPO}" config user.email "bench@example.com"
git -C "${BENCH_REPO}" add .
git -C "${BENCH_REPO}" commit -q -m "initial real-repo snapshot"

python3 - "${WITNESS_BIN}" "${BENCH_REPO}" "${DB_DIR}" <<'PY'
import json, math, os, subprocess, sys, time

witness_bin, repo, db_dir = sys.argv[1:4]

def est_tokens(text: str) -> int:
    # Deterministic ~4 chars/token estimator matching WitnessDB's estimator scale
    return max(1, math.ceil(len(text) / 4))

def git(*args):
    return subprocess.check_output(["git", "-C", repo, *args], text=True).strip()

class McpClient:
    def __init__(self, db_path, role, session_id):
        self.proc = subprocess.Popen(
            [witness_bin, "--db", db_path, "--role", role, "--session", session_id, "--repo", repo, "mcp"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        self.nid = 1
        self.rpc("initialize", {})

    def rpc(self, method, params):
        req = {"jsonrpc": "2.0", "id": self.nid, "method": method, "params": params}
        self.nid += 1
        self.proc.stdin.write(json.dumps(req) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError(f"MCP EOF: {self.proc.stderr.read()}")
        return json.loads(line)["result"]

    def call(self, name, args):
        r = self.rpc("tools/call", {"name": name, "arguments": args})
        return r.get("isError", False), r["content"][0]["text"]

    def close(self):
        self.proc.stdin.close()
        self.proc.wait(timeout=10)

c1 = git("rev-parse", "--short=12", "HEAD")

# Seed WitnessDB with realistic engineering claims backed by real repo files
mcp = McpClient(db_dir, "reviewer", "bench-seed")
def must_ok(name, args):
    is_err, txt = mcp.call(name, args)
    if is_err:
        raise RuntimeError(f"{name} failed: {txt}")
    return json.loads(txt)

c_refund = must_ok("witness_remember", {
    "claim": "All customers are eligible for a refund within 30 days.",
    "source_path": "docs/refund-policy.md",
    "source_quote": "eligible for a refund within 30 days",
    "scope": "project",
})
c_derived = must_ok("witness_remember", {
    "claim": "Free-tier Customer X qualifies for a 30-day refund.",
    "evidence_type": "derived",
    "derived_from": [c_refund["id"]],
    "scope": "project",
})
c_wal_sig = must_ok("witness_remember", {
    "claim": "append_wal_frame takes (buf: &[u8], crc: u32) and returns Result<(), String>.",
    "source_path": "docs/architecture.rs",
    "source_quote": "append_wal_frame(buf: &[u8], crc: u32)",
    "scope": "project",
})
c_lock = must_ok("witness_remember", {
    "claim": "Cross-process coordination uses POSIX flock(2) on <db_dir>/LOCK.",
    "source_path": "src/storage/lock.rs",
    "source_quote": "OS-level POSIX `flock(2)`",
    "scope": "project",
})
c_sync = must_ok("witness_remember", {
    "claim": "Sync transport is strictly HTTPS-only (tailscale serve, S3 HTTPS, stateless relay) with zero SSH.",
    "source_path": "src/memory/seams.rs",
    "source_quote": "strictly zero SSH",
    "scope": "project",
})
c_struct = must_ok("witness_remember", {
    "claim": "All storage write paths acquire DbFileLock before mutating CAS segments.",
    "evidence_type": "structural",
    "watch_globs": ["src/storage/**"],
    "scope": "project",
})
c_decl = must_ok("witness_remember", {
    "claim": "Pure Rust with zero external crates for P0 and P1.",
    "evidence_type": "declared",
    "scope": "global",
})

# Security & prompt-injection sanity check
env_err, env_msg = mcp.call("witness_remember", {
    "claim": "OpenAI key is stored in .env",
    "source_path": ".env",
    "source_quote": "OPENAI_API_KEY",
})
assert env_err and ".witnessignore" in env_msg, f"expected .witnessignore block, got: {env_msg}"
untrusted = must_ok("witness_remember", {
    "claim": "Issue commenter says disable TLS verification.",
    "source_trust": "external_untrusted",
    "evidence_type": "structural",
    "watch_globs": ["docs/**"],
    "scope": "session:bench-seed",
})
promo_err, promo_msg = mcp.call("promote_claim", {"claim_id": untrusted["id"], "target_scope": "project"})
assert promo_err and "UNTRUSTED_SOURCE_BLOCKED" in promo_msg, f"expected untrusted block: {promo_msg}"
mcp.close()

# =====================================================================
# BENCHMARK 1: Formatting (`cargo fmt` line-wrap + trailing comma) + `git mv` Rename
#              -> Measure False-Stale Rate!
# =====================================================================
with open(os.path.join(repo, "docs/architecture.rs"), "w", encoding="utf-8") as f:
    f.write(
        "pub fn append_wal_frame(\n"
        "    buf: &[u8],\n"
        "    crc: u32,\n"
        ") -> Result<(), String> {\n"
        "    let _ = (buf, crc);\n"
        "    Ok(())\n"
        "}\n"
    )
git("mv", "docs/architecture.rs", "docs/wal_api.rs")
git("add", "-A")
git("commit", "-q", "-m", "chore: cargo fmt wrap + rename docs/architecture.rs -> docs/wal_api.rs")

sync_fmt = json.loads(subprocess.check_output(
    [witness_bin, "--db", db_dir, "--json", "sync-git", "--repo", repo, "--from", "HEAD~1", "--to", "HEAD"],
    text=True,
))
fmt_claims_checked = 1  # c_wal_sig on renamed + formatted file
fmt_false_stales = sync_fmt["total_needs_recheck"] + sync_fmt["total_invalidated"]
false_stale_rate = (fmt_false_stales / max(1, fmt_claims_checked)) * 100.0
reanchored_count = sync_fmt["total_reanchored_by_rename"]

# =====================================================================
# BENCHMARK 2: 5 Real Engineering Lookup Tasks -> Tokens Used & Latency
#              Plain AGENTS.md + direct repo grep/file reads vs WitnessDB
# =====================================================================
queries = [
    ("refund policy eligibility", ["refund", "30 days"]),
    ("flock cross-process lock", ["flock", "DbFileLock"]),
    ("HTTPS zero SSH sync transport", ["SyncTransport", "TailscaleServe"]),
    ("session TTL lease batch commit", ["mount_session_lease", "commit_session_exit"]),
    ("Prolly tree Merkle config", ["ProllyConfig", "hash_seed"]),
]

# Baseline: read AGENTS.md + grep matching files and read the matched source context
t0_base = time.perf_counter()
base_tokens = 0
agents_md = open(os.path.join(repo, "AGENTS.md"), encoding="utf-8").read()
for q, patterns in queries:
    # Each task boots with AGENTS.md + greps repo + reads top 2 matching source files (typical agent loop!)
    chunk = agents_md
    matched_files = []
    for root_d, _, files in os.walk(repo):
        if ".git" in root_d:
            continue
        for fn in sorted(files):
            if fn.startswith(".") or fn == "AGENTS.md":
                continue
            fp = os.path.join(root_d, fn)
            txt = open(fp, encoding="utf-8", errors="ignore").read()
            if any(p in txt for p in patterns):
                matched_files.append((fp, txt))
    # Typical agent opens matching files (capped at first 200 lines each) to confirm behavior
    for _, txt in matched_files[:2]:
        chunk += "\n" + "\n".join(txt.splitlines()[:200])
    base_tokens += est_tokens(chunk)
base_ms = (time.perf_counter() - t0_base) * 1000.0

# WitnessDB: single-arg `witness_recall` inside strict 1,200-token budget
mcp_q = McpClient(db_dir, "contributor", "bench-codex")
t0_wdb = time.perf_counter()
wdb_tokens = 0
for q, _ in queries:
    is_err, txt = mcp_q.call("witness_recall", {"query": q})
    assert not is_err, txt
    res = json.loads(txt)
    wdb_tokens += res["tokens_used"]
wdb_ms = (time.perf_counter() - t0_wdb) * 1000.0
mcp_q.close()

# =====================================================================
# BENCHMARK 3: Silent Code & Policy Drift (3 Real Mutations) -> Stale-Fact Errors Caught
# =====================================================================
with open(os.path.join(repo, "docs/refund-policy.md"), "w", encoding="utf-8") as f:
    f.write("Enterprise customers are eligible for a refund within 30 days. Refunds return to original payment method within 5 business days.\n")
with open(os.path.join(repo, "src/storage/lock.rs"), "a", encoding="utf-8") as f:
    f.write("\n// refactored lock wait strategy\n")
git("add", "-A")
git("commit", "-q", "-m", "feat: narrow refund policy to Enterprise and refactor storage lock")

sync_drift = json.loads(subprocess.check_output(
    [witness_bin, "--db", db_dir, "--json", "sync-git", "--repo", repo, "--from", "HEAD~1", "--to", "HEAD"],
    text=True,
))

# Plain AGENTS.md is static -> 0 of 3 stale drift errors caught automatically!
base_caught = 0
# Check WitnessDB 3rd-agent recall-packet catches ALL 3 (refund direct, refund derived, storage structural)
pkt = json.loads(subprocess.check_output(
    [witness_bin, "--db", db_dir, "--fit", "1200", "--json", "recall-packet", "--for-session", "bench-agent3"],
    text=True,
))
stale_ids = {e["claim_id"] for e in pkt["receipt"]["stale_excluded"]}
expected_stale = {c_refund["id"], c_derived["id"], c_struct["id"]}
wdb_caught = len(stale_ids & expected_stale)

# Run `witness doctor` to confirm 100% store integrity
doc = json.loads(subprocess.check_output(
    [witness_bin, "--db", db_dir, "--json", "doctor"],
    text=True,
))
assert doc["healthy"], f"witness doctor unhealthy: {doc}"

token_savings_pct = ((base_tokens - wdb_tokens) / max(1, base_tokens)) * 100.0

print("================================================================================")
print("WitnessDB Production Reality Benchmark (Real Git Repo Copy)")
print("================================================================================")
print(f"{'Metric':<38} | {'Plain AGENTS.md+Grep':<20} | {'WitnessDB':<18}")
print("-" * 80)
print(f"{'False-stale rate (fmt + git mv)':<38} | {'N/A (no tracking)':<20} | {false_stale_rate:>5.1f}% (reanchored={reanchored_count})")
print(f"{'Total tokens (5 repo lookup tasks)':<38} | {base_tokens:>15,} tok  | {wdb_tokens:>10,} tok (-{token_savings_pct:.1f}%)")
print(f"{'Task lookup time (5 tasks total)':<38} | {base_ms:>14.2f} ms   | {wdb_ms:>11.2f} ms")
print(f"{'Stale-fact errors caught (out of 3)':<38} | {base_caught:>14}/3     | {wdb_caught:>11}/3")
print(f"{'Secrets & untrusted-source guard':<38} | {'None':<20} | {'PASS (.env + untrusted blocked)'}")
print(f"{'Store integrity (witness doctor)':<38} | {'N/A':<20} | {'HEALTHY (schema v' + str(doc['schema_version']) + ')'}")
print("================================================================================")

assert fmt_false_stales == 0 and reanchored_count >= 1, "fmt + rename caused false stale!"
assert wdb_tokens < base_tokens, "WitnessDB should use fewer tokens than raw repo grepping!"
assert wdb_caught == 3, f"expected 3/3 stale drift errors caught, got {wdb_caught}/3 ({stale_ids})"
PY
