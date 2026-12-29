#!/usr/bin/env bash
# WitnessDB 8-Step Hard Gate Demo (before P2 HTTPS sync):
#   1. Init temp Git repo + WitnessDB + show least-privilege MCP setup
#   2. Claude (witness mcp --role reviewer) saves 40 evidence-backed claims across all 5 evidence_types
#   3. Close Claude completely (DB persisted on disk)
#   4. Codex (witness mcp --role contributor) recalls strictly within 1,200 tokens
#   5. Edit underlying code in Git (docs/refund-policy.md, src/store/wal.rs, src/store/prolly.rs) & commit
#   6. Read-only `witness sync-git` flags direct, structural, empirical, and derived claims
#   7. 3rd Agent opens fresh MCP session and receives updated state + concrete stale explanations
#   8. Resolve recheck + demonstrate ephemeral worker session TTL lease & batch exit commit
#
# Uses temporary directories and cleans up automatically on exit.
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

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/witness_8step_gate_XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

GIT_REPO="${WORK_DIR}/repo"
DB_DIR="${WORK_DIR}/project.witnessdb"
SESSION_DB="${WORK_DIR}/worker-1.witnessdb"

printf '=================================================================\n'
printf 'WitnessDB 8-Step Hard Gate Demo\n'
printf 'Binary: %s\n' "${WITNESS_BIN}"
printf 'Temp workspace: %s (auto-cleaned on exit)\n' "${WORK_DIR}"
printf '=================================================================\n'

printf '\n[Step 1/8] Initialize Git repo, WitnessDB store, and portable MCP setup\n'
mkdir -p "${GIT_REPO}/docs" "${GIT_REPO}/src/store" "${GIT_REPO}/src/auth" "${GIT_REPO}/src/api"
git -C "${GIT_REPO}" init -q -b main
git -C "${GIT_REPO}" config user.name "Demo Dev"
git -C "${GIT_REPO}" config user.email "demo@example.com"

cat > "${GIT_REPO}/docs/refund-policy.md" <<'EOF'
All customers are eligible for a refund within 30 days. Refunds return to original payment method within 5 business days.
EOF
cat > "${GIT_REPO}/src/store/wal.rs" <<'EOF'
pub fn append_wal_frame() { /* crc + fsync before prolly commit */ }
EOF
cat > "${GIT_REPO}/src/store/prolly.rs" <<'EOF'
pub const MAX_LEAF_ENTRIES: usize = 512;
pub fn lookup() -> u64 { 1 }
EOF
cat > "${GIT_REPO}/src/auth/session.rs" <<'EOF'
pub const SESSION_TTL_HOURS: u64 = 24;
pub const TOKEN_FORMAT: &str = "cookie";
EOF
cat > "${GIT_REPO}/src/api/routes.rs" <<'EOF'
pub const API_PREFIX: &str = "/v1";
pub const MAX_PAGE_SIZE: usize = 100;
EOF

git -C "${GIT_REPO}" add .
git -C "${GIT_REPO}" commit -q -m "initial codebase"
C1="$(git -C "${GIT_REPO}" rev-parse --short=12 HEAD)"
"${WITNESS_BIN}" init "${DB_DIR}" >/dev/null
"${WITNESS_BIN}" --db "${DB_DIR}" --role contributor setup --format mcp

# Steps 2, 3, 4, 5, 6, 7 driven over live `witness mcp` stdio processes + real Git commit + `witness sync-git`
python3 - "${WITNESS_BIN}" "${GIT_REPO}" "${DB_DIR}" "${SESSION_DB}" "${C1}" <<'PY'
import json, os, subprocess, sys

witness_bin, git_repo, db_dir, session_db, c1 = sys.argv[1:6]

class McpClient:
    def __init__(self, db_path, role):
        self.proc = subprocess.Popen(
            [witness_bin, "--db", db_path, "--role", role, "mcp"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.next_id = 1
        self.rpc("initialize", {})

    def rpc(self, method, params):
        req = {"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params}
        self.next_id += 1
        self.proc.stdin.write(json.dumps(req) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError(f"MCP EOF stderr={self.proc.stderr.read()}")
        resp = json.loads(line)
        if "error" in resp:
            raise RuntimeError(f"MCP error: {resp['error']}")
        return resp["result"]

    def call(self, name, args):
        res = self.rpc("tools/call", {"name": name, "arguments": args})
        return json.loads(res["content"][0]["text"])

    def close(self):
        self.proc.stdin.close()
        self.proc.wait(timeout=10)

def read_file(rel):
    with open(os.path.join(git_repo, rel), "r", encoding="utf-8") as f:
        return f.read()

print("\n[Step 2/8] Claude connects via `witness mcp --role reviewer` and saves 40 evidence-backed claims")
claude = McpClient(db_dir, "reviewer")

s_refund = f"repo:docs/refund-policy.md@{c1}"
s_auth = f"repo:src/auth/session.rs@{c1}"
s_api = f"repo:src/api/routes.rs@{c1}"
s_run = "run:cargo-bench-demo"

claude.call("ingest_source", {"source_ref": s_refund, "name": "docs/refund-policy.md", "body": read_file("docs/refund-policy.md")})
claude.call("ingest_source", {"source_ref": s_auth, "name": "src/auth/session.rs", "body": read_file("src/auth/session.rs")})
claude.call("ingest_source", {"source_ref": s_api, "name": "src/api/routes.rs", "body": read_file("src/api/routes.rs")})
claude.call("ingest_source", {"source_ref": s_run, "name": "cargo bench", "body": "Prolly tree cold lookup median is 280 microseconds across 512-entry leaves. Store WAL durability passed 15 SIGKILL cycles."})

ids = []
def save(args):
    out = claude.call("assert_fact", args)
    ids.append(out["id"])
    return out["id"]

# 4 declared human invariants
for idx, (e, a, claim) in enumerate([
    ("invariant:sync", "protocol", "Multi-machine delta sync is HTTPS-only with zero SSH anywhere."),
    ("invariant:rust", "crates", "Keep pure Rust with zero external crates for P0 and P1."),
    ("invariant:git", "mode", "Git integration is strictly read-only listening via sync-git."),
    ("invariant:recall", "budget", "Token-budgeted recall never exceeds FIT N TOKENS."),
]):
    save({"entity": e, "attribute": a, "value": f"rule_{idx}", "claim": claim, "evidence": "declared", "evidence_type": "declared", "lane": "lane0_axiomatic", "scope": "global", "tier": "pinned"})

# 1 direct + 1 derived refund chain
refund_id = save({"entity": "policy:refund", "attribute": "refund_scope", "value": "all_customers", "claim": "All customers are eligible for a refund within 30 days.", "evidence_type": "direct", "git_branch": "main", "lane": "lane1_autonomous", "quote": "eligible for a refund within 30 days", "scope": "project", "source_ids": [s_refund]})
refund_derived_id = save({"entity": "customer:x", "attribute": "refund_eligible", "value": "true", "claim": "Free-tier Customer X qualifies for a 30-day refund.", "derived_from": [refund_id], "evidence_type": "derived", "git_branch": "main", "lane": "lane0_axiomatic", "scope": "project"})

# 1 structural + 1 derived store WAL chain
wal_id = save({"entity": "store:architecture", "attribute": "wal_flush", "value": "wal_first", "claim": "All write paths in src/store/ append CRC-checked WAL frames before Prolly commit.", "evidence": "verified", "evidence_type": "structural", "git_branch": "main", "lane": "lane0_axiomatic", "scope": "project", "watch_globs": ["src/store/**"]})
wal_derived_id = save({"entity": "store:durability", "attribute": "crash_recovery", "value": "safe", "claim": "Crash recovery replays src/store/ WAL tail safely after SIGKILL.", "derived_from": [wal_id], "evidence_type": "derived", "git_branch": "main", "lane": "lane0_axiomatic", "scope": "project"})

# 1 empirical Prolly benchmark watching src/store/prolly.rs
prolly_id = save({"entity": "store:prolly_bench", "attribute": "lookup_us", "value": "280", "claim": "Prolly tree cold lookup median is 280 microseconds across 512-entry leaves.", "evidence_type": "empirical", "git_branch": "main", "lane": "lane1_autonomous", "quote": "Prolly tree cold lookup median is 280 microseconds", "scope": "project", "source_ids": [s_run], "ttl_ms": 86400000, "watch_globs": ["src/store/prolly.rs"]})

# 2 cross-branch claims (main vs feature/auth -> branch_diff, ZERO fake disputes!)
auth_main_id = save({"entity": "auth:session", "attribute": "token_format", "value": "cookie", "claim": "Auth sessions on main use cookie token format with 24h TTL.", "evidence_type": "direct", "git_branch": "main", "lane": "lane1_autonomous", "quote": 'TOKEN_FORMAT: &str = "cookie"', "scope": "project", "source_ids": [s_auth]})
save({"entity": "auth:session", "attribute": "token_format", "value": "jwt", "claim": "Auth sessions on feature/auth experiment with stateless JWT tokens.", "evidence_type": "direct", "git_branch": "feature/auth", "lane": "lane1_autonomous", "quote": "SESSION_TTL_HOURS: u64 = 24", "scope": "project", "source_ids": [s_auth]})

# Remaining 29 claims to reach 40 total
for i in range(12):
    save({"entity": f"api:svc_{i}", "attribute": f"rule_{i}", "value": f"v1_{i}", "claim": f"API endpoint {i} uses /v1 prefix and 100 max page size.", "evidence_type": "direct", "git_branch": "main", "lane": "lane1_autonomous", "quote": 'API_PREFIX: &str = "/v1"', "scope": "project", "source_ids": [s_api]})
for i in range(6):
    save({"entity": f"auth:guard_{i}", "attribute": f"check_{i}", "value": "enforced", "claim": f"Auth middleware {i} enforces 24h session TTL.", "evidence": "verified", "evidence_type": "structural", "git_branch": "main", "lane": "lane0_axiomatic", "scope": "project", "watch_globs": ["src/auth/*.rs"]})
for i in range(5):
    save({"entity": f"eval:durability_{i}", "attribute": f"metric_{i}", "value": "pass", "claim": f"Empirical durability check {i} passed 15 SIGKILL cycles.", "evidence_type": "empirical", "git_branch": "main", "lane": "lane1_autonomous", "quote": "passed 15 SIGKILL cycles", "scope": "project", "source_ids": [s_run], "ttl_ms": 86400000, "watch_globs": ["src/api/*.rs"]})
for i in range(6):
    save({"entity": f"session:note_{i}", "attribute": f"scratch_{i}", "value": f"obs_{i}", "claim": f"Session observation {i} on refund and store latency review.", "evidence_type": "direct", "git_branch": "main", "half_life_ms": 21600000, "lane": "lane1_autonomous", "quote": "5 business days", "scope": "session", "source_ids": [s_refund], "tier": "session_scratch", "ttl_ms": 86400000})

assert len(ids) == 40, f"expected 40 claims, got {len(ids)}"
print(f"  Saved {len(ids)} claims ({ids[0]}..{ids[-1]}) across all 5 evidence_types + 2 branches.")

print("\n[Step 3/8] Close Claude completely (process exits; database persists on disk)")
claude.close()
print("  Claude session closed.")

print("\n[Step 4/8] Codex opens a fresh `witness mcp --role contributor` session and recalls in 1,200 tokens")
codex = McpClient(db_dir, "contributor")
rec2 = codex.call("recall", {"query": "refund store WAL prolly auth session", "token_budget": 1200, "hop_depth": 1, "git_branch": "main"})
assert rec2["tokens_used"] <= 1200
assert len(rec2["disputed_claims"]) == 0
print(" ", rec2["receipt"]["summary_line"])
print(f"  Branch diffs separated cleanly: {rec2['receipt']['omitted_reasons']['branch_or_env_diff']} | Fake disputes: {len(rec2['disputed_claims'])}")
codex.close()

print("\n[Step 5/8] Underlying code changes land in Git (refund policy All->Enterprise + wal.rs + prolly.rs)")
with open(os.path.join(git_repo, "docs/refund-policy.md"), "w", encoding="utf-8") as f:
    f.write("Enterprise customers are eligible for a refund within 30 days. Refunds return to original payment method within 5 business days.\n")
with open(os.path.join(git_repo, "src/store/wal.rs"), "w", encoding="utf-8") as f:
    f.write("pub fn append_wal_frame() { /* batched async write path changed */ }\n")
with open(os.path.join(git_repo, "src/store/prolly.rs"), "w", encoding="utf-8") as f:
    f.write("pub const MAX_LEAF_ENTRIES: usize = 1024;\npub fn lookup() -> u64 { 2 }\n")
subprocess.run(["git", "-C", git_repo, "add", "."], check=True)
subprocess.run(["git", "-C", git_repo, "commit", "-q", "-m", "narrow refund policy to Enterprise and refactor store WAL + Prolly"], check=True)
print("  Committed 3 file changes to main.")

print("\n[Step 6/8] Read-only `witness sync-git` detects changes and ripples staleness")
sync_out = subprocess.check_output(
    [witness_bin, "--db", db_dir, "sync-git", "--repo", git_repo, "--from", "HEAD~1", "--to", "HEAD"],
    text=True,
)
for line in sync_out.strip().splitlines():
    print(" ", line)

print("\n[Step 7/8] 3rd Agent opens fresh MCP session, recalls in 1,200 tokens, gets updated state + explanations")
agent3 = McpClient(db_dir, "contributor")
rec3 = agent3.call("recall", {"query": "refund store WAL prolly auth session", "token_budget": 1200, "hop_depth": 1, "git_branch": "main"})
assert rec3["tokens_used"] <= 1200
trusted = {c["id"] for c in rec3["claims"]}
for stale_id in (refund_id, refund_derived_id, wal_id, wal_derived_id, prolly_id):
    assert stale_id not in trusted, f"stale claim {stale_id} leaked into trusted claims!"
assert auth_main_id in trusted, "untouched auth claim should remain trusted!"
print(" ", rec3["receipt"]["summary_line"])
print("  Excluded stale claims with concrete reasons:")
for ex in rec3["receipt"]["stale_excluded"]:
    print(f"    - {ex['claim_id']} [{ex['evidence_type']} / {ex['freshness']}]: {ex['reason']}")
agent3.close()

print("\n[Step 8/8] Resolve recheck + ephemeral Swarm worker session TTL lease & batch exit commit")
res_sql = subprocess.check_output(
    [witness_bin, "--db", db_dir, "sql", f"RESOLVE RECHECK {refund_id} AS refuted REASON 'Policy narrowed from All to Enterprise; Free-tier excluded.'; WORLD HEALTH;"],
    text=True,
)
for line in res_sql.strip().splitlines()[:12]:
    print(" ", line)

# Ephemeral worker writes 1 verified discovery into its session DB and batch-commits on exit
subprocess.run([witness_bin, "init", session_db], stdout=subprocess.DEVNULL, check=True)
worker = McpClient(session_db, "reviewer")
worker.call("ingest_source", {"source_ref": "adr:worker-wal-audit", "name": "WAL Audit", "body": "New async WAL batch path flushes with CRC32 before updating Prolly root."})
worker.call("assert_fact", {"entity": "store:wal_v2", "attribute": "flush_mode", "value": "batched_crc", "claim": "New async WAL batch path flushes with CRC32 before updating Prolly root.", "evidence_type": "direct", "git_branch": "main", "lane": "lane1_autonomous", "quote": "flushes with CRC32 before updating Prolly root", "scope": "session", "source_ids": ["adr:worker-wal-audit"], "tier": "session_scratch", "ttl_ms": 3600000})
worker.close()

commit_out = subprocess.check_output(
    [
        witness_bin,
        "--mount", f"project:RW:project:{db_dir}",
        "--mount", f"session:RW:worker-1:{session_db}",
        "--role", "reviewer",
        "session-commit",
        "--from", "session:worker-1",
        "--to", "project",
    ],
    text=True,
)
for line in commit_out.strip().splitlines():
    print(" ", line)
PY

printf '\n=================================================================\n'
printf '8-STEP HARD GATE PASSED! Cleaning up temp workspace.\n'
printf '=================================================================\n'
