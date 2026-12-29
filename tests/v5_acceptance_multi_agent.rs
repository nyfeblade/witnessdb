//! Target P0 Multi-Agent Acceptance Test:
//!   1. Agent 1 (**Claude**) spawns real `witness mcp --role reviewer` and saves **40 evidence-backed
//!      claims** across all 5 `evidence_type`s (`direct`, `derived`, `structural`, `empirical`,
//!      `declared`) plus `feature/auth` vs `main` branch-tagged claims.
//!   2. **Close Claude** (terminate OS process cleanly).
//!   3. Agent 2 (**Codex**) spawns a fresh `witness mcp --role contributor` on the same DB and runs
//!      `recall(..., token_budget = 1200)` — verifying strict 1,200-token packing, 5-bucket
//!      `RecallReceipt`, zero fake branch disputes, and zero stale exclusions.
//!   4. **Edit underlying code in the real Git repo & commit** (touching a `direct` policy clause,
//!      a file under `src/store/` matching `structural` globs, and `src/store/prolly.rs` watched by
//!      `empirical` claims) and run read-only `witness sync-git` — flagging affected `direct`,
//!      `structural`, `empirical`, and downstream `derived` claims as `freshness = stale`, while
//!      keeping `declared` invariants `freshness = current`.
//!   5. **3rd Agent** opens a fresh `witness mcp` process and runs `recall(..., token_budget = 1200)` —
//!      receiving updated trusted state, stale claims excluded from `claims` and itemized in
//!      `receipt.stale_excluded` with concrete clause/glob/upstream explanations!

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use witnessdb::json::Json;

fn unique_tmp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "witness_accept_{}_{}_{}",
        tag,
        std::process::id(),
        nanos
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(repo)
        .args(args)
        .output()
        .expect("git failed");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

struct McpSession {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: i64,
}

impl McpSession {
    fn spawn(db_dir: &Path, role: &str) -> Self {
        let bin = env!("CARGO_BIN_EXE_witness");
        let mut child = Command::new(bin)
            .args(["--db", &db_dir.to_string_lossy(), "--role", role, "mcp"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn witness mcp");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut s = Self {
            child,
            stdin,
            stdout,
            next_id: 1,
        };
        let init = s.rpc(
            "initialize",
            Json::obj(vec![
                ("capabilities", Json::obj(vec![])),
                (
                    "clientInfo",
                    Json::obj(vec![("name", Json::str("test")), ("version", Json::str("1"))]),
                ),
                ("protocolVersion", Json::str("2024-11-05")),
            ]),
        );
        assert!(init.get("result").is_some(), "mcp init failed: {:?}", init);
        s
    }

    fn rpc(&mut self, method: &str, params: Json) -> Json {
        let id = self.next_id;
        self.next_id += 1;
        let req = Json::obj(vec![
            ("id", Json::Int(id)),
            ("jsonrpc", Json::str("2.0")),
            ("method", Json::str(method)),
            ("params", params),
        ]);
        writeln!(self.stdin, "{}", req.to_compact_string()).unwrap();
        self.stdin.flush().unwrap();
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).unwrap();
        assert!(n > 0, "unexpected EOF from witness mcp");
        Json::parse(line.trim()).unwrap()
    }

    fn call_tool(&mut self, name: &str, arguments: Json) -> Json {
        let resp = self.rpc(
            "tools/call",
            Json::obj(vec![("arguments", arguments), ("name", Json::str(name))]),
        );
        let res = resp.get("result").expect("missing MCP result");
        let is_err = res.get("isError").and_then(|v| v.as_bool()).unwrap_or(true);
        let text = res
            .get("content")
            .unwrap()
            .as_array()
            .unwrap()[0]
            .get("text")
            .unwrap()
            .as_str()
            .unwrap();
        assert!(!is_err, "MCP tool '{}' failed: {}", name, text);
        Json::parse(text).unwrap()
    }

    fn close(mut self) {
        drop(self.stdin);
        let status = self.child.wait().unwrap();
        assert!(status.success(), "witness mcp exited with {:?}", status);
    }
}

#[test]
fn acceptance_claude_40_claims_close_codex_1200_tokens_code_edit_third_agent_receipt() {
    let root = unique_tmp_dir("multi_agent");
    let repo = root.join("repo");
    let db_dir = root.join("witnessdb");
    fs::create_dir_all(repo.join("docs")).unwrap();
    fs::create_dir_all(repo.join("src/store")).unwrap();
    fs::create_dir_all(repo.join("src/auth")).unwrap();
    fs::create_dir_all(repo.join("src/api")).unwrap();

    // Initialize real Git repo with initial source files
    git(&repo, &["init", "-b", "main"]);
    git(&repo, &["config", "user.name", "Test Dev"]);
    git(&repo, &["config", "user.email", "dev@example.com"]);

    let refund_v1 = "All customers are eligible for a refund within 30 days. Refunds return to original payment method within 5 business days.\n";
    let auth_v1 = "pub const SESSION_TTL_HOURS: u64 = 24;\npub const TOKEN_FORMAT: &str = \"cookie\";\npub const REQUIRE_HTTPS: bool = true;\n";
    let api_v1 = "pub const API_PREFIX: &str = \"/v1\";\npub const MAX_PAGE_SIZE: usize = 100;\npub const RATE_LIMIT_RPM: u32 = 600;\n";
    let wal_v1 = "pub fn append_wal_frame() { /* crc + fsync before prolly commit */ }\n";
    let prolly_v1 = "pub const MAX_LEAF_ENTRIES: usize = 512;\npub fn lookup() -> u64 { 1 }\n";

    fs::write(repo.join("docs/refund-policy.md"), refund_v1).unwrap();
    fs::write(repo.join("src/auth/session.rs"), auth_v1).unwrap();
    fs::write(repo.join("src/api/routes.rs"), api_v1).unwrap();
    fs::write(repo.join("src/store/wal.rs"), wal_v1).unwrap();
    fs::write(repo.join("src/store/prolly.rs"), prolly_v1).unwrap();

    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "initial codebase"]);
    let c1 = git(&repo, &["rev-parse", "--short=12", "HEAD"]);

    // =========================================================================
    // PHASE 1: Claude connects over real `witness mcp` and saves 40 claims!
    // =========================================================================
    let mut saved_ids: Vec<String> = Vec::new();
    let refund_direct_id: String;
    let refund_derived_id: String;
    let wal_struct_id: String;
    let wal_derived_id: String;
    let prolly_empirical_id: String;
    let declared_no_ssh_id: String;
    let auth_unchanged_id: String;

    {
        let mut claude = McpSession::spawn(&db_dir, "reviewer");

        // Ingest canonical `repo:` sources + `run:` empirical test output
        let s_refund = format!("repo:docs/refund-policy.md@{}", c1);
        let s_auth = format!("repo:src/auth/session.rs@{}", c1);
        let s_api = format!("repo:src/api/routes.rs@{}", c1);
        let s_run = "run:cargo-bench-2026-12-29".to_string();

        claude.call_tool(
            "ingest_source",
            Json::obj(vec![
                ("body", Json::str(refund_v1)),
                ("name", Json::str("docs/refund-policy.md")),
                ("source_ref", Json::str(&s_refund)),
            ]),
        );
        claude.call_tool(
            "ingest_source",
            Json::obj(vec![
                ("body", Json::str(auth_v1)),
                ("name", Json::str("src/auth/session.rs")),
                ("source_ref", Json::str(&s_auth)),
            ]),
        );
        claude.call_tool(
            "ingest_source",
            Json::obj(vec![
                ("body", Json::str(api_v1)),
                ("name", Json::str("src/api/routes.rs")),
                ("source_ref", Json::str(&s_api)),
            ]),
        );
        claude.call_tool(
            "ingest_source",
            Json::obj(vec![
                (
                    "body",
                    Json::str("Prolly tree cold lookup median is 280 microseconds across 512-entry leaves. Store WAL durability passed 15 SIGKILL cycles."),
                ),
                ("name", Json::str("cargo bench output")),
                ("source_ref", Json::str(&s_run)),
            ]),
        );

        let save = |claude: &mut McpSession, args: Json, ids: &mut Vec<String>| -> String {
            let out = claude.call_tool("assert_fact", args);
            let id = out.get("id").unwrap().as_str().unwrap().to_string();
            ids.push(id.clone());
            id
        };

        // (1-4) 4 `declared` human invariants (immune to Git/source/TTL drift!)
        declared_no_ssh_id = save(
            &mut claude,
            Json::obj(vec![
                ("attribute", Json::str("sync_protocol")),
                ("claim", Json::str("Multi-machine delta sync is HTTPS-only with zero SSH anywhere.")),
                ("entity", Json::str("invariant:sync")),
                ("evidence", Json::str("declared")),
                ("evidence_type", Json::str("declared")),
                ("lane", Json::str("lane0_axiomatic")),
                ("scope", Json::str("global")),
                ("tier", Json::str("pinned")),
                ("value", Json::str("https_only")),
            ]),
            &mut saved_ids,
        );
        for (idx, (e, a, claim)) in [
            ("invariant:rust", "crates", "Keep pure Rust with zero external crates for P0 and P1."),
            ("invariant:git", "mode", "Git integration is strictly read-only listening via sync-git."),
            ("invariant:recall", "budget", "Token-budgeted recall never exceeds FIT N TOKENS."),
        ]
        .iter()
        .enumerate()
        {
            save(
                &mut claude,
                Json::obj(vec![
                    ("attribute", Json::str(*a)),
                    ("claim", Json::str(*claim)),
                    ("entity", Json::str(*e)),
                    ("evidence", Json::str("declared")),
                    ("evidence_type", Json::str("declared")),
                    ("lane", Json::str("lane0_axiomatic")),
                    ("scope", Json::str("global")),
                    ("tier", Json::str("pinned")),
                    ("value", Json::str(format!("rule_{}", idx))),
                ]),
                &mut saved_ids,
            );
        }

        // (5) `direct` refund policy claim (will become STALE on "All" -> "Enterprise"!)
        refund_direct_id = save(
            &mut claude,
            Json::obj(vec![
                ("attribute", Json::str("refund_scope")),
                ("claim", Json::str("All customers are eligible for a refund within 30 days.")),
                ("entity", Json::str("policy:refund")),
                ("evidence_type", Json::str("direct")),
                ("git_branch", Json::str("main")),
                ("lane", Json::str("lane1_autonomous")),
                ("quote", Json::str("eligible for a refund within 30 days")),
                ("scope", Json::str("project")),
                ("source_ids", Json::Array(vec![Json::str(&s_refund)])),
                ("value", Json::str("all_customers")),
            ]),
            &mut saved_ids,
        );

        // (6) `derived` claim from refund_direct_id (will cascade STALE!)
        refund_derived_id = save(
            &mut claude,
            Json::obj(vec![
                ("attribute", Json::str("refund_eligible")),
                ("claim", Json::str("Free-tier Customer X qualifies for a 30-day refund.")),
                ("derived_from", Json::Array(vec![Json::str(&refund_direct_id)])),
                ("entity", Json::str("customer:x")),
                ("evidence_type", Json::str("derived")),
                ("git_branch", Json::str("main")),
                ("lane", Json::str("lane0_axiomatic")),
                ("scope", Json::str("project")),
                ("value", Json::str("true")),
            ]),
            &mut saved_ids,
        );

        // (7) `structural` claim watching `src/store/**` (will turn STALE when wal.rs changes!)
        wal_struct_id = save(
            &mut claude,
            Json::obj(vec![
                ("attribute", Json::str("wal_flush_invariant")),
                ("claim", Json::str("All write paths in src/store/ append CRC-checked WAL frames before Prolly commit.")),
                ("entity", Json::str("store:architecture")),
                ("evidence", Json::str("verified")),
                ("evidence_type", Json::str("structural")),
                ("git_branch", Json::str("main")),
                ("lane", Json::str("lane0_axiomatic")),
                ("scope", Json::str("project")),
                ("value", Json::str("wal_first")),
                ("watch_globs", Json::Array(vec![Json::str("src/store/**")])),
            ]),
            &mut saved_ids,
        );

        // (8) `derived` claim depending on `structural` wal_struct_id (must cascade STALE!)
        wal_derived_id = save(
            &mut claude,
            Json::obj(vec![
                ("attribute", Json::str("crash_recovery_guarantee")),
                ("claim", Json::str("Crash recovery can replay src/store/ WAL tail safely after SIGKILL.")),
                ("derived_from", Json::Array(vec![Json::str(&wal_struct_id)])),
                ("entity", Json::str("store:durability")),
                ("evidence_type", Json::str("derived")),
                ("git_branch", Json::str("main")),
                ("lane", Json::str("lane0_axiomatic")),
                ("scope", Json::str("project")),
                ("value", Json::str("wal_replay_safe")),
            ]),
            &mut saved_ids,
        );

        // (9) `empirical` benchmark claim watching `src/store/prolly.rs` (will turn STALE when prolly.rs changes!)
        prolly_empirical_id = save(
            &mut claude,
            Json::obj(vec![
                ("attribute", Json::str("lookup_latency_us")),
                ("claim", Json::str("Prolly tree cold lookup median is 280 microseconds across 512-entry leaves.")),
                ("entity", Json::str("store:prolly_bench")),
                ("evidence_type", Json::str("empirical")),
                ("git_branch", Json::str("main")),
                ("lane", Json::str("lane1_autonomous")),
                ("quote", Json::str("Prolly tree cold lookup median is 280 microseconds")),
                ("scope", Json::str("project")),
                ("source_ids", Json::Array(vec![Json::str(&s_run)])),
                ("ttl_ms", Json::Int(86_400_000)),
                ("value", Json::str("280")),
                ("watch_globs", Json::Array(vec![Json::str("src/store/prolly.rs")])),
            ]),
            &mut saved_ids,
        );

        // (10-11) Cross-branch claims on the SAME `(auth:session, token_format)`: `main` vs `feature/auth`!
        //         MUST classify as `branch_diff`, NEVER raising a fake dispute!
        auth_unchanged_id = save(
            &mut claude,
            Json::obj(vec![
                ("attribute", Json::str("token_format")),
                ("claim", Json::str("Auth sessions on main use cookie token format with 24h TTL.")),
                ("entity", Json::str("auth:session")),
                ("evidence_type", Json::str("direct")),
                ("git_branch", Json::str("main")),
                ("lane", Json::str("lane1_autonomous")),
                ("quote", Json::str("TOKEN_FORMAT: &str = \"cookie\"")),
                ("scope", Json::str("project")),
                ("source_ids", Json::Array(vec![Json::str(&s_auth)])),
                ("value", Json::str("cookie")),
            ]),
            &mut saved_ids,
        );
        save(
            &mut claude,
            Json::obj(vec![
                ("attribute", Json::str("token_format")),
                ("claim", Json::str("Auth sessions on feature/auth experiment with stateless JWT tokens.")),
                ("entity", Json::str("auth:session")),
                ("evidence_type", Json::str("direct")),
                ("git_branch", Json::str("feature/auth")),
                ("lane", Json::str("lane1_autonomous")),
                ("quote", Json::str("SESSION_TTL_HOURS: u64 = 24")),
                ("scope", Json::str("project")),
                ("source_ids", Json::Array(vec![Json::str(&s_auth)])),
                ("value", Json::str("jwt")),
            ]),
            &mut saved_ids,
        );

        // (12-40) Remaining 29 evidence-backed claims across `direct`, `structural`, `empirical`,
        //         `derived`, and `session_scratch` to reach EXACTLY 40 claims!
        for i in 0..12 {
            save(
                &mut claude,
                Json::obj(vec![
                    ("attribute", Json::str(format!("endpoint_rule_{}", i))),
                    ("claim", Json::str(format!("API endpoint {} uses /v1 prefix and 100 max page size.", i))),
                    ("entity", Json::str(format!("api:service_{}", i))),
                    ("evidence_type", Json::str("direct")),
                    ("git_branch", Json::str("main")),
                    ("lane", Json::str("lane1_autonomous")),
                    ("quote", Json::str("API_PREFIX: &str = \"/v1\"")),
                    ("scope", Json::str("project")),
                    ("source_ids", Json::Array(vec![Json::str(&s_api)])),
                    ("value", Json::str(format!("v1_{}", i))),
                ]),
                &mut saved_ids,
            );
        }
        for i in 0..6 {
            save(
                &mut claude,
                Json::obj(vec![
                    ("attribute", Json::str(format!("auth_check_{}", i))),
                    ("claim", Json::str(format!("Auth middleware {} enforces HTTPS and 24h session TTL.", i))),
                    ("entity", Json::str(format!("auth:guard_{}", i))),
                    ("evidence", Json::str("verified")),
                    ("evidence_type", Json::str("structural")),
                    ("git_branch", Json::str("main")),
                    ("lane", Json::str("lane0_axiomatic")),
                    ("scope", Json::str("project")),
                    ("value", Json::str("enforced")),
                    ("watch_globs", Json::Array(vec![Json::str("src/auth/*.rs")])),
                ]),
                &mut saved_ids,
            );
        }
        for i in 0..5 {
            save(
                &mut claude,
                Json::obj(vec![
                    ("attribute", Json::str(format!("bench_metric_{}", i))),
                    ("claim", Json::str(format!("Empirical durability check {} passed 15 SIGKILL cycles.", i))),
                    ("entity", Json::str(format!("eval:durability_{}", i))),
                    ("evidence_type", Json::str("empirical")),
                    ("git_branch", Json::str("main")),
                    ("lane", Json::str("lane1_autonomous")),
                    ("quote", Json::str("passed 15 SIGKILL cycles")),
                    ("scope", Json::str("project")),
                    ("source_ids", Json::Array(vec![Json::str(&s_run)])),
                    ("ttl_ms", Json::Int(86_400_000)),
                    ("value", Json::str("pass")),
                    ("watch_globs", Json::Array(vec![Json::str("src/api/*.rs")])),
                ]),
                &mut saved_ids,
            );
        }
        for i in 0..6 {
            save(
                &mut claude,
                Json::obj(vec![
                    ("attribute", Json::str(format!("scratch_note_{}", i))),
                    ("claim", Json::str(format!("Session observation {} for refund and store latency review.", i))),
                    ("entity", Json::str(format!("session:note_{}", i))),
                    ("evidence_type", Json::str("direct")),
                    ("git_branch", Json::str("main")),
                    ("half_life_ms", Json::Int(21_600_000)),
                    ("lane", Json::str("lane1_autonomous")),
                    ("quote", Json::str("5 business days")),
                    ("scope", Json::str("session")),
                    ("source_ids", Json::Array(vec![Json::str(&s_refund)])),
                    ("tier", Json::str("session_scratch")),
                    ("ttl_ms", Json::Int(86_400_000)),
                    ("value", Json::str(format!("obs_{}", i))),
                ]),
                &mut saved_ids,
            );
        }

        assert_eq!(saved_ids.len(), 40, "Claude must save exactly 40 evidence-backed claims");

        // =====================================================================
        // PHASE 2: Close Claude completely!
        // =====================================================================
        claude.close();
    }

    // =========================================================================
    // PHASE 3: Codex opens a fresh MCP process and recalls strictly in 1,200 tokens!
    // =========================================================================
    {
        let mut codex = McpSession::spawn(&db_dir, "contributor");
        let rec = codex.call_tool(
            "recall",
            Json::obj(vec![
                ("git_branch", Json::str("main")),
                ("hop_depth", Json::Int(1)),
                ("query", Json::str("refund store WAL prolly auth session")),
                ("token_budget", Json::Int(1200)),
            ]),
        );

        let tokens_used = rec.get("tokens_used").unwrap().as_i64().unwrap();
        assert!(tokens_used > 0 && tokens_used <= 1200, "budget violated: {}", tokens_used);

        let receipt = rec.get("receipt").unwrap();
        assert_eq!(receipt.get("token_budget").unwrap().as_i64(), Some(1200));
        assert_eq!(receipt.get("tokens_used").unwrap().as_i64(), Some(tokens_used));
        assert_eq!(receipt.get("stale_excluded_count").unwrap().as_i64(), Some(0));
        assert!(receipt.get("omitted_reasons").unwrap().get("branch_or_env_diff").unwrap().as_i64().unwrap() >= 1);
        assert!(receipt.get("buckets").unwrap().get("pinned").unwrap().get("tokens").unwrap().as_i64().unwrap() > 0);
        assert!(receipt.get("buckets").unwrap().get("verified").unwrap().get("tokens").unwrap().as_i64().unwrap() > 0);
        assert!(rec.get("disputed_claims").unwrap().as_array().unwrap().is_empty(), "feature/auth vs main must NOT raise fake disputes!");

        let verified_ids: Vec<&str> = rec
            .get("claims")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|c| c.get("id").and_then(|v| v.as_str()))
            .collect();
        assert!(
            verified_ids.contains(&refund_direct_id.as_str()),
            "Codex should recall fresh refund claim ({}); got verified_ids={:?}, receipt={}, pinned={:?}",
            refund_direct_id,
            verified_ids,
            receipt.get("summary_line").and_then(|v| v.as_str()).unwrap_or(""),
            rec.get("pinned_rules").unwrap()
        );
        assert!(verified_ids.contains(&wal_struct_id.as_str()), "Codex should recall fresh structural WAL claim");
        assert!(verified_ids.contains(&prolly_empirical_id.as_str()), "Codex should recall fresh empirical Prolly claim");

        codex.close();
    }

    // =========================================================================
    // PHASE 4: Edit underlying code in the real Git repo & run read-only `witness sync-git`!
    // =========================================================================
    fs::write(
        repo.join("docs/refund-policy.md"),
        "Enterprise customers are eligible for a refund within 30 days. Refunds return to original payment method within 5 business days.\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/store/wal.rs"),
        "pub fn append_wal_frame() { /* batched async write path changed */ }\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/store/prolly.rs"),
        "pub const MAX_LEAF_ENTRIES: usize = 1024;\npub fn lookup() -> u64 { 2 }\n",
    )
    .unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "narrow refund policy to Enterprise and refactor store WAL + Prolly"]);

    let bin = env!("CARGO_BIN_EXE_witness");
    let sync_out = Command::new(bin)
        .args([
            "--db",
            &db_dir.to_string_lossy(),
            "--json",
            "sync-git",
            "--repo",
            &repo.to_string_lossy(),
            "--from",
            "HEAD~1",
            "--to",
            "HEAD",
        ])
        .output()
        .expect("witness sync-git failed");
    assert!(
        sync_out.status.success(),
        "sync-git stderr: {}",
        String::from_utf8_lossy(&sync_out.stderr)
    );
    let sync_json = Json::parse(std::str::from_utf8(&sync_out.stdout).unwrap()).unwrap();
    assert!(sync_json.get("total_needs_recheck").unwrap().as_i64().unwrap() >= 3);
    assert!(sync_json.get("total_cascaded_stale").unwrap().as_i64().unwrap() >= 2);
    let glob_invs = sync_json.get("glob_invalidated").unwrap().as_array().unwrap();
    assert!(
        glob_invs.iter().any(|g| g.get("assertion_id").and_then(|v| v.as_str()) == Some(&wal_struct_id)),
        "structural WAL claim not invalidated by sync-git: {:?}",
        glob_invs
    );
    assert!(
        glob_invs.iter().any(|g| g.get("assertion_id").and_then(|v| v.as_str()) == Some(&prolly_empirical_id)),
        "empirical Prolly claim not invalidated by sync-git: {:?}",
        glob_invs
    );

    // =========================================================================
    // PHASE 5: 3rd Agent opens fresh MCP process, recalls in 1,200 tokens, gets
    //          updated state + explicit stale exclusions & explanations!
    // =========================================================================
    {
        let mut agent3 = McpSession::spawn(&db_dir, "contributor");
        let rec3 = agent3.call_tool(
            "recall",
            Json::obj(vec![
                ("git_branch", Json::str("main")),
                ("hop_depth", Json::Int(1)),
                ("query", Json::str("refund store WAL prolly auth session")),
                ("token_budget", Json::Int(1200)),
            ]),
        );

        let tokens_used = rec3.get("tokens_used").unwrap().as_i64().unwrap();
        assert!(tokens_used <= 1200, "3rd agent budget violated: {}", tokens_used);

        // Trusted `claims` MUST NOT contain any of the stale direct/structural/empirical/derived claims!
        let trusted_ids: Vec<&str> = rec3
            .get("claims")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|c| c.get("id").and_then(|v| v.as_str()))
            .collect();
        for stale_id in [
            &refund_direct_id,
            &refund_derived_id,
            &wal_struct_id,
            &wal_derived_id,
            &prolly_empirical_id,
        ] {
            assert!(
                !trusted_ids.contains(&stale_id.as_str()),
                "stale claim {} leaked into trusted verified claims!",
                stale_id
            );
        }

        // Unchanged `auth:session` claim on `main` stays `verified + current`!
        assert!(
            trusted_ids.contains(&auth_unchanged_id.as_str()),
            "unchanged auth claim should remain in trusted claims: {:?}",
            trusted_ids
        );

        // `declared` invariant stayed immune (`freshness=current` in `pinned_rules`)!
        let pinned = rec3.get("pinned_rules").unwrap().as_array().unwrap();
        assert!(
            pinned.iter().any(|p| p.get("id").and_then(|v| v.as_str()) == Some(&declared_no_ssh_id)
                && p.get("freshness").and_then(|v| v.as_str()) == Some("current")),
            "declared invariant should remain pinned + current"
        );

        // `receipt.stale_excluded` MUST explicitly explain EVERY affected + derived claim!
        let receipt3 = rec3.get("receipt").unwrap();
        let stale_excl = receipt3.get("stale_excluded").unwrap().as_array().unwrap();
        assert!(
            stale_excl.len() >= 5,
            "expected >=5 stale exclusions (direct + structural + empirical + 2 derived), got {:?}",
            stale_excl
        );

        let find_excl = |id: &str| {
            stale_excl
                .iter()
                .find(|s| s.get("claim_id").and_then(|v| v.as_str()) == Some(id))
                .unwrap_or_else(|| panic!("claim {} missing from receipt.stale_excluded: {:?}", id, stale_excl))
        };
        assert!(find_excl(&refund_direct_id)
            .get("reason")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .contains("\"All\" -> \"Enterprise\""));
        assert_eq!(
            find_excl(&refund_derived_id)
                .get("evidence_type")
                .and_then(|v| v.as_str()),
            Some("derived")
        );
        assert!(find_excl(&wal_struct_id)
            .get("reason")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .contains("src/store/wal.rs"));
        assert_eq!(
            find_excl(&wal_derived_id)
                .get("evidence_type")
                .and_then(|v| v.as_str()),
            Some("derived")
        );
        assert!(find_excl(&prolly_empirical_id)
            .get("reason")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .contains("src/store/prolly.rs"));

        eprintln!(
            "[v5_acceptance_multi_agent] 3rd-agent receipt: {}",
            receipt3.get("summary_line").unwrap().as_str().unwrap()
        );
        agent3.close();
    }

    let _ = fs::remove_dir_all(&root);
}
