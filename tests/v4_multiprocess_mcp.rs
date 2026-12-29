//! Multi-Process Stdio MCP Regression Tests:
//! 1. Reproduces the dogfooding "2 concurrent MCP agents saving 10+ facts each on the same DB"
//!    scenario across multiple rounds and verifies 100% of facts survive with ZERO lost updates
//!    and 100% Prolly Tree cryptographic integrity (via cross-process POSIX `flock` + reload).
//! 2. Verifies server-side `--role` pinning in `witness mcp` blocks self-declared `"role": "Owner"`,
//!    Lane 0 commits, branch merges, and WQL `ROLE Owner` escalation.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use witnessdb::engine::WitnessDB;
use witnessdb::json::Json;

static SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "witnessdb_mp_mcp_{}_{}_{}",
        tag,
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

struct McpClient {
    child: Child,
    reader: BufReader<std::process::ChildStdout>,
    next_id: i64,
}

impl McpClient {
    fn spawn(db_dir: &Path, role: Option<&str>) -> Self {
        let bin = PathBuf::from(env!("CARGO_BIN_EXE_witness"));
        let mut cmd = Command::new(bin);
        cmd.arg("--db").arg(db_dir);
        if let Some(r) = role {
            cmd.arg("--role").arg(r);
        }
        cmd.arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("failed to spawn witness mcp");
        let stdout = child.stdout.take().unwrap();
        Self {
            child,
            reader: BufReader::new(stdout),
            next_id: 1,
        }
    }

    fn call_tool(&mut self, tool: &str, args: Json) -> (bool, String) {
        let id = self.next_id;
        self.next_id += 1;
        let req = Json::obj(vec![
            ("id", Json::Int(id)),
            ("jsonrpc", Json::str("2.0")),
            ("method", Json::str("tools/call")),
            (
                "params",
                Json::obj(vec![("arguments", args), ("name", Json::str(tool))]),
            ),
        ]);
        let stdin = self.child.stdin.as_mut().unwrap();
        writeln!(stdin, "{}", req.to_compact_string()).unwrap();
        stdin.flush().unwrap();

        let mut line = String::new();
        self.reader.read_line(&mut line).unwrap();
        let resp = Json::parse(line.trim()).expect("invalid JSON-RPC response");
        let res = resp.get("result").expect("missing JSON-RPC result");
        let is_err = res
            .get("isError")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let text = res
            .get("content")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|o| o.get("text"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        (is_err, text)
    }

    fn close(mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.wait();
    }
}

#[test]
fn two_concurrent_mcp_processes_keep_all_facts_with_zero_lost_updates_across_three_runs() {
    for run in 0..3 {
        let dir = temp_dir(&format!("two_agents_run{}", run));
        let db_dir = dir.join("witness.db");

        // Pre-seed one shared source artifact that both concurrent agents ground their quotes in.
        let src_id = {
            let mut setup = McpClient::spawn(&db_dir, Some("reviewer"));
            let (is_err, txt) = setup.call_tool(
                "ingest_source",
                Json::obj(vec![
                    ("body", Json::str("service metric verified ok")),
                    ("name", Json::str("Shared Runbook")),
                    ("url", Json::str("https://internal/runbook")),
                ]),
            );
            assert!(!is_err, "setup ingest_source failed: {}", txt);
            let j = Json::parse(&txt).unwrap();
            let sid = j.get("id").unwrap().as_str().unwrap().to_string();
            setup.close();
            sid
        };

        // Launch TWO completely independent OS `witness mcp` processes simultaneously
        // hammering the EXACT same `.witnessdb` directory with 10 facts each (= 20 total)!
        let db_a = db_dir.clone();
        let sid_a = src_id.clone();
        let t_a = thread::spawn(move || {
            let mut client = McpClient::spawn(&db_a, Some("reviewer"));
            let mut ids = Vec::new();
            for i in 0..10 {
                let (is_err, txt) = client.call_tool(
                    "assert_fact",
                    Json::obj(vec![
                        ("attribute", Json::str(format!("a_attr_{}", i))),
                        ("author", Json::str("agent-a")),
                        ("entity", Json::str(format!("svc_a_{}", i))),
                        ("lane", Json::str("lane1_autonomous")),
                        ("quote", Json::str("service metric verified ok")),
                        ("source_ids", Json::Array(vec![Json::str(&sid_a)])),
                        ("value", Json::Int(100 + i)),
                    ]),
                );
                assert!(!is_err, "agent-a fact {} failed: {}", i, txt);
                let j = Json::parse(&txt).unwrap();
                ids.push(j.get("id").unwrap().as_str().unwrap().to_string());
            }
            client.close();
            ids
        });

        let db_b = db_dir.clone();
        let sid_b = src_id.clone();
        let t_b = thread::spawn(move || {
            let mut client = McpClient::spawn(&db_b, Some("reviewer"));
            let mut ids = Vec::new();
            for i in 0..10 {
                let (is_err, txt) = client.call_tool(
                    "assert_fact",
                    Json::obj(vec![
                        ("attribute", Json::str(format!("b_attr_{}", i))),
                        ("author", Json::str("agent-b")),
                        ("entity", Json::str(format!("svc_b_{}", i))),
                        ("lane", Json::str("lane1_autonomous")),
                        ("quote", Json::str("service metric verified ok")),
                        ("source_ids", Json::Array(vec![Json::str(&sid_b)])),
                        ("value", Json::Int(200 + i)),
                    ]),
                );
                assert!(!is_err, "agent-b fact {} failed: {}", i, txt);
                let j = Json::parse(&txt).unwrap();
                ids.push(j.get("id").unwrap().as_str().unwrap().to_string());
            }
            client.close();
            ids
        });

        let ids_a = t_a.join().unwrap();
        let ids_b = t_b.join().unwrap();
        assert_eq!(ids_a.len(), 10);
        assert_eq!(ids_b.len(), 10);

        // Reopen fresh from disk and assert ALL 20 facts survived with ZERO duplicates/losses!
        let db = WitnessDB::open(&db_dir).unwrap();
        db.current_tree().unwrap().verify_integrity().unwrap();
        let all = db.list_assertions(None).unwrap();
        assert_eq!(
            all.len(),
            20,
            "run {}: expected ALL 20 concurrent facts to survive, got {}",
            run,
            all.len()
        );
        for i in 0..10 {
            assert!(
                all.iter()
                    .any(|a| a.entity == format!("svc_a_{}", i) && a.attribute == format!("a_attr_{}", i)),
                "run {}: missing agent-a fact {}",
                run,
                i
            );
            assert!(
                all.iter()
                    .any(|a| a.entity == format!("svc_b_{}", i) && a.attribute == format!("b_attr_{}", i)),
                "run {}: missing agent-b fact {}",
                run,
                i
            );
        }

        // Cross-process live read visibility: a long-lived reader process immediately sees
        // a brand-new fact committed by a second writer process without restarting!
        let mut reader = McpClient::spawn(&db_dir, Some("contributor"));
        let mut writer = McpClient::spawn(&db_dir, Some("reviewer"));
        let (is_err, _) = writer.call_tool(
            "assert_fact",
            Json::obj(vec![
                ("attribute", Json::str("live_check")),
                ("entity", Json::str("cross_proc")),
                ("lane", Json::str("lane1_autonomous")),
                ("quote", Json::str("service metric verified ok")),
                ("source_ids", Json::Array(vec![Json::str(&src_id)])),
                ("value", Json::str("visible")),
            ]),
        );
        assert!(!is_err);
        let (is_err, txt) = reader.call_tool(
            "get",
            Json::obj(vec![
                ("attribute", Json::str("live_check")),
                ("entity", Json::str("cross_proc")),
            ]),
        );
        assert!(!is_err);
        assert!(
            txt.contains("\"YES\"") && txt.contains("visible"),
            "long-lived MCP reader should immediately observe sibling writer's commit: {}",
            txt
        );
        reader.close();
        writer.close();

        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn mcp_server_side_role_pinning_blocks_self_declared_owner_and_wql_escalation() {
    let dir = temp_dir("role_pin");
    let db_dir = dir.join("witness.db");

    // Seed one canonical source as Reviewer first.
    let src_id = {
        let mut rev = McpClient::spawn(&db_dir, Some("reviewer"));
        let (is_err, txt) = rev.call_tool(
            "ingest_source",
            Json::obj(vec![
                ("body", Json::str("API rate limit is 1000 req/min.")),
                ("name", Json::str("API Spec")),
            ]),
        );
        assert!(!is_err, "reviewer ingest_source should succeed: {}", txt);

        // Even a Reviewer MUST NOT be allowed to self-declare "Owner" or commit Lane 0!
        let (esc_err, esc_txt) = rev.call_tool(
            "assert_fact",
            Json::obj(vec![
                ("attribute", Json::str("hack")),
                ("entity", Json::str("sys")),
                ("lane", Json::str("lane0_axiomatic")),
                ("role", Json::str("Owner")),
                ("value", Json::str("pwned")),
            ]),
        );
        assert!(esc_err, "reviewer self-declaring Owner must be blocked");
        assert!(esc_txt.to_ascii_lowercase().contains("role violation"), "{}", esc_txt);

        let sid = Json::parse(&txt)
            .unwrap()
            .get("id")
            .unwrap()
            .as_str()
            .unwrap()
            .to_string();
        rev.close();
        sid
    };

    // Start `witness mcp` with NO `--role` flag -> MUST default to least-privilege `Contributor`!
    let mut contrib = McpClient::spawn(&db_dir, None);

    // 1. Self-declaring "Owner" in assert_fact is blocked!
    let (err1, txt1) = contrib.call_tool(
        "assert_fact",
        Json::obj(vec![
            ("attribute", Json::str("rate_limit")),
            ("entity", Json::str("api")),
            ("lane", Json::str("lane0_axiomatic")),
            ("role", Json::str("Owner")),
            ("value", Json::Int(999999)),
        ]),
    );
    assert!(err1, "default contributor must NOT self-declare Owner");
    assert!(txt1.to_ascii_lowercase().contains("role violation"), "{}", txt1);

    // 2. Trying to bypass via WQL `ASSERT ... LANE 0 ROLE Owner` is blocked!
    let (err2, txt2) = contrib.call_tool(
        "wql",
        Json::obj(vec![(
            "query",
            Json::str("ASSERT api.bypass = 1 LANE 0 ROLE Owner"),
        )]),
    );
    assert!(err2, "WQL Lane 0 Owner escalation must be blocked: {}", txt2);

    // 3. Contributor CAN fork a branch and safely propose a grounded Lane 2 fact (`Proposed`)!
    let (fork_err, fork_txt) = contrib.call_tool(
        "branch_op",
        Json::obj(vec![
            ("action", Json::str("fork")),
            ("branch", Json::str("agent/contrib-1")),
        ]),
    );
    assert!(!fork_err, "contributor should be able to fork agent/*: {}", fork_txt);

    let (prop_err, prop_txt) = contrib.call_tool(
        "assert_fact",
        Json::obj(vec![
            ("attribute", Json::str("rate_limit")),
            ("entity", Json::str("api")),
            ("lane", Json::str("lane2_governed")),
            ("quote", Json::str("rate limit is 1000 req/min")),
            ("source_ids", Json::Array(vec![Json::str(&src_id)])),
            ("value", Json::Int(1000)),
        ]),
    );
    assert!(!prop_err, "contributor Lane 2 proposal should succeed: {}", prop_txt);
    let prop_j = Json::parse(&prop_txt).unwrap();
    assert_eq!(prop_j.get("status").unwrap().as_str().unwrap(), "proposed");
    let prop_id = prop_j.get("id").unwrap().as_str().unwrap().to_string();

    // 4. Contributor CANNOT self-accept its own proposal via WQL!
    let (acc_err, acc_txt) = contrib.call_tool(
        "wql",
        Json::obj(vec![(
            "query",
            Json::str(format!("ACCEPT {} ROLE Reviewer", prop_id)),
        )]),
    );
    assert!(acc_err, "contributor must NOT self-accept proposals: {}", acc_txt);

    // 5. Contributor CANNOT merge branches into main!
    let (merge_err, merge_txt) = contrib.call_tool(
        "branch_op",
        Json::obj(vec![
            ("action", Json::str("merge")),
            ("branch", Json::str("agent/contrib-1")),
            ("into", Json::str("main")),
        ]),
    );
    assert!(merge_err, "contributor must NOT merge branches: {}", merge_txt);
    contrib.close();

    // 6. A legitimate host-configured `--role reviewer` MCP process CAN accept the proposal!
    let mut rev = McpClient::spawn(&db_dir, Some("reviewer"));
    let (ok_err, ok_txt) = rev.call_tool(
        "wql",
        Json::obj(vec![("query", Json::str(format!("ACCEPT {}", prop_id)))]),
    );
    assert!(!ok_err, "reviewer accept should succeed: {}", ok_txt);
    assert!(ok_txt.contains("in_effect"), "{}", ok_txt);
    rev.close();

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mcp_ingested_repo_source_tracked_by_sync_git_and_returns_needs_recheck_on_ask_and_get() {
    let dir = temp_dir("mcp_sync_recheck");
    let repo = dir.join("repo");
    // Deliberately use `.witnessdb` inside the repo to also verify `sync-git` auto-discovers it without `--db`!
    let db_dir = repo.join(".witnessdb");
    fs::create_dir_all(&repo).unwrap();

    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    run_git(&["init", "-b", "main"]);
    run_git(&["config", "user.name", "MCP Tester"]);
    run_git(&["config", "user.email", "mcp@witnessdb.local"]);

    let v1 = "All customers are eligible for a refund within 30 days.\n";
    fs::write(repo.join("policy.md"), v1).unwrap();
    run_git(&["add", "policy.md"]);
    run_git(&["commit", "-m", "v1 policy"]);
    let c1 = run_git(&["rev-parse", "--short=12", "HEAD"]);
    let src_ref = format!("repo:policy.md@{}", c1);

    // 1. Agent ingests repo:policy.md@<c1> directly over MCP and asserts grounded fact!
    let mut agent = McpClient::spawn(&db_dir, Some("reviewer"));
    let (ing_err, ing_txt) = agent.call_tool(
        "ingest_source",
        Json::obj(vec![
            ("body", Json::str(v1)),
            ("name", Json::str("policy.md")),
            ("source_ref", Json::str(&src_ref)),
        ]),
    );
    assert!(!ing_err, "MCP ingest_source with source_ref failed: {}", ing_txt);
    let ing_j = Json::parse(&ing_txt).unwrap();
    assert_eq!(
        ing_j.get("id").unwrap().as_str().unwrap(),
        src_ref,
        "MCP ingest_source must preserve canonical repo:<path>@<commit> ID instead of S-0001"
    );

    let (af_err, af_txt) = agent.call_tool(
        "assert_fact",
        Json::obj(vec![
            ("attribute", Json::str("refund_scope")),
            ("entity", Json::str("policy")),
            ("lane", Json::str("lane1_autonomous")),
            ("quote", Json::str("eligible for a refund within 30 days")),
            ("source_ids", Json::Array(vec![Json::str(&src_ref)])),
            ("value", Json::str("all_30d")),
        ]),
    );
    assert!(!af_err, "MCP assert_fact failed: {}", af_txt);

    // Initially clean -> MCP `ask` & `get` return YES!
    let (ask0_err, ask0_txt) = agent.call_tool(
        "ask",
        Json::obj(vec![
            ("attribute", Json::str("refund_scope")),
            ("entity", Json::str("policy")),
            ("expected", Json::str("all_30d")),
        ]),
    );
    assert!(!ask0_err, "{}", ask0_txt);
    assert_eq!(
        Json::parse(&ask0_txt).unwrap().get("verdict").unwrap().as_str().unwrap(),
        "YES"
    );

    // 2. Edit "All customers" -> "Enterprise customers" and commit; run `witness sync-git` WITHOUT `--db`!
    fs::write(
        repo.join("policy.md"),
        "Enterprise customers are eligible for a refund within 30 days.\n",
    )
    .unwrap();
    run_git(&["add", "policy.md"]);
    run_git(&["commit", "-m", "narrow to enterprise"]);

    let bin = PathBuf::from(env!("CARGO_BIN_EXE_witness"));
    let sync1 = Command::new(&bin)
        .args(["sync-git", "--repo", repo.to_str().unwrap(), "--from", "HEAD~1", "--to", "HEAD"])
        .output()
        .unwrap();
    assert!(
        sync1.status.success(),
        "sync-git failed: {}",
        String::from_utf8_lossy(&sync1.stderr)
    );
    let sync1_out = String::from_utf8_lossy(&sync1.stdout);
    assert!(
        sync1_out.contains("1 needs_recheck"),
        "sync-git must track MCP-ingested repo: source: {}",
        sync1_out
    );

    // 3. Same live MCP session asks & gets `policy.refund_scope`:
    //    MUST return `NEEDS_RECHECK` (NOT plain `YES`) with `needs_recheck` warning + minimal diff!
    let (ask1_err, ask1_txt) = agent.call_tool(
        "ask",
        Json::obj(vec![
            ("attribute", Json::str("refund_scope")),
            ("entity", Json::str("policy")),
            ("expected", Json::str("all_30d")),
        ]),
    );
    assert!(!ask1_err, "{}", ask1_txt);
    let ask1_j = Json::parse(&ask1_txt).unwrap();
    assert_eq!(
        ask1_j.get("verdict").unwrap().as_str().unwrap(),
        "NEEDS_RECHECK",
        "ask must NOT return plain YES when source sentence changed: {}",
        ask1_txt
    );
    assert!(
        ask1_txt.contains("\"kind\": \"needs_recheck\"") && ask1_txt.contains("\\\"All\\\" -> \\\"Enterprise\\\""),
        "ask must include needs_recheck warning + minimal diff: {}",
        ask1_txt
    );

    let (get1_err, get1_txt) = agent.call_tool(
        "get",
        Json::obj(vec![
            ("attribute", Json::str("refund_scope")),
            ("entity", Json::str("policy")),
        ]),
    );
    assert!(!get1_err, "{}", get1_txt);
    let get1_j = Json::parse(&get1_txt).unwrap();
    assert_eq!(
        get1_j.get("verdict").unwrap().as_str().unwrap(),
        "NEEDS_RECHECK",
        "get must NOT return plain YES when source sentence changed: {}",
        get1_txt
    );

    // 4. Now delete the quote completely ("No refunds are available.") and sync!
    fs::write(repo.join("policy.md"), "No refunds are available.\n").unwrap();
    run_git(&["add", "policy.md"]);
    run_git(&["commit", "-m", "remove refunds"]);
    let sync2 = Command::new(&bin)
        .args(["sync-git", "--repo", repo.to_str().unwrap(), "--from", "HEAD~1", "--to", "HEAD"])
        .output()
        .unwrap();
    assert!(sync2.status.success());

    let (ask2_err, ask2_txt) = agent.call_tool(
        "ask",
        Json::obj(vec![
            ("attribute", Json::str("refund_scope")),
            ("entity", Json::str("policy")),
            ("expected", Json::str("all_30d")),
        ]),
    );
    assert!(!ask2_err, "{}", ask2_txt);
    let ask2_j = Json::parse(&ask2_txt).unwrap();
    assert_eq!(
        ask2_j.get("verdict").unwrap().as_str().unwrap(),
        "NEEDS_RECHECK",
        "ask must NOT return plain YES when backing quote is completely gone: {}",
        ask2_txt
    );
    assert!(
        ask2_txt.contains("\"kind\": \"stale_premise\""),
        "ask must surface stale_premise warning when quote is gone: {}",
        ask2_txt
    );

    agent.close();
    let _ = fs::remove_dir_all(&dir);
}
