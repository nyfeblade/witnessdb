//! WitnessDB CLI entrypoint: init, exec, repl, demo, bench, mcp.

use std::env;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::process;

use witnessdb::backup::{
    export_wdb_file, import_wdb_file, restore_from_backup, sync_backup_mirror,
};
use witnessdb::bench::{
    run_10m_disk_benchmark, run_benchmarks, run_forced_split_ripple_benchmark, run_v2_benchmark,
    run_vector_benchmark,
};
use witnessdb::demo::run_demo;
use witnessdb::engine::WitnessDB;
use witnessdb::mcp::run_mcp_stdio;
use witnessdb::model::Value;
use witnessdb::pgwire::PgWireServer;
use witnessdb::query::execute_wql;
use witnessdb::relational::{ConcurrentRelationalDB, SessionState};
use witnessdb::sql::execute_sql;
use witnessdb::storage::TieredStore;

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {}", e);
        process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        return Ok(());
    }

    let mut db_path: Option<PathBuf> = None;
    let mut pg_addr: Option<String> = None;
    let mut json_mode = false;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--db" | "-d" => {
                i += 1;
                let p = args.get(i).ok_or("--db requires a directory path")?;
                db_path = Some(PathBuf::from(p));
            }
            "--pg" => {
                i += 1;
                let a = args.get(i).ok_or("--pg requires a host:port address")?;
                pg_addr = Some(a.to_string());
            }
            "--json" => json_mode = true,
            "--help" | "-h" => {
                print_usage();
                return Ok(());
            }
            other => positional.push(other.to_string()),
        }
        i += 1;
    }

    let cmd = positional.first().map(|s| s.as_str()).unwrap_or("help");
    match cmd {
        "demo" => run_demo(),
        "bench" => run_benchmarks(),
        "bench-v2" => run_v2_benchmark(),
        "bench-ripple" => run_forced_split_ripple_benchmark(),
        "bench-vec" => run_vector_benchmark(),
        "bench-10m" => {
            let num_keys: u64 = positional
                .get(1)
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(10_000_000);
            let cleanup = db_path.is_none();
            let dir = db_path.unwrap_or_else(|| {
                std::env::temp_dir().join(format!("witnessdb_bench10m_{}", std::process::id()))
            });
            let res = run_10m_disk_benchmark(&dir, num_keys);
            if cleanup {
                let _ = std::fs::remove_dir_all(&dir);
            }
            res
        }
        "_crash-hammer" => {
            let dir = db_path.ok_or("_crash-hammer requires --db <dir>")?;
            let log_path = positional
                .get(1)
                .ok_or("_crash-hammer requires <log_file>")?;
            run_crash_hammer(&dir, log_path)
        }
        "_wal-crash-hammer" => {
            let dir = db_path.ok_or("_wal-crash-hammer requires --db <dir>")?;
            let log_path = positional
                .get(1)
                .ok_or("_wal-crash-hammer requires <log_file>")?;
            run_wal_crash_hammer(&dir, log_path)
        }
        "init" => {
            let dir = positional
                .get(1)
                .map(PathBuf::from)
                .or(db_path)
                .unwrap_or_else(|| PathBuf::from("./witness.db"));
            let mut db = WitnessDB::open(&dir)?;
            let status = execute_wql(&mut db, "STATUS")?;
            println!("Initialized WitnessDB at {:?}", dir);
            println!("{}", status.summary);
            Ok(())
        }
        "exec" => {
            let query = positional[1..].join(" ");
            if query.trim().is_empty() {
                return Err("exec requires a WQL statement".to_string());
            }
            let mut db = open_or_mem(db_path)?;
            for stmt in split_statements(&query) {
                let out = execute_wql(&mut db, &stmt)?;
                if json_mode {
                    println!("{}", out.json.to_pretty_string());
                } else {
                    println!("{}", out.summary);
                }
            }
            Ok(())
        }
        "repl" => {
            let mut db = open_or_mem(db_path)?;
            println!("WitnessDB interactive REPL (type 'STATUS', 'HELP', or 'QUIT')");
            let stdin = io::stdin();
            let mut stdout = io::stdout();
            loop {
                print!("witness[{}]> ", db.current_branch());
                stdout.flush().map_err(|e| e.to_string())?;
                let mut line = String::new();
                if stdin.lock().read_line(&mut line).map_err(|e| e.to_string())? == 0 {
                    break;
                }
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if trimmed.eq_ignore_ascii_case("quit") || trimmed.eq_ignore_ascii_case("exit") {
                    break;
                }
                if trimmed.eq_ignore_ascii_case("help") {
                    print_wql_help();
                    continue;
                }
                match execute_wql(&mut db, trimmed) {
                    Ok(out) => {
                        if json_mode {
                            println!("{}", out.json.to_pretty_string());
                        } else {
                            println!("{}", out.summary);
                        }
                    }
                    Err(e) => eprintln!("ERR: {}", e),
                }
            }
            Ok(())
        }
        "mcp" => {
            let mut db = open_or_mem(db_path)?;
            run_mcp_stdio(&mut db)
        }
        "backup" => {
            let (src, dst) = match (db_path, positional.get(1), positional.get(2)) {
                (_, Some(a), Some(b)) => (PathBuf::from(a), PathBuf::from(b)),
                (Some(db), Some(b), None) => (db, PathBuf::from(b)),
                _ => return Err("backup requires <src_db_dir> <backup_dir> (or --db <src> backup <backup_dir>)".into()),
            };
            let st = sync_backup_mirror(&src, &dst, false)?;
            println!(
                "Backup synced -> {:?} (copied={} files / {} bytes, skipped_sealed={}, keystore_excluded={}, manifest={:?})",
                dst, st.files_copied, st.bytes_copied, st.files_skipped_unchanged, st.keystore_excluded, st.manifest_path
            );
            Ok(())
        }
        "restore" => {
            let (src, dst) = match (db_path, positional.get(1), positional.get(2)) {
                (_, Some(a), Some(b)) => (PathBuf::from(a), PathBuf::from(b)),
                (Some(db), Some(a), None) => (PathBuf::from(a), db),
                _ => return Err("restore requires <backup_dir> <target_db_dir>".into()),
            };
            let st = restore_from_backup(&src, &dst)?;
            println!(
                "Restored -> {:?} (files={}, bytes={}, branches_verified={}, keys_verified={})",
                dst, st.files_restored, st.bytes_restored, st.branches_verified, st.total_keys_verified
            );
            Ok(())
        }
        "export-wdb" => {
            let (src, out) = match (db_path, positional.get(1), positional.get(2)) {
                (_, Some(a), Some(b)) => (PathBuf::from(a), PathBuf::from(b)),
                (Some(db), Some(b), None) => (db, PathBuf::from(b)),
                _ => return Err("export-wdb requires <src_db_dir> <out.wdb> (or --db <src> export-wdb <out.wdb>)".into()),
            };
            let st = export_wdb_file(&src, &out, false)?;
            println!(
                "Exported portable .wdb archive {:?} (files={}, bytes={}, sha256={})",
                out, st.files_packed, st.archive_bytes, st.archive_sha256
            );
            Ok(())
        }
        "import-wdb" => {
            let (archive, dst) = match (db_path, positional.get(1), positional.get(2)) {
                (_, Some(a), Some(b)) => (PathBuf::from(a), PathBuf::from(b)),
                (Some(db), Some(a), None) => (PathBuf::from(a), db),
                _ => return Err("import-wdb requires <in.wdb> <target_db_dir>".into()),
            };
            let st = import_wdb_file(&archive, &dst)?;
            println!(
                "Imported verified .wdb -> {:?} (files={}, branches_verified={}, keys_verified={})",
                dst, st.files_restored, st.branches_verified, st.total_keys_verified
            );
            Ok(())
        }
        "serve" => {
            let addr = pg_addr.unwrap_or_else(|| "127.0.0.1:5432".to_string());
            let db = open_rel_or_mem(db_path)?;
            let server = PgWireServer::bind(&addr, db)?;
            println!(
                "WitnessDB PostgreSQL v3 wire server listening on {}",
                server.local_addr()?
            );
            println!("Connect with: psql -h 127.0.0.1 -p {} -U witness", server.local_addr()?.port());
            server.serve_forever()
        }
        "sql" => {
            let query = positional[1..].join(" ");
            if query.trim().is_empty() {
                return Err("sql requires one or more SQL statements".to_string());
            }
            let db = open_rel_or_mem(db_path)?;
            let mut sess = SessionState::default();
            let results = execute_sql(&db, &mut sess, &query).map_err(|e| e.to_string())?;
            for rs in results {
                println!("{}", rs.format_table());
            }
            Ok(())
        }
        "sql-repl" => {
            let db = open_rel_or_mem(db_path)?;
            let mut sess = SessionState::default();
            println!("WitnessDB v3 SQL REPL (PostgreSQL + Branch/Time-Travel/Schema-Lens/DBSP/Vector extensions)");
            let stdin = io::stdin();
            let mut stdout = io::stdout();
            loop {
                print!("witness-sql[{}]> ", sess.branch);
                stdout.flush().map_err(|e| e.to_string())?;
                let mut line = String::new();
                if stdin.lock().read_line(&mut line).map_err(|e| e.to_string())? == 0 {
                    break;
                }
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if trimmed.eq_ignore_ascii_case("quit")
                    || trimmed.eq_ignore_ascii_case("exit")
                    || trimmed == "\\q"
                {
                    break;
                }
                match execute_sql(&db, &mut sess, trimmed) {
                    Ok(results) => {
                        for rs in results {
                            println!("{}", rs.format_table());
                        }
                    }
                    Err(e) => eprintln!("ERR: {}", e),
                }
            }
            Ok(())
        }
        _ => {
            print_usage();
            Ok(())
        }
    }
}

fn open_or_mem(path: Option<PathBuf>) -> Result<WitnessDB, String> {
    match path {
        Some(p) => WitnessDB::open(p),
        None => WitnessDB::in_memory(),
    }
}

fn open_rel_or_mem(path: Option<PathBuf>) -> Result<ConcurrentRelationalDB, String> {
    match path {
        Some(p) => ConcurrentRelationalDB::open_disk(p),
        None => ConcurrentRelationalDB::in_memory(),
    }
}

/// Internal crash-test workload continuously committing durable batches on disk and
/// recording acknowledged commits to `log_path` until killed by external `SIGKILL` (`kill -9`).
fn run_crash_hammer(db_dir: &PathBuf, log_path: &str) -> Result<(), String> {
    use std::fs::OpenOptions;
    let mut db = WitnessDB::open(db_dir)?;
    db.auto_record_gaps = false;

    // Resume monotonic batch counter from existing log so repeated crash-restart cycles don't collide.
    let mut seq: u64 = 0;
    if let Ok(existing) = std::fs::read_to_string(log_path) {
        for line in existing.lines() {
            if let Some(rest) = line.strip_prefix("COMMITTED ") {
                if let Some(num) = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok())
                {
                    seq = seq.max(num);
                }
            }
        }
    }

    let mut log_f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .map_err(|e| e.to_string())?;

    loop {
        seq += 1;
        // Write an unreferenced speculative payload to keep active segment writes in flight
        // so SIGKILL can strike mid-segment-write as well as mid-commit!
        let noise = vec![(seq & 0xFF) as u8; 8192];
        let _ = db.repo().cas().put(&noise);

        let batch: Vec<(String, String, Value)> = (0..10)
            .map(|j| {
                (
                    format!("crash_ent_{:06}_{}", seq, j),
                    "val".to_string(),
                    Value::Int((seq * 100 + j) as i64),
                )
            })
            .collect();
        db.bulk_insert_axiomatic(batch, "crash-hammer")?;
        let head = db.head_commit()?;
        let root = db.current_tree()?.root_hash();
        writeln!(log_f, "COMMITTED {} {} {}", seq, head.to_hex(), root.to_hex())
            .map_err(|e| e.to_string())?;
        log_f.sync_all().map_err(|e| e.to_string())?;
    }
}

/// Internal WAL crash-test workload writing synced WAL+Memtable batches (with periodic Prolly
/// checkpoints every 25 batches) so external `SIGKILL` tests BOTH WAL replay durability AND
/// checkpoint/WAL-truncation boundaries!
fn run_wal_crash_hammer(db_dir: &PathBuf, log_path: &str) -> Result<(), String> {
    use std::collections::BTreeMap;
    use std::fs::OpenOptions;

    let mut store = TieredStore::open_disk(db_dir)?;
    store.wal_sync_on_commit = true;
    store.flush_threshold = 100; // checkpoint every ~20 batches -> SIGKILL hits both WAL-only and checkpointed states!

    let mut seq: u64 = 0;
    if let Ok(existing) = std::fs::read_to_string(log_path) {
        for line in existing.lines() {
            if let Some(rest) = line.strip_prefix("WAL_COMMITTED ") {
                if let Some(num) = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok())
                {
                    seq = seq.max(num);
                }
            }
        }
    }

    let mut log_f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .map_err(|e| e.to_string())?;

    loop {
        seq += 1;
        let mut edits = BTreeMap::new();
        for j in 0..5u64 {
            edits.insert(
                format!("wal_k/{:06}_{}", seq, j).into_bytes(),
                Some(format!("wal_v_{}_{}", seq, j).into_bytes()),
            );
        }
        store.apply_batch(&edits, "wal-hammer", "wal_tx")?;
        writeln!(log_f, "WAL_COMMITTED {}", seq).map_err(|e| e.to_string())?;
        log_f.sync_all().map_err(|e| e.to_string())?;
    }
}

fn split_statements(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_str: Option<char> = None;
    for ch in s.chars() {
        match (in_str, ch) {
            (None, '"' | '\'') => {
                in_str = Some(ch);
                cur.push(ch);
            }
            (Some(q), c) if q == c => {
                in_str = None;
                cur.push(c);
            }
            (None, ';') => {
                if !cur.trim().is_empty() {
                    out.push(cur.trim().to_string());
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

fn print_usage() {
    println!("WitnessDB — Causal, Epistemic, Content-Addressed Database Engine");
    println!();
    println!("USAGE:");
    println!("  witness demo                          Run end-to-end showcase of all 7 breakthroughs");
    println!("  witness bench                         Run v1 epistemic benchmarks");
    println!("  witness bench-v2                      Run v2 relational, WAL, DBSP, lens, auto-index, GC bench");
    println!("  witness bench-ripple                  Benchmark forced-split ripple cost on boundary-free runs");
    println!("  witness bench-vec                     Benchmark linear cosine top-k at 10k-50k embeddings");
    println!("  witness bench-10m [N]                 Run real 10M-key on-disk scale benchmark");
    println!("  witness init <dir>                    Initialize a persistent WitnessDB on disk");
    println!("  witness [--db <dir>] [--json] exec <WQL>   Execute WQL statement(s)");
    println!("  witness [--db <dir>] [--json] repl         Start interactive WQL REPL");
    println!("  witness [--db <dir>] sql <SQL>             Execute SQL statement(s)");
    println!("  witness [--db <dir>] sql-repl              Start interactive SQL REPL");
    println!("  witness [--db <dir>] serve [--pg host:port] Run PostgreSQL v3 wire TCP server");
    println!("  witness backup <db_dir> <backup_dir>        Incremental PITR mirror (skips sealed segments, excludes keystore)");
    println!("  witness restore <backup_dir> <target_dir>   Restore & cryptographically verify all branches");
    println!("  witness export-wdb <db_dir> <out.wdb>       Export single-file SHA-256-sealed portable .wdb archive");
    println!("  witness import-wdb <in.wdb> <target_dir>    Verify & unpack single-file .wdb archive");
    println!("  witness [--db <dir>] mcp                    Run JSON-RPC 2.0 MCP server over stdio");
}

fn print_wql_help() {
    println!("WQL Quick Reference:");
    println!("  SOURCE \"Docs\" URL \"https://...\" TYPE official_doc BODY \"...\"");
    println!("  KEYSPEC k ON (entity, attribute) MERGE materialize_dispute MIN_PROV recorded");
    println!("  ASSERT lamp.hours = 4 LANE 0 | LANE 1 | LANE 2 SOURCE S-0001 QUOTE \"...\"");
    println!("  ACCEPT A-0001 [HEDGED true|false]  |  VERIFY A-0001 DATE 2026-12-21");
    println!("  REPLACE A-0001 WITH A-0002         |  CONFLICT A-0001 WITH A-0002");
    println!("  PRECEDENCE S-0001 OVER S-0002 ON lamp.hours");
    println!("  CLOSE KEY k ON lamp.rooms");
    println!("  ASK lamp.hours == 4 [AT 2026-09-15] [ON branch] [WITH PROPOSAL A-0003] [NO EVIDENCE]");
    println!("  GET lamp.hours [AT 2026-09-15] [WITH PROPOSAL A-0003]");
    println!("  AGG SUM(arr) [WHERE tier == \"enterprise\"]");
    println!("  BRANCH FORK exp [FROM main]  |  BRANCH CHECKOUT exp  |  DIFF main exp  |  MERGE exp INTO main");
    println!("  SEARCH \"query\"  |  CRYSTALLIZE \"query\" [BUDGET 5] [STAGE]");
    println!("  TRACE A-0001  |  WATCH lamp.hours  |  GAPS  |  LOG  |  BRANCHES  |  STATUS");
}
