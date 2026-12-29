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
use witnessdb::git_sync::{
    install_git_hooks, sync_from_git, uninstall_git_hooks, GitSyncOptions,
};
use witnessdb::mcp::{run_mcp_stdio_with_policy, McpPolicy};
use witnessdb::memory::{
    generate_harness_setup, RecallRequest, ScopeMountSpec, ScopeMountStack, SetupOptions,
};
use witnessdb::model::{Role, ScopeKind, Value};
use witnessdb::pgwire::PgWireServer;
use witnessdb::query::execute_wql;
use witnessdb::relational::{ConcurrentRelationalDB, SessionState};
use witnessdb::sql::execute_sql;
use witnessdb::storage::TieredStore;
use witnessdb::unified::WitnessHarness;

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
    let mut repo_dir: Option<PathBuf> = None;
    let mut from_rev: Option<String> = None;
    let mut to_rev: Option<String> = None;
    let mut branch_name: Option<String> = None;
    let mut role_arg: Option<String> = None;
    let mut witness_bin: Option<PathBuf> = None;
    let mut mount_specs: Vec<String> = Vec::new();
    let mut fit_tokens: usize = 1200;
    let mut hop_depth: usize = 1;
    let mut scope_filters: Vec<String> = Vec::new();
    let mut git_branch_filter: Option<String> = None;
    let mut env_filter: Option<String> = None;
    let mut as_of_ms: Option<u64> = None;
    let mut setup_format: String = "all".to_string();
    let mut write_skill_path: Option<PathBuf> = None;
    let mut session_ttl_ms: u64 = 3_600_000;
    let mut include_shadowed = false;
    let mut dry_run = false;
    let mut quiet = false;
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
            "--repo" => {
                i += 1;
                let p = args.get(i).ok_or("--repo requires a git directory path")?;
                repo_dir = Some(PathBuf::from(p));
            }
            "--from" => {
                i += 1;
                let r = args.get(i).ok_or("--from requires a git revision")?;
                from_rev = Some(r.to_string());
            }
            "--to" => {
                i += 1;
                let r = args.get(i).ok_or("--to requires a git revision")?;
                to_rev = Some(r.to_string());
            }
            "--branch" => {
                i += 1;
                let b = args.get(i).ok_or("--branch requires a branch name")?;
                branch_name = Some(b.to_string());
            }
            "--role" => {
                i += 1;
                let r = args.get(i).ok_or("--role requires a role (contributor|reviewer|maintainer|owner|system)")?;
                role_arg = Some(r.to_string());
            }
            "--bin" => {
                i += 1;
                let p = args.get(i).ok_or("--bin requires a witness binary path")?;
                witness_bin = Some(PathBuf::from(p));
            }
            "--mount" | "-m" => {
                i += 1;
                let m = args
                    .get(i)
                    .ok_or("--mount requires <scope>:<R|RW>:<path> or <scope>:<R|RW>:<label>:<path>[:<branch>]")?;
                mount_specs.push(m.to_string());
            }
            "--fit" | "--tokens" | "--budget" => {
                i += 1;
                let n = args.get(i).ok_or("--fit requires a token budget integer")?;
                fit_tokens = n
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --fit token budget '{}'", n))?
                    .max(1);
            }
            "--hops" => {
                i += 1;
                let n = args.get(i).ok_or("--hops requires a non-negative integer")?;
                hop_depth = n
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --hops '{}'", n))?;
            }
            "--scope" | "--scopes" => {
                i += 1;
                let raw = args.get(i).ok_or("--scope requires a scope list")?;
                for s in raw.split(',').map(|x| x.trim()).filter(|x| !x.is_empty()) {
                    scope_filters.push(s.to_string());
                }
            }
            "--git-branch" => {
                i += 1;
                let b = args.get(i).ok_or("--git-branch requires a branch tag")?;
                git_branch_filter = Some(b.to_string());
            }
            "--env" => {
                i += 1;
                let e = args.get(i).ok_or("--env requires an environment tag")?;
                env_filter = Some(e.to_string());
            }
            "--as-of-ms" => {
                i += 1;
                let n = args.get(i).ok_or("--as-of-ms requires epoch milliseconds")?;
                as_of_ms = Some(
                    n.parse::<u64>()
                        .map_err(|_| format!("invalid --as-of-ms '{}'", n))?,
                );
            }
            "--format" => {
                i += 1;
                let f = args
                    .get(i)
                    .ok_or("--format requires all | mcp | skill | t3")?;
                setup_format = f.to_ascii_lowercase();
            }
            "--write-skill" => {
                i += 1;
                let p = args
                    .get(i)
                    .ok_or("--write-skill requires an output file path")?;
                write_skill_path = Some(PathBuf::from(p));
            }
            "--ttl-ms" => {
                i += 1;
                let n = args
                    .get(i)
                    .ok_or("--ttl-ms requires a positive integer (milliseconds)")?;
                session_ttl_ms = n
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --ttl-ms '{}'", n))?
                    .max(1);
            }
            "--include-shadowed" => include_shadowed = true,
            "--dry-run" => dry_run = true,
            "--quiet" | "-q" => quiet = true,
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
        "recall" => {
            let query = positional[1..].join(" ");
            let mut filter_scopes = Vec::new();
            for s in &scope_filters {
                filter_scopes.push(ScopeKind::parse(s)?);
            }
            let mut req = RecallRequest::new(query, fit_tokens)
                .with_hop_depth(hop_depth)
                .with_scopes(filter_scopes);
            req.include_shadowed = include_shadowed;
            req.as_of_ms = as_of_ms;
            req.git_branch = git_branch_filter;
            req.env = env_filter;

            let res = if !mount_specs.is_empty() {
                let mut stack = ScopeMountStack::new();
                for s in &mount_specs {
                    let spec = ScopeMountSpec::parse(s).map_err(|e| e.to_string())?;
                    stack.mount_spec(&spec).map_err(|e| e.to_string())?;
                }
                stack.recall(&req).map_err(|e| e.to_string())?
            } else {
                let harness = match db_path {
                    Some(p) => WitnessHarness::open_disk(p)?,
                    None => WitnessHarness::in_memory()?,
                };
                harness.recall(&req).map_err(|e| e.to_string())?
            };

            if json_mode {
                println!("{}", res.to_json().to_pretty_string());
            } else {
                println!("{} ({} us)", res.receipt.summary_line, res.elapsed_us);
                if !res.packed_context.is_empty() {
                    println!("{}", res.packed_context);
                }
            }
            Ok(())
        }
        "promote" => {
            let claim_id = positional
                .get(1)
                .ok_or("promote requires <claim_id> --to <target_scope_or_mount>")?
                .clone();
            let target = to_rev
                .or_else(|| positional.get(2).cloned())
                .ok_or("promote requires --to <target_scope_or_mount>")?;
            let role = match role_arg {
                Some(ref r) => Role::parse(r)?,
                None => Role::Reviewer,
            };
            let rep = if !mount_specs.is_empty() {
                let mut stack = ScopeMountStack::new();
                for s in &mount_specs {
                    let spec = ScopeMountSpec::parse(s).map_err(|e| e.to_string())?;
                    stack.mount_spec(&spec).map_err(|e| e.to_string())?;
                }
                stack
                    .promote(from_rev.as_deref(), &claim_id, &target, role, "cli-reviewer")
                    .map_err(|e| e.to_string())?
            } else {
                let scope = ScopeKind::parse(&target)?;
                let harness = match db_path {
                    Some(p) => WitnessHarness::open_disk(p)?,
                    None => WitnessHarness::in_memory()?,
                };
                harness
                    .promote_claim(&claim_id, scope, role, "cli-reviewer")
                    .map_err(|e| e.to_string())?
            };
            if json_mode {
                println!("{}", rep.to_json().to_pretty_string());
            } else {
                println!(
                    "PROMOTED {}:{} ({}) -> {}:{} ({}) [tier={}, evidence={}, freshness={}, type={}, copied_sources={}]",
                    rep.source_mount,
                    rep.source_claim_id,
                    rep.source_scope.as_str(),
                    rep.target_mount,
                    rep.target_claim_id,
                    rep.target_scope.as_str(),
                    rep.upgraded_tier.as_str(),
                    rep.epistemic_state.evidence.as_str(),
                    rep.epistemic_state.freshness.as_str(),
                    rep.evidence_type.as_str(),
                    rep.copied_sources.len()
                );
            }
            Ok(())
        }
        "session-commit" => {
            let target = to_rev
                .or_else(|| positional.get(1).cloned())
                .ok_or("session-commit requires --to <target_scope_or_mount> [claim_id...]")?;
            let claim_ids: Vec<String> = if positional.len() > 1 {
                positional[1..]
                    .iter()
                    .filter(|p| p.as_str() != target.as_str())
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            };
            let role = match role_arg {
                Some(ref r) => Role::parse(r)?,
                None => Role::Reviewer,
            };
            let rep = if !mount_specs.is_empty() {
                let mut stack = ScopeMountStack::new();
                for s in &mount_specs {
                    let spec = ScopeMountSpec::parse(s).map_err(|e| e.to_string())?;
                    stack.mount_spec(&spec).map_err(|e| e.to_string())?;
                }
                let src = from_rev.as_deref().unwrap_or("session");
                stack
                    .commit_session_exit(src, &target, &claim_ids, role, "cli-session-exit")
                    .map_err(|e| e.to_string())?
            } else {
                let scope = ScopeKind::parse(&target)?;
                let mut db = open_or_mem(db_path)?;
                db.commit_session_exit(
                    from_rev.as_deref(),
                    scope,
                    &claim_ids,
                    role,
                    "cli-session-exit",
                )
                .map_err(|e| e.to_string())?
            };
            if json_mode {
                println!("{}", rep.to_json().to_pretty_string());
            } else {
                println!(
                    "SESSION COMMIT {} -> {} ({}) | promoted={} skipped={}",
                    rep.session_mount,
                    rep.target_mount,
                    rep.target_scope.as_str(),
                    rep.promoted.len(),
                    rep.skipped.len()
                );
                for p in &rep.promoted {
                    println!(
                        "  + {} -> {} [tier={}, type={}]",
                        p.source_claim_id,
                        p.target_claim_id,
                        p.upgraded_tier.as_str(),
                        p.evidence_type.as_str()
                    );
                }
                for s in &rep.skipped {
                    println!("  - {} skipped ({})", s.claim_id, s.reason);
                }
            }
            Ok(())
        }
        "setup" => {
            let role = match role_arg {
                Some(ref r) => Role::parse(r)?,
                None => Role::Contributor,
            };
            let bin_str = match witness_bin {
                Some(b) => b.to_string_lossy().to_string(),
                None => env::current_exe()
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_else(|_| "witness".to_string()),
            };
            let db_str = db_path
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|| ".witnessdb".to_string());
            let opts = SetupOptions {
                witness_bin: bin_str,
                db_path: db_str,
                role,
                mounts: mount_specs,
                default_token_budget: fit_tokens,
                session_lease_ttl_ms: session_ttl_ms,
            };
            let bundle = generate_harness_setup(&opts);
            if let Some(out_path) = write_skill_path {
                if let Some(parent) = out_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                    }
                }
                std::fs::write(&out_path, &bundle.skill_md).map_err(|e| e.to_string())?;
                if !json_mode {
                    eprintln!("Wrote portable SKILL.md to {:?}", out_path);
                }
            }
            if json_mode {
                println!("{}", bundle.to_json().to_pretty_string());
            } else {
                match setup_format.as_str() {
                    "mcp" => println!("{}", bundle.mcp_config_json),
                    "skill" => print!("{}", bundle.skill_md),
                    "t3" => print!("{}", bundle.t3_worktree_preset),
                    "all" => {
                        println!("## 1. MCP Config JSON (least-privilege --role {})\n```json\n{}\n```\n", opts.role.as_str(), bundle.mcp_config_json);
                        println!("## 2. Portable SKILL.md\n{}", bundle.skill_md);
                        println!("## 3. Optional T3 Code Worktree Preset (zero core coupling)\n{}", bundle.t3_worktree_preset);
                    }
                    other => {
                        return Err(format!(
                            "unknown --format '{}': expected all | mcp | skill | t3",
                            other
                        ));
                    }
                }
            }
            Ok(())
        }
        "mcp" => {
            let role_str = role_arg
                .or_else(|| env::var("WITNESS_ROLE").ok())
                .unwrap_or_else(|| "contributor".to_string());
            let pinned_role = Role::parse(&role_str)?;
            let mut db = open_or_mem(db_path)?;
            run_mcp_stdio_with_policy(&mut db, McpPolicy::pinned(pinned_role))
        }
        "sync" | "sync-git" => {
            let repo = repo_dir
                .or_else(|| positional.get(1).map(PathBuf::from))
                .unwrap_or_else(|| PathBuf::from("."));
            let db_dir = db_path.unwrap_or_else(|| {
                let legacy = repo.join(".witnessdb");
                if legacy.exists() {
                    legacy
                } else {
                    repo.join(".witness")
                }
            });
            if quiet && !db_dir.exists() {
                return Ok(());
            }
            let mut harness = WitnessHarness::open_disk(&db_dir)?;
            let opts = GitSyncOptions {
                repo_dir: repo,
                from_rev,
                to_rev: to_rev.unwrap_or_else(|| "HEAD".to_string()),
                branch: branch_name,
                dry_run,
            };
            let report = sync_from_git(&mut harness, &opts)?;
            if json_mode {
                println!("{}", report.to_json().to_pretty_string());
            } else if quiet {
                if report.total_invalidated() > 0
                    || report.total_needs_recheck() > 0
                    || report.total_cascaded_stale() > 0
                {
                    eprintln!("{}", report.format_summary());
                }
            } else {
                println!("{}", report.format_summary());
            }
            Ok(())
        }
        "install-git-hook" => {
            let repo = repo_dir
                .or_else(|| positional.get(1).map(PathBuf::from))
                .unwrap_or_else(|| PathBuf::from("."));
            let db_dir = db_path.unwrap_or_else(|| repo.join(".witnessdb"));
            let bin = match witness_bin {
                Some(b) => b,
                None => env::current_exe().map_err(|e| e.to_string())?,
            };
            let rep = install_git_hooks(&repo, &db_dir, &bin)?;
            println!(
                "Installed opt-in read-only WitnessDB Git hooks in {:?}:",
                rep.hooks_dir
            );
            for p in &rep.installed {
                println!("  - {:?}", p);
            }
            println!("Remove anytime with: witness uninstall-git-hook --repo {:?}", repo);
            Ok(())
        }
        "uninstall-git-hook" => {
            let repo = repo_dir
                .or_else(|| positional.get(1).map(PathBuf::from))
                .unwrap_or_else(|| PathBuf::from("."));
            let rep = uninstall_git_hooks(&repo)?;
            if rep.removed.is_empty() {
                println!("No WitnessDB Git hook blocks found in {:?}", rep.hooks_dir);
            } else {
                println!("Removed WitnessDB Git hook blocks from:");
                for p in &rep.removed {
                    println!("  - {:?}", p);
                }
            }
            Ok(())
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
    println!("WitnessDB — Persistent memory for AI agents that knows when it's wrong.");
    println!();
    println!("CORE MEMORY-STATE ENGINE:");
    println!("  witness init <dir>                          Initialize a persistent WitnessDB store on disk");
    println!("  witness [--db <dir>] [--mount <scope>:<R|RW>:<label>:<dir>[:<branch>]]... [--fit <N>] [--hops <H>] [--git-branch <br>] [--env <e>] [--json] recall <query>");
    println!("                                              5-bucket token-budgeted recall with explainable RecallReceipt");
    println!("  witness [--db <dir>] [--mount ...] [--role reviewer] [--json] promote <claim_id> --to <scope_or_mount> [--from <mount>]");
    println!("                                              Promote a verified claim upward to a broader writable scope");
    println!("  witness [--db <dir>] [--mount ...] [--role reviewer] [--from <session>] --to <scope_or_mount> [--json] session-commit [claim_id...]");
    println!("                                              Batch exit commit for an ephemeral TTL-leased session scope");
    println!("  witness [--db <dir>] [--role contributor|reviewer|maintainer|owner] mcp");
    println!("                                              Run local JSON-RPC 2.0 MCP server over stdio (default: contributor)");
    println!("  witness [--db <dir>] [--role contributor|reviewer] [--mount ...] [--format all|mcp|skill|t3] [--write-skill <path>] [--json] setup");
    println!("                                              Emit least-privilege MCP config, portable SKILL.md, & optional T3 Code worktree preset");
    println!("  witness [--db <dir>] [--json] sync-git [--repo <git>] [--from <rev>] [--to <rev>] [--dry-run] [--quiet]");
    println!("                                              Read-only Git listener: invalidates stale direct, structural, empirical & derived claims");
    println!("  witness [--db <dir>] install-git-hook [--repo <git>]   Install opt-in non-blocking post-commit & post-merge hooks");
    println!("  witness uninstall-git-hook [--repo <git>]              Remove opt-in WitnessDB Git hook blocks cleanly");
    println!();
    println!("SQL, WIRE PROTOCOL, PORTABILITY & BENCHMARKS:");
    println!("  witness [--db <dir>] sql <SQL>              Execute SQL / RECALL / PROPOSE / RESOLVE RECHECK statements");
    println!("  witness [--db <dir>] sql-repl               Start interactive SQL REPL");
    println!("  witness [--db <dir>] serve [--pg host:port] Run PostgreSQL v3 wire TCP server");
    println!("  witness [--db <dir>] [--json] exec <WQL>    Execute WQL statement(s)");
    println!("  witness [--db <dir>] [--json] repl          Start interactive WQL REPL");
    println!("  witness backup <db_dir> <backup_dir>        Incremental PITR mirror (skips sealed segments, excludes keystore)");
    println!("  witness restore <backup_dir> <target_dir>   Restore & cryptographically verify all branches");
    println!("  witness export-wdb <db_dir> <out.wdb>       Export single-file SHA-256-sealed portable .wdb archive");
    println!("  witness import-wdb <in.wdb> <target_dir>    Verify & unpack single-file .wdb archive");
    println!("  witness demo | bench | bench-v2 | bench-ripple | bench-vec | bench-10m [N]");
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
