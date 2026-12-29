//! End-to-End Integration Tests for WitnessDB's Read-Only Git Listener (`witness sync`)
//! and Opt-In Non-Blocking `post-commit` / `post-merge` Git Hooks.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use witnessdb::engine::ProposalInput;
use witnessdb::git_sync::{
    install_git_hooks, sync_from_git, uninstall_git_hooks, GitSyncOptions,
};
use witnessdb::model::{
    CommitLane, Confidentiality, EvidenceGrounding, Polarity, Provenance, Role, SourceRef,
    TriState, ValidWindow, Value,
};
use witnessdb::unified::WitnessHarness;

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "witnessdb_gitsync_{}_{}_{}",
        tag,
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn run_git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .expect("git command failed to spawn");
    assert!(
        out.status.success(),
        "git {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_test_git_repo(dir: &Path) {
    run_git(dir, &["init", "-b", "main"]);
    run_git(dir, &["config", "user.name", "Witness Tester"]);
    run_git(dir, &["config", "user.email", "tester@witnessdb.local"]);
}

fn make_fact(
    entity: &str,
    attr: &str,
    val: Value,
    source_id: &str,
    quote: &str,
    derived_from: Vec<String>,
) -> ProposalInput {
    let is_derived = source_id.is_empty();
    ProposalInput {
        entity: entity.into(),
        attribute: attr.into(),
        value: val,
        polarity: Polarity::Positive,
        claim: format!("{}.{}", entity, attr),
        particulars: None,
        kind: "fact".into(),
        provenance: if is_derived {
            Provenance::Axiomatic
        } else {
            Provenance::Recorded
        },
        grounding: if is_derived {
            EvidenceGrounding::Axiomatic {
                event_ref: "derived".into(),
            }
        } else {
            EvidenceGrounding::FullQuote {
                quote: quote.into(),
                source_line: "L1".into(),
            }
        },
        source_ids: if is_derived {
            Vec::new()
        } else {
            vec![source_id.into()]
        },
        source_date: Some("2026-12-28".into()),
        source_timestamp: None,
        feature_version: None,
        valid_window: ValidWindow::default(),
        properties: BTreeMap::new(),
        key_spec: None,
        derived_from,
        confidentiality: Confidentiality::public(),
        lane: if is_derived {
            CommitLane::Lane0Axiomatic
        } else {
            CommitLane::Lane1Autonomous
        },
        hedged: TriState::AttestedFalse {
            by: "tester".into(),
            at: "2026-12-28".into(),
        },
        approval_id: None,
    }
}

#[test]
fn git_sync_multi_commit_chain_deletions_idempotency_and_never_duplicating_repo() {
    let root = temp_dir("chain");
    let repo = root.join("repo");
    let db_dir = root.join("witnessdb");
    fs::create_dir_all(&repo).unwrap();
    init_test_git_repo(&repo);

    // Commit c1: limits.toml + unrelated untracked-by-WitnessDB README.md
    fs::create_dir_all(repo.join("config")).unwrap();
    let limits_v1 = b"max_tokens = 8192\nretry_limit = 3\n";
    fs::write(repo.join("config/limits.toml"), limits_v1).unwrap();
    fs::write(repo.join("README.md"), b"# Demo Repo\n").unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "c1: initial limits"]);
    let c1 = run_git(&repo, &["rev-parse", "--short=12", "HEAD"]);

    let mut h = WitnessHarness::open_disk(&db_dir).unwrap();
    let src_c1 = SourceRef::repo("config/limits.toml", &c1).unwrap();
    h.register_source(
        &src_c1,
        "config/limits.toml",
        None,
        None,
        Some(limits_v1),
        Confidentiality::public(),
        Role::Reviewer,
        "agent",
    )
    .unwrap();

    let a_tokens = h
        .assert_fact(
            make_fact(
                "limits",
                "max_tokens",
                Value::Int(8192),
                &src_c1.as_canonical_id(),
                "max_tokens = 8192",
                vec![],
            ),
            Role::Reviewer,
            "agent",
        )
        .unwrap();
    let a_retry = h
        .assert_fact(
            make_fact(
                "limits",
                "retry_limit",
                Value::Int(3),
                &src_c1.as_canonical_id(),
                "retry_limit = 3",
                vec![],
            ),
            Role::Reviewer,
            "agent",
        )
        .unwrap();
    let a_derived = h
        .assert_fact(
            make_fact(
                "planner",
                "chunk_budget",
                Value::Int(6000),
                "",
                "",
                vec![a_tokens.id.clone()],
            ),
            Role::System,
            "planner",
        )
        .unwrap();

    let c1_db_commit = h.audit_belief("limits", "max_tokens", None, None, None).unwrap().commit_hash.to_hex();

    // Commit c2: change max_tokens (keep retry_limit) AND edit README.md (not tracked in WitnessDB!)
    fs::write(
        repo.join("config/limits.toml"),
        b"max_tokens = 4096\nretry_limit = 3\n",
    )
    .unwrap();
    fs::write(repo.join("README.md"), b"# Demo Repo Updated\n").unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "c2: lower max_tokens"]);
    let c2 = run_git(&repo, &["rev-parse", "--short=12", "HEAD"]);

    // Dry-run detects change without mutating WitnessDB
    let dry = sync_from_git(
        &mut h,
        &GitSyncOptions {
            repo_dir: repo.clone(),
            from_rev: Some("HEAD~1".into()),
            to_rev: "HEAD".into(),
            branch: None,
            dry_run: true,
        },
    )
    .unwrap();
    assert!(dry.dry_run);
    assert_eq!(dry.superseded.len(), 1);
    assert_eq!(dry.superseded[0].path, "config/limits.toml");
    assert!(h.world_health(None).unwrap().premise_tainted_assertions.is_empty());

    // Live sync on c2: supersedes ONLY tracked config/limits.toml (never imports README.md!)
    let rep2 = sync_from_git(
        &mut h,
        &GitSyncOptions {
            repo_dir: repo.clone(),
            from_rev: Some("HEAD~1".into()),
            to_rev: "HEAD".into(),
            branch: None,
            dry_run: false,
        },
    )
    .unwrap();
    assert_eq!(rep2.superseded.len(), 1);
    assert_eq!(rep2.superseded[0].new_source_id, format!("repo:config/limits.toml@{}", c2));
    assert_eq!(rep2.superseded[0].still_backed, vec![a_retry.id.clone()]);
    assert_eq!(rep2.superseded[0].directly_invalidated, vec![a_tokens.id.clone()]);
    assert_eq!(rep2.superseded[0].cascaded_stale.len(), 1);
    assert_eq!(rep2.superseded[0].cascaded_stale[0].assertion_id, a_derived.id);
    // Untracked README.md was NEVER duplicated into WitnessDB
    assert!(h.get_source(&format!("repo:README.md@{}", c2)).unwrap().is_none());

    // Idempotency: running sync again on c2 is a 100% no-op!
    let rep2_again = sync_from_git(
        &mut h,
        &GitSyncOptions {
            repo_dir: repo.clone(),
            from_rev: None,
            to_rev: "HEAD".into(),
            branch: None,
            dry_run: false,
        },
    )
    .unwrap();
    assert!(rep2_again.superseded.is_empty());
    assert_eq!(rep2_again.skipped_unchanged, 1);

    // Commit c3: now retry_limit changes 3 -> 5!
    // Because c2 re-anchored `a_retry` onto `repo:config/limits.toml@c2`, c3 catches it automatically!
    fs::write(
        repo.join("config/limits.toml"),
        b"max_tokens = 4096\nretry_limit = 5\n",
    )
    .unwrap();
    run_git(&repo, &["add", "config/limits.toml"]);
    run_git(&repo, &["commit", "-m", "c3: bump retry_limit"]);

    let rep3 = sync_from_git(
        &mut h,
        &GitSyncOptions {
            repo_dir: repo.clone(),
            from_rev: Some("HEAD~1".into()),
            to_rev: "HEAD".into(),
            branch: None,
            dry_run: false,
        },
    )
    .unwrap();
    assert_eq!(rep3.superseded.len(), 1);
    assert_eq!(rep3.superseded[0].directly_invalidated, vec![a_retry.id.clone()]);
    let health3 = h.world_health(None).unwrap();
    assert!(health3.premise_tainted_assertions.contains(&a_tokens.id));
    assert!(health3.premise_tainted_assertions.contains(&a_derived.id));
    assert!(health3.premise_tainted_assertions.contains(&a_retry.id));

    // Commit c4: register a fresh belief on c3, then `git rm config/limits.toml`!
    let c3 = run_git(&repo, &["rev-parse", "--short=12", "HEAD"]);
    let a_fresh = h
        .assert_fact(
            make_fact(
                "limits",
                "retry_v2",
                Value::Int(5),
                &format!("repo:config/limits.toml@{}", c3),
                "retry_limit = 5",
                vec![],
            ),
            Role::Reviewer,
            "agent",
        )
        .unwrap();
    run_git(&repo, &["rm", "config/limits.toml"]);
    run_git(&repo, &["commit", "-m", "c4: remove limits.toml"]);

    let rep4 = sync_from_git(
        &mut h,
        &GitSyncOptions {
            repo_dir: repo.clone(),
            from_rev: Some("HEAD~1".into()),
            to_rev: "HEAD".into(),
            branch: None,
            dry_run: false,
        },
    )
    .unwrap();
    assert_eq!(rep4.superseded.len(), 1);
    assert!(rep4.superseded[0].deleted_in_git);
    assert!(rep4.superseded[0].directly_invalidated.contains(&a_fresh.id));

    // Historical forensic audit from c1 STILL proves the original 8192 belief & verbatim quote!
    let hist = h
        .audit_belief("limits", "max_tokens", Some(&c1_db_commit[..12]), None, None)
        .unwrap();
    assert!(hist.verify_seal());
    assert_eq!(hist.values, vec![Value::Int(8192)]);

    // Git repository itself was NEVER mutated by WitnessDB!
    assert_eq!(run_git(&repo, &["status", "--porcelain"]), "");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn opt_in_git_hooks_fire_silently_on_real_commit_and_merge_and_preserve_user_hooks() {
    let root = temp_dir("hooks");
    let repo = root.join("repo");
    let db_dir = root.join("witnessdb");
    let marker_file = root.join("user_hook_marker.txt");
    fs::create_dir_all(&repo).unwrap();
    init_test_git_repo(&repo);

    // Pre-existing user post-commit hook MUST be preserved intact!
    let existing_hook = repo.join(".git/hooks/post-commit");
    fs::write(
        &existing_hook,
        format!("#!/bin/sh\necho USER_HOOK_RAN >> '{}'\n", marker_file.display()),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut p = fs::metadata(&existing_hook).unwrap().permissions();
        p.set_mode(0o755);
        fs::set_permissions(&existing_hook, p).unwrap();
    }

    // Initial repo commit BEFORE installing hooks
    fs::create_dir_all(repo.join("src")).unwrap();
    let policy_v1 = b"pub const REFUND_DAYS: u32 = 30;\npub const MAX_SEATS: u32 = 10;\n";
    fs::write(repo.join("src/policy.rs"), policy_v1).unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "init policy"]);
    let c1 = run_git(&repo, &["rev-parse", "--short=12", "HEAD"]);

    let (a_refund_id, a_seats_id) = {
        let h = WitnessHarness::open_disk(&db_dir).unwrap();
        let s1 = SourceRef::repo("src/policy.rs", &c1).unwrap();
        h.register_source(
            &s1,
            "src/policy.rs",
            None,
            None,
            Some(policy_v1),
            Confidentiality::public(),
            Role::Reviewer,
            "agent",
        )
        .unwrap();
        let a1 = h
            .assert_fact(
                make_fact(
                    "policy",
                    "refund_days",
                    Value::Int(30),
                    &s1.as_canonical_id(),
                    "REFUND_DAYS: u32 = 30",
                    vec![],
                ),
                Role::Reviewer,
                "agent",
            )
            .unwrap();
        let a2 = h
            .assert_fact(
                make_fact(
                    "policy",
                    "max_seats",
                    Value::Int(10),
                    &s1.as_canonical_id(),
                    "MAX_SEATS: u32 = 10",
                    vec![],
                ),
                Role::Reviewer,
                "agent",
            )
            .unwrap();
        (a1.id, a2.id)
    };

    // Install opt-in read-only hooks pointing to the compiled `witness` binary!
    let witness_bin = PathBuf::from(env!("CARGO_BIN_EXE_witness"));
    let inst = install_git_hooks(&repo, &db_dir, &witness_bin).unwrap();
    assert_eq!(inst.installed.len(), 2);

    // 1. Real `git commit` modifying REFUND_DAYS -> post-commit hook fires automatically!
    fs::write(
        repo.join("src/policy.rs"),
        b"pub const REFUND_DAYS: u32 = 14;\npub const MAX_SEATS: u32 = 10;\n",
    )
    .unwrap();
    run_git(&repo, &["add", "src/policy.rs"]);
    run_git(&repo, &["commit", "-m", "shorten refund window"]);

    // Verify existing user hook STILL ran AND WitnessDB automatically caught `a_refund_id`!
    let marker = fs::read_to_string(&marker_file).unwrap();
    assert!(marker.contains("USER_HOOK_RAN"));
    {
        let h = WitnessHarness::open_disk(&db_dir).unwrap();
        let health = h.world_health(None).unwrap();
        assert!(
            health.premise_tainted_assertions.contains(&a_refund_id),
            "post-commit hook should have tainted refund_days: {:?}",
            health
        );
        assert!(
            !health.premise_tainted_assertions.contains(&a_seats_id),
            "max_seats remained verbatim and must stay clean"
        );
    }

    // 2. Real feature branch merge (`post-merge` hook) modifying MAX_SEATS!
    // Create branch from main, edit MAX_SEATS, commit on feature (temporarily bypass post-commit
    // on feature via --no-verify to prove `post-merge` catches it on merge into main!).
    run_git(&repo, &["checkout", "-b", "feat/seats"]);
    fs::write(
        repo.join("src/policy.rs"),
        b"pub const REFUND_DAYS: u32 = 14;\npub const MAX_SEATS: u32 = 25;\n",
    )
    .unwrap();
    run_git(&repo, &["add", "src/policy.rs"]);
    run_git(&repo, &["commit", "--no-verify", "-m", "raise max seats"]);
    run_git(&repo, &["checkout", "main"]);
    run_git(&repo, &["merge", "--no-ff", "feat/seats", "-m", "merge feat/seats"]);

    {
        let h = WitnessHarness::open_disk(&db_dir).unwrap();
        let health = h.world_health(None).unwrap();
        assert!(
            health.premise_tainted_assertions.contains(&a_seats_id),
            "post-merge hook should have tainted max_seats: {:?}",
            health
        );
    }

    // 3. Uninstall hooks: removes WitnessDB block cleanly while keeping user's original hook!
    let uninst = uninstall_git_hooks(&repo).unwrap();
    assert_eq!(uninst.removed.len(), 2);
    let hook_after = fs::read_to_string(&existing_hook).unwrap();
    assert!(hook_after.contains("USER_HOOK_RAN"));
    assert!(!hook_after.contains("witnessdb-sync"));
    assert!(!repo.join(".git/hooks/post-merge").exists());

    let _ = fs::remove_dir_all(&root);
}
