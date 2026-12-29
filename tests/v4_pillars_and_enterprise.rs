//! WitnessDB v4 End-to-End Integration Tests:
//! 1. Pillar 1 ("Git for Truth"): hierarchical `/` branch names (`agent/hotl-run-1`),
//!    atomic unified 3-way merge (SQL tables + epistemic assertions + canonical sources +
//!    BM25 + causal indexes + ID collision remapping), and Lane 2 propose/accept/reject.
//! 2. Pillar 1 (Multi-Agent Concurrency): 16-worker GroupCommitHandle batching with fault
//!    isolation + 10-worker `commit_with_retry` hot-key contention (zero lost updates).
//! 3. Pillar 2 ("Live Self-Consistent World Model"): `supersede_source` verbatim quote
//!    re-verification, transitive `idx/dep/*` causal ripple with hop depth, standing watch
//!    triggers, and `world_health()` telemetry.
//! 4. Pillar 3 ("Auditable AI System of Record"): bi-temporal cryptographic Forensic Audit
//!    Certificates ("what did the AI believe on Tuesday?"), GDPR per-subject envelope
//!    crypto-shredding preserving Merkle commit integrity, IAM ClaimMapper + JSONL AuditLog,
//!    incremental PITR backup mirror, and single-file SHA-256-sealed `.wdb` archives.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use witnessdb::model::{
    Clearance, CommitLane, Confidentiality, EvidenceGrounding, Label, Polarity, Provenance, Role,
    Status, TriState, ValidWindow, Value, Verdict,
};
use witnessdb::relational::{
    Cell, ColType, ColumnDef, IvmAggKind, IvmInvariant, OccError, QueuedWriteOp, RowMeta, Scalar,
    WorldMode,
};
use witnessdb::{
    export_wdb_file, import_wdb_file, restore_from_backup, sync_backup_mirror, ClaimMapper,
    ConcurrentRelationalDB, DecryptedPayload, ProposalInput, QuoteVerificationStatus, SourceRef,
    WitnessHarness,
};

fn temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "witnessdb_v4_{}_{}_{}",
        name,
        std::process::id(),
        nanos
    ));
    let _ = fs::remove_dir_all(&dir);
    dir
}

#[test]
fn pillar1_hotl_slash_branches_atomic_unified_merge_and_lane2_governance() {
    let dir = temp_dir("hotl_merge");
    {
        let mut h = WitnessHarness::open_disk(&dir).unwrap();
        h.sql("CREATE TABLE tasks (id INT PRIMARY KEY, title TEXT, status TEXT);")
            .unwrap();
        h.sql("INSERT INTO tasks VALUES (1, 'Bootstrap', 'done');")
            .unwrap();

        // 1. Hierarchical slash branch names (`agent/hotl-run-1`, `agent/codex-run-2`) work in Rust & SQL!
        h.sql("CREATE BRANCH agent/hotl-run-1;").unwrap();
        h.fork_branch("agent/codex-run-2").unwrap();
        // Prefix collision (`agent` vs `agent/hotl-run-1`) MUST be rejected cleanly!
        assert!(h.fork_branch("agent").is_err());

        // 2. Diverge on `agent/hotl-run-1`: SQL row + canonical repo SourceRef + assertion + Lane 2 proposal
        h.sql("USE BRANCH agent/hotl-run-1;").unwrap();
        h.sql("INSERT INTO tasks VALUES (2, 'Merge epistemic keys', 'done');")
            .unwrap();
        let router_ref = SourceRef::repo("src/router.rs", "aaa111").unwrap();
        h.register_source(
            &router_ref,
            "router.rs",
            None,
            None,
            Some(b"const MAX_RETRIES: u32 = 5; // router policy"),
            Confidentiality::public(),
            Role::Reviewer,
            "hotl-agent",
        )
        .unwrap();
        let a_branch = h
            .assert_fact(
                ProposalInput {
                    entity: "router".into(),
                    attribute: "max_retries".into(),
                    value: Value::Int(5),
                    polarity: Polarity::Positive,
                    claim: "Router allows 5 retries.".into(),
                    particulars: None,
                    kind: "fact".into(),
                    provenance: Provenance::Recorded,
                    grounding: EvidenceGrounding::FullQuote {
                        quote: "MAX_RETRIES: u32 = 5".into(),
                        source_line: "L1".into(),
                    },
                    source_ids: vec![router_ref.as_canonical_id()],
                    source_date: Some("2026-12-28".into()),
                    source_timestamp: None,
                    feature_version: None,
                    valid_window: ValidWindow::default(),
                    properties: BTreeMap::new(),
                    key_spec: None,
                    derived_from: Vec::new(),
                    confidentiality: Confidentiality::public(),
                    lane: CommitLane::Lane1Autonomous,
                    hedged: TriState::AttestedFalse {
                        by: "hotl".into(),
                        at: "2026-12-28".into(),
                    },
                    approval_id: None,
                },
                Role::Reviewer,
                "hotl-agent",
            )
            .unwrap();
        // Propose a Lane 2 governed belief (must stay Proposed, NOT InEffect!)
        let prop = h
            .propose_fact(
                ProposalInput {
                    entity: "router".into(),
                    attribute: "timeout_ms".into(),
                    value: Value::Int(2500),
                    polarity: Polarity::Positive,
                    claim: "Proposed timeout 2500ms.".into(),
                    particulars: None,
                    kind: "fact".into(),
                    provenance: Provenance::Recorded,
                    grounding: EvidenceGrounding::NoQuoteYet,
                    source_ids: vec![router_ref.as_canonical_id()],
                    source_date: Some("2026-12-28".into()),
                    source_timestamp: None,
                    feature_version: None,
                    valid_window: ValidWindow::default(),
                    properties: BTreeMap::new(),
                    key_spec: None,
                    derived_from: vec![a_branch.id.clone()],
                    confidentiality: Confidentiality::public(),
                    lane: CommitLane::Lane2Governed,
                    hedged: TriState::Unattested,
                    approval_id: None,
                },
                "contributor-agent",
            )
            .unwrap();
        assert_eq!(prop.status, Status::Proposed);

        // 3. Meanwhile on `main`: independently write DIFFERENT SQL row, DIFFERENT source, and
        //    DIFFERENT assertion (which also allocates `A-0001` independently -> tests ID collision remap!)
        h.sql("USE BRANCH main;").unwrap();
        h.sql("INSERT INTO tasks VALUES (3, 'Mainline task', 'open');")
            .unwrap();
        let adr_ref = SourceRef::adr("0010-routing").unwrap();
        h.register_source(
            &adr_ref,
            "ADR 0010",
            None,
            None,
            Some(b"ADR: default pool size is 32."),
            Confidentiality::public(),
            Role::Reviewer,
            "main-agent",
        )
        .unwrap();
        let a_main = h
            .assert_fact(
                ProposalInput::axiomatic("pool", "size", Value::Int(32), adr_ref.as_canonical_id()),
                Role::System,
                "main-agent",
            )
            .unwrap();
        assert_eq!(a_main.id, a_branch.id); // Same sequential ID on both diverged branches!

        // 4. ATOMIC UNIFIED 3-WAY MERGE of `agent/hotl-run-1` into `main`!
        let rep = h.merge_branch("agent/hotl-run-1", Some("main")).unwrap();
        assert_eq!(rep.rows_merged, 1);
        assert!(
            rep.epistemic_keys_merged > 0,
            "unified merge MUST merge epistemic assertions, sources, BM25, and graph indexes"
        );

        // Verify SQL rows from BOTH branches exist on `main`
        let tasks = h.sql("SELECT COUNT(*) FROM tasks").unwrap();
        assert_eq!(tasks[0].rows[0][0].as_deref(), Some("3"));

        // Verify BOTH canonical sources exist on `main` AND BM25 finds the merged branch's source!
        assert!(h.get_source("repo:src/router.rs@aaa111").unwrap().is_some());
        assert!(h.get_source("adr:0010-routing").unwrap().is_some());
        let bm25 = h.search_bm25("MAX_RETRIES router", 5, None).unwrap();
        assert!(bm25.iter().any(|x| x.doc_id == "repo:src/router.rs@aaa111"));

        // Verify BOTH assertions resolve cleanly (collision ID remapped cleanly, zero data loss!)
        let w_router = h.get_witness("router", "max_retries", None).unwrap();
        assert_eq!(w_router.resolution.verdict, Verdict::Yes);
        assert_eq!(w_router.resolution.values, vec![Value::Int(5)]);
        assert_eq!(w_router.resolved_sources[0].id, "repo:src/router.rs@aaa111");

        let w_pool = h.get_witness("pool", "size", None).unwrap();
        assert_eq!(w_pool.resolution.verdict, Verdict::Yes);
        assert_eq!(w_pool.resolution.values, vec![Value::Int(32)]);

        // Verify Lane 2 proposal merged cleanly and is NOT yet active until Reviewer accepts!
        let w_to_before = h.get_witness("router", "timeout_ms", None).unwrap();
        assert_eq!(w_to_before.resolution.verdict, Verdict::NotStated);
        let proposals = h.list_proposals().unwrap();
        assert_eq!(proposals.len(), 1);
        let merged_prop_id = proposals[0].id.clone();

        // Contributor CANNOT accept their own proposal (Separation of Powers!)
        assert!(h
            .accept_proposal(&merged_prop_id, false, Role::Contributor, "contributor-agent")
            .is_err());
        // Reviewer accepts -> immediately becomes Yes!
        h.accept_proposal(&merged_prop_id, false, Role::Reviewer, "lead-reviewer")
            .unwrap();
        let w_to_after = h.get_witness("router", "timeout_ms", None).unwrap();
        assert_eq!(w_to_after.resolution.verdict, Verdict::Yes);
        assert_eq!(w_to_after.resolution.values, vec![Value::Int(2500)]);
    }

    // Reopen from disk -> slash branches & unified merged state MUST survive cleanly!
    {
        let mut h2 = WitnessHarness::open_disk(&dir).unwrap();
        let branches = h2.sql("SHOW BRANCHES").unwrap();
        let bnames: Vec<&str> = branches[0]
            .rows
            .iter()
            .filter_map(|r| r[0].as_deref())
            .collect();
        assert!(bnames.contains(&"agent/hotl-run-1"));
        assert!(bnames.contains(&"agent/codex-run-2"));
        let w = h2.get_witness("router", "max_retries", None).unwrap();
        assert_eq!(w.resolution.verdict, Verdict::Yes);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pillar1_multi_agent_16_writers_group_commit_zero_lost_updates() {
    let db = ConcurrentRelationalDB::in_memory().unwrap();
    {
        let mut g = db.write().unwrap();
        g.create_table(
            "agent_events",
            WorldMode::Closed,
            vec![
                ColumnDef::new("id", ColType::Int64),
                ColumnDef::new("agent", ColType::Int64),
                ColumnDef::new("delta", ColType::Int64),
            ],
            0,
        )
        .unwrap();
        g.create_group_by_view("agent_sums", "agent_events", "agent", "delta", IvmAggKind::Sum)
            .unwrap();
        g.add_invariant(IvmInvariant {
            name: "non_neg_agent".into(),
            view_name: "agent_sums".into(),
            min_sum: Some(0.0),
            max_sum: None,
            max_count: None,
        })
        .unwrap();
        g.create_table(
            "shared_counter",
            WorldMode::Closed,
            vec![
                ColumnDef::new("id", ColType::Int64),
                ColumnDef::new("val", ColType::Int64),
            ],
            0,
        )
        .unwrap();
        g.put_row(
            "shared_counter",
            None,
            vec![Cell::Known(Scalar::Int64(1)), Cell::Known(Scalar::Int64(0))],
            RowMeta::default(),
        )
        .unwrap();
    }

    // 1. 16 concurrent agent threads writing 20 events each (320 valid ops) + 1 bad thread
    //    violating `non_neg_agent` -> fault isolation ensures bad op fails while all 320 succeed!
    let group_handle = db.spawn_group_commit_writer(32, 200);
    let mut handles = Vec::new();
    for agent_id in 0..16i64 {
        let gh = group_handle.clone();
        handles.push(thread::spawn(move || {
            for seq in 0..20i64 {
                let row_id = agent_id * 100 + seq;
                gh.submit(QueuedWriteOp::PutRow {
                    branch: "main".into(),
                    table: "agent_events".into(),
                    schema_version: None,
                    cells: vec![
                        Cell::Known(Scalar::Int64(row_id)),
                        Cell::Known(Scalar::Int64(agent_id)),
                        Cell::Known(Scalar::Int64(10)),
                    ],
                    meta: RowMeta::default(),
                })
                .expect("valid group-commit write must succeed");
            }
        }));
    }
    // Deliberate bad op in the middle of the storm -> MUST fail with InvariantViolation!
    let bad_gh = group_handle.clone();
    let bad_handle = thread::spawn(move || {
        bad_gh.submit(QueuedWriteOp::PutRow {
            branch: "main".into(),
            table: "agent_events".into(),
            schema_version: None,
            cells: vec![
                Cell::Known(Scalar::Int64(999_999)),
                Cell::Known(Scalar::Int64(99)),
                Cell::Known(Scalar::Int64(-500)),
            ],
            meta: RowMeta::default(),
        })
    });

    for h in handles {
        h.join().unwrap();
    }
    assert!(matches!(
        bad_handle.join().unwrap(),
        Err(OccError::InvariantViolation(_))
    ));
    drop(group_handle);

    {
        let g = db.read().unwrap();
        let rows = g.scan_all_rows("agent_events", None, None).unwrap();
        assert_eq!(rows.len(), 320, "all 320 valid multi-agent writes must land");
    }
    let m1 = db.metrics().snapshot();
    assert!(m1.group_batches > 0);
    assert!(
        m1.group_batches < 320,
        "group commit should coalesce concurrent writes (batches={})",
        m1.group_batches
    );

    // 2. 10 concurrent agents contending on the SAME hot key via `commit_with_retry` -> 0 lost updates!
    let ok_count = Arc::new(AtomicUsize::new(0));
    let mut rmw_handles = Vec::new();
    for _ in 0..10 {
        let cdb = db.clone();
        let okc = ok_count.clone();
        rmw_handles.push(thread::spawn(move || {
            for _ in 0..15 {
                cdb.commit_with_retry("main", 64, |g, tx| {
                    let row = g
                        .tx_get(tx, "shared_counter", &Scalar::Int64(1), None)?
                        .unwrap();
                    let cur = match row.cells[1] {
                        Cell::Known(Scalar::Int64(v)) => v,
                        _ => 0,
                    };
                    g.tx_put(
                        tx,
                        "shared_counter",
                        None,
                        vec![
                            Cell::Known(Scalar::Int64(1)),
                            Cell::Known(Scalar::Int64(cur + 1)),
                        ],
                        RowMeta::default(),
                    )
                })
                .expect("commit_with_retry should resolve contention cleanly");
                okc.fetch_add(1, Ordering::Relaxed);
            }
        }));
    }
    for h in rmw_handles {
        h.join().unwrap();
    }
    assert_eq!(ok_count.load(Ordering::Relaxed), 150);
    let final_val = {
        let g = db.read().unwrap();
        let r = g
            .get_row("shared_counter", &Scalar::Int64(1), None, None, &Clearance::admin(), None)
            .unwrap()
            .unwrap();
        match r.cells[1] {
            Cell::Known(Scalar::Int64(v)) => v,
            _ => -1,
        }
    };
    assert_eq!(final_val, 150, "ZERO lost updates on hot-key RMW contention");
}

#[test]
fn pillar2_live_self_consistent_world_model_source_ripple_and_health() {
    let h = WitnessHarness::in_memory().unwrap();
    let v1_ref = SourceRef::repo("config/limits.toml", "v1").unwrap();
    let v2_ref = SourceRef::repo("config/limits.toml", "v2").unwrap();

    h.register_source(
        &v1_ref,
        "limits.toml v1",
        None,
        None,
        Some(b"max_tokens = 8192\nretry_limit = 3\n"),
        Confidentiality::public(),
        Role::Reviewer,
        "ops",
    )
    .unwrap();

    let make_grounded = |ent: &str, attr: &str, val: Value, quote: &str, derived: Vec<String>| {
        ProposalInput {
            entity: ent.into(),
            attribute: attr.into(),
            value: val,
            polarity: Polarity::Positive,
            claim: format!("{}.{}", ent, attr),
            particulars: None,
            kind: "fact".into(),
            provenance: Provenance::Recorded,
            grounding: if quote.is_empty() {
                EvidenceGrounding::Axiomatic {
                    event_ref: "derived".into(),
                }
            } else {
                EvidenceGrounding::FullQuote {
                    quote: quote.into(),
                    source_line: "L1".into(),
                }
            },
            source_ids: if quote.is_empty() {
                Vec::new()
            } else {
                vec![v1_ref.as_canonical_id()]
            },
            source_date: Some("2026-12-28".into()),
            source_timestamp: None,
            feature_version: None,
            valid_window: ValidWindow::default(),
            properties: BTreeMap::new(),
            key_spec: None,
            derived_from: derived,
            confidentiality: Confidentiality::public(),
            lane: if quote.is_empty() {
                CommitLane::Lane0Axiomatic
            } else {
                CommitLane::Lane1Autonomous
            },
            hedged: TriState::AttestedFalse {
                by: "ops".into(),
                at: "2026-12-28".into(),
            },
            approval_id: None,
        }
    };

    let a1 = h
        .assert_fact(
            make_grounded("limits", "max_tokens", Value::Int(8192), "max_tokens = 8192", vec![]),
            Role::Reviewer,
            "ops",
        )
        .unwrap();
    let a2 = h
        .assert_fact(
            make_grounded("limits", "retry_limit", Value::Int(3), "retry_limit = 3", vec![]),
            Role::Reviewer,
            "ops",
        )
        .unwrap();
    let a3 = h
        .assert_fact(
            make_grounded("planner", "chunk_budget", Value::Int(6000), "", vec![a1.id.clone()]),
            Role::System,
            "planner",
        )
        .unwrap();
    let a4 = h
        .assert_fact(
            make_grounded(
                "fleet",
                "batch_plan",
                Value::Str("large".into()),
                "",
                vec![a3.id.clone()],
            ),
            Role::System,
            "planner",
        )
        .unwrap();

    h.add_watch("limits", "max_tokens", "ops").unwrap();

    // Reality moves! `max_tokens` changes 8192 -> 4096 while `retry_limit = 3` stays verbatim!
    let ripple = h
        .supersede_source(
            &v1_ref.as_canonical_id(),
            &v2_ref,
            "limits.toml v2",
            None,
            None,
            b"max_tokens = 4096\nretry_limit = 3\n",
            Confidentiality::public(),
            Role::Reviewer,
            "ops",
        )
        .unwrap();

    assert_eq!(ripple.still_backed, vec![a2.id.clone()]);
    assert_eq!(ripple.directly_invalidated, vec![a1.id.clone()]);
    assert_eq!(ripple.cascaded_stale.len(), 2);
    assert!(ripple
        .cascaded_stale
        .iter()
        .any(|c| c.assertion_id == a3.id && c.hop == 1 && c.root_cause_id == a1.id));
    assert!(ripple
        .cascaded_stale
        .iter()
        .any(|c| c.assertion_id == a4.id && c.hop == 2 && c.root_cause_id == a1.id));

    // World Health immediately surfaces the exact 3 tainted conclusions (A1, A3, A4) and leaves A2 clean!
    let health = h.world_health(Some("2026-12-28")).unwrap();
    assert_eq!(health.active_in_effect, 4);
    assert!(health.premise_tainted_assertions.contains(&a1.id));
    assert!(health.premise_tainted_assertions.contains(&a3.id));
    assert!(health.premise_tainted_assertions.contains(&a4.id));
    assert!(!health.premise_tainted_assertions.contains(&a2.id));
}

#[test]
fn pillar3_forensic_audit_certificate_gdpr_crypto_shred_iam_and_backup_wdb() {
    let dir = temp_dir("enterprise");
    let backup_dir = temp_dir("enterprise_backup");
    let restore_dir = temp_dir("enterprise_restore");
    let wdb_path = temp_dir("enterprise_wdb").join("snapshot.wdb");
    let unpack_dir = temp_dir("enterprise_unpack");

    let tuesday_commit: String;
    {
        let h = WitnessHarness::open_disk(&dir).unwrap();

        // 1. Tuesday policy belief
        let adr_q1 = SourceRef::adr("refund-2026-q1").unwrap();
        h.register_source(
            &adr_q1,
            "Refund Policy Q1",
            None,
            None,
            Some(b"Customers receive a 30-day full refund on annual plans."),
            Confidentiality::public(),
            Role::Reviewer,
            "legal",
        )
        .unwrap();
        let a_tue = h
            .assert_fact(
                ProposalInput {
                    entity: "policy".into(),
                    attribute: "refund_days".into(),
                    value: Value::Int(30),
                    polarity: Polarity::Positive,
                    claim: "30-day full refund.".into(),
                    particulars: None,
                    kind: "fact".into(),
                    provenance: Provenance::Recorded,
                    grounding: EvidenceGrounding::FullQuote {
                        quote: "30-day full refund".into(),
                        source_line: "L1".into(),
                    },
                    source_ids: vec![adr_q1.as_canonical_id()],
                    source_date: Some("2026-12-22".into()),
                    source_timestamp: None,
                    feature_version: None,
                    valid_window: ValidWindow::default(),
                    properties: BTreeMap::new(),
                    key_spec: None,
                    derived_from: Vec::new(),
                    confidentiality: Confidentiality::public(),
                    lane: CommitLane::Lane1Autonomous,
                    hedged: TriState::AttestedFalse {
                        by: "legal".into(),
                        at: "2026-12-22".into(),
                    },
                    approval_id: None,
                },
                Role::Reviewer,
                "legal",
            )
            .unwrap();
        tuesday_commit = h
            .db()
            .read()
            .unwrap()
            .store()
            .repo()
            .branch_head("main")
            .unwrap()
            .to_hex();

        // 2. Wednesday policy update replacing Tuesday's belief
        let adr_q2 = SourceRef::adr("refund-2026-q2").unwrap();
        h.register_source(
            &adr_q2,
            "Refund Policy Q2",
            None,
            None,
            Some(b"Updated policy: 14-day full refund on annual plans."),
            Confidentiality::public(),
            Role::Reviewer,
            "legal",
        )
        .unwrap();
        let a_wed = h
            .assert_fact(
                ProposalInput {
                    entity: "policy".into(),
                    attribute: "refund_days".into(),
                    value: Value::Int(14),
                    polarity: Polarity::Positive,
                    claim: "14-day full refund.".into(),
                    particulars: None,
                    kind: "fact".into(),
                    provenance: Provenance::Recorded,
                    grounding: EvidenceGrounding::FullQuote {
                        quote: "14-day full refund".into(),
                        source_line: "L1".into(),
                    },
                    source_ids: vec![adr_q2.as_canonical_id()],
                    source_date: Some("2026-12-23".into()),
                    source_timestamp: None,
                    feature_version: None,
                    valid_window: ValidWindow::default(),
                    properties: BTreeMap::new(),
                    key_spec: None,
                    derived_from: Vec::new(),
                    confidentiality: Confidentiality::public(),
                    lane: CommitLane::Lane1Autonomous,
                    hedged: TriState::AttestedFalse {
                        by: "legal".into(),
                        at: "2026-12-23".into(),
                    },
                    approval_id: None,
                },
                Role::Reviewer,
                "legal",
            )
            .unwrap();
        h.record_replacement(&a_tue.id, &a_wed.id, Role::Maintainer, "legal")
            .unwrap();

        // 3. Forensic Audit Certificate: "What did the AI believe on Tuesday, and which exact quote backed it?"
        let tue_cert = h
            .audit_belief(
                "policy",
                "refund_days",
                Some(&tuesday_commit[..12]),
                None,
                Some("2026-12-22"),
            )
            .unwrap();
        assert!(tue_cert.verify_seal());
        assert_eq!(tue_cert.verdict, Verdict::Yes);
        assert_eq!(tue_cert.values, vec![Value::Int(30)]);
        assert_eq!(tue_cert.cited_evidence.len(), 1);
        assert_eq!(
            tue_cert.cited_evidence[0].quote_verification,
            QuoteVerificationStatus::VerifiedVerbatim
        );
        assert_eq!(tue_cert.cited_evidence[0].source_refs[0].id, "adr:refund-2026-q1");

        // Current HEAD certificate shows Wednesday's 14-day policy!
        let wed_cert = h
            .audit_belief("policy", "refund_days", None, None, Some("2026-12-23"))
            .unwrap();
        assert!(wed_cert.verify_seal());
        assert_eq!(wed_cert.values, vec![Value::Int(14)]);
        assert_eq!(wed_cert.cited_evidence[0].source_refs[0].id, "adr:refund-2026-q2");

        // 4. GDPR Envelope Crypto-Shredding: store PII encrypted, verify plaintext hidden in CAS,
        //    shred DEK in O(1), confirm Redacted on read & audit while Merkle Commit DAG stays 100% intact!
        let kyc_ref = SourceRef::run("kyc-cust-42").unwrap();
        h.register_encrypted_source(
            &kyc_ref,
            "customer:42",
            "Customer 42 KYC",
            None,
            None,
            b"Customer Alice SSN 999-00-1234",
            Role::Reviewer,
            "compliance",
        )
        .unwrap();
        // Raw CAS blob contains ONLY encrypted envelope (zero plaintext SSN!)
        let raw_cas = h.get_source_body(&kyc_ref.as_canonical_id()).unwrap().unwrap();
        assert!(!String::from_utf8_lossy(&raw_cas).contains("999-00-1234"));
        // Transparent decryption succeeds before shred
        assert_eq!(
            h.get_source_body_decrypted(&kyc_ref.as_canonical_id()).unwrap(),
            Some(DecryptedPayload::Plaintext(b"Customer Alice SSN 999-00-1234".to_vec()))
        );
        // Assert fact citing encrypted source with verbatim quote verified transparently via keystore!
        let mut pii_in = ProposalInput::axiomatic(
            "customer_42",
            "kyc_status",
            Value::Str("verified".into()),
            kyc_ref.as_canonical_id(),
        );
        pii_in.claim = "Customer 42 KYC verified.".into();
        pii_in.source_ids = vec![kyc_ref.as_canonical_id()];
        pii_in.provenance = Provenance::Recorded;
        pii_in.grounding = EvidenceGrounding::FullQuote {
            quote: "SSN 999-00-1234".into(),
            source_line: "L1".into(),
        };
        pii_in.lane = CommitLane::Lane1Autonomous;
        pii_in.confidentiality = Confidentiality::single(Label::Private("customer:42".into()));
        h.assert_fact(pii_in.clone(), Role::Reviewer, "compliance").unwrap();

        // Execute GDPR Right-to-be-Forgotten!
        let receipt = h.shred_subject("customer:42").unwrap();
        assert!(receipt.was_present);
        // Citing the shredded source in a new assertion is now rejected!
        assert!(h.assert_fact(pii_in, Role::Reviewer, "compliance").is_err());
        assert!(matches!(
            h.get_source_body_decrypted(&kyc_ref.as_canonical_id()).unwrap(),
            Some(DecryptedPayload::Redacted { ref subject, .. }) if subject == "customer:42"
        ));
        let pii_cert = h
            .audit_belief("customer_42", "kyc_status", None, None, None)
            .unwrap();
        assert_eq!(
            pii_cert.cited_evidence[0].quote_verification,
            QuoteVerificationStatus::RedactedGdprShredded
        );
        assert_eq!(
            pii_cert.cited_evidence[0].quote.as_deref(),
            Some("[REDACTED: GDPR crypto-shredded]")
        );
        // Prolly Merkle Tree cryptographic integrity remains 100% valid across history!
        h.db()
            .read()
            .unwrap()
            .store()
            .repo()
            .tree_for_branch("main")
            .unwrap()
            .verify_integrity()
            .unwrap();

        // 5. IAM ClaimMapper maps startup params to Role + Clearance with strict default-deny
        let mapper = ClaimMapper::default();
        let alice = mapper.map_pg_startup(&[
            ("user".into(), "alice".into()),
            ("options".into(), "role=reviewer;teams=eng,sec".into()),
        ]);
        assert_eq!(alice.role, Role::Reviewer);
        assert!(alice.clearance.can_read(&Confidentiality::single(Label::Team("eng".into()))));
        assert!(!alice.clearance.can_read(&Confidentiality::single(Label::Secret)));

        // AuditLog captured our operations and wrote `audit.jsonl`!
        assert!(!h.recent_audit_log(10).is_empty());
        assert!(dir.join("audit.jsonl").exists());
    }

    // 6. Incremental PITR Backup Mirror (excludes keystore.json by default!) + Verified Restore
    let b1 = sync_backup_mirror(&dir, &backup_dir, false).unwrap();
    assert!(b1.files_copied > 0);
    assert!(b1.keystore_excluded);
    assert!(!backup_dir.join("keystore.json").exists());
    let b2 = sync_backup_mirror(&dir, &backup_dir, false).unwrap();
    assert!(b2.files_skipped_unchanged >= 1, "2nd mirror sync must skip sealed segments");

    let r_st = restore_from_backup(&backup_dir, &restore_dir).unwrap();
    assert!(r_st.branches_verified >= 1 && r_st.total_keys_verified > 0);
    let restored_h = WitnessHarness::open_disk(&restore_dir).unwrap();
    let restored_tue = restored_h
        .audit_belief("policy", "refund_days", Some(&tuesday_commit[..12]), None, Some("2026-12-22"))
        .unwrap();
    assert_eq!(restored_tue.values, vec![Value::Int(30)]);

    // 7. Single-File Portable `.wdb` Archive (SHA-256 tamper detection + verified unpack!)
    let w_st = export_wdb_file(&dir, &wdb_path, false).unwrap();
    assert!(w_st.files_packed > 0 && w_st.archive_bytes > 40);
    let imp_st = import_wdb_file(&wdb_path, &unpack_dir).unwrap();
    assert_eq!(imp_st.branches_verified, r_st.branches_verified);

    // Flip 1 byte in `.wdb` -> MUST reject with SHA-256 seal mismatch!
    let mut bad_bytes = fs::read(&wdb_path).unwrap();
    bad_bytes[10] ^= 0xFF;
    let bad_wdb = wdb_path.with_extension("corrupt.wdb");
    fs::write(&bad_wdb, bad_bytes).unwrap();
    assert!(import_wdb_file(&bad_wdb, temp_dir("should_fail")).is_err());

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&backup_dir);
    let _ = fs::remove_dir_all(&restore_dir);
    let _ = fs::remove_dir_all(wdb_path.parent().unwrap());
    let _ = fs::remove_dir_all(&unpack_dir);
}
