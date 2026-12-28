//! Unified v1/v3 Harness Seam, Canonical SourceRef Convention, and Bounded Graph-Walk Tests.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use witnessdb::model::{
    Clearance, CommitLane, Confidentiality, EvidenceGrounding, Label, Polarity, Provenance, Role,
    TriState, ValidWindow, Value, Verdict,
};
use witnessdb::{
    EdgeKind, GraphWalkOptions, ProposalInput, SourceRef, WitnessHarness,
};

fn temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "witnessdb_unified_{}_{}_{}",
        name,
        std::process::id(),
        nanos
    ));
    let _ = fs::remove_dir_all(&dir);
    dir
}

#[test]
fn source_ref_convention_and_immutable_content_binding() {
    // 1. Canonical schemes parse & normalize cleanly
    let r = SourceRef::repo("./src/storage/prolly.rs", "71ba085").unwrap();
    assert_eq!(r.as_canonical_id(), "repo:src/storage/prolly.rs@71ba085");
    assert_eq!(SourceRef::parse("repo:src/storage/prolly.rs@71ba085").unwrap(), r);

    let a = SourceRef::adr("0004-siphash-caps").unwrap();
    assert_eq!(a.as_canonical_id(), "adr:0004-siphash-caps");
    assert_eq!(SourceRef::parse("adr:0004-siphash-caps").unwrap(), a);

    let run = SourceRef::run("ci-2026-12-28-01").unwrap();
    assert_eq!(run.as_canonical_id(), "run:ci-2026-12-28-01");

    let ev = SourceRef::eval("canonbench-v3").unwrap();
    assert_eq!(ev.as_canonical_id(), "eval:canonbench-v3");

    // 2. Malformed IDs are strictly rejected
    assert!(SourceRef::parse("repo:src/lib.rs").is_err()); // missing @commit
    assert!(SourceRef::parse("repo:../etc/passwd@abc").is_err()); // path traversal
    assert!(SourceRef::parse("adr:").is_err()); // empty id
    assert!(SourceRef::parse("S-0001").is_err()); // non-canonical scheme
    assert!(SourceRef::parse("run:has space").is_err());

    // 3. Immutable content binding in WitnessHarness
    let harness = WitnessHarness::in_memory().unwrap();
    let body = b"max_leaf_entries = 512; // SipHash-2-4 boundary cap";
    let s1 = harness
        .register_source(
            &r,
            "Prolly Tree implementation",
            None,
            None,
            Some(body),
            Confidentiality::public(),
            Role::Reviewer,
            "harness",
        )
        .unwrap();
    assert_eq!(s1.id, "repo:src/storage/prolly.rs@71ba085");

    // Re-registering identical content is idempotent
    let s2 = harness
        .register_source(
            &r,
            "Prolly Tree implementation",
            None,
            None,
            Some(body),
            Confidentiality::public(),
            Role::Reviewer,
            "harness",
        )
        .unwrap();
    assert_eq!(s1.content_hash, s2.content_hash);

    // Re-registering the SAME canonical SourceRef with DIFFERENT bytes MUST fail!
    let overwrite = harness.register_source(
        &r,
        "Tampered file",
        None,
        None,
        Some(b"different content"),
        Confidentiality::public(),
        Role::Reviewer,
        "harness",
    );
    assert!(overwrite.is_err(), "immutable canonical SourceRef must reject content mutation");
}

#[test]
fn unified_v1_v3_seam_bm25_witnesses_sql_and_vectors_on_one_db() {
    let dir = temp_dir("seam");
    {
        let mut harness = WitnessHarness::open_disk(&dir).unwrap();

        // 1. Standard v3 SQL + transactional vectors
        harness
            .sql(
                "CREATE TABLE chunks (id INT PRIMARY KEY, path TEXT, emb VECTOR(4));
                 INSERT INTO chunks VALUES (1, 'src/storage/prolly.rs', [1.0, 0.0, 0.0, 0.0]),
                                           (2, 'src/relational/schema.rs', [0.0, 1.0, 0.0, 0.0]);",
            )
            .unwrap();

        // 2. Register canonical SourceRef artifacts inside the EXACT SAME DB & Prolly Tree
        let repo_ref = SourceRef::repo("src/storage/prolly.rs", "71ba085").unwrap();
        let adr_ref = SourceRef::adr("0004-siphash-caps").unwrap();
        let src_body = b"WitnessDB uses SipHash-2-4 seeded boundaries with max_leaf_entries = 512.";
        let src_repo = harness
            .register_source(
                &repo_ref,
                "prolly.rs",
                None,
                None,
                Some(src_body),
                Confidentiality::public(),
                Role::Reviewer,
                "bot",
            )
            .unwrap();
        harness
            .register_source(
                &adr_ref,
                "ADR-0004 SipHash Caps",
                None,
                None,
                Some(b"Decision: persist per-DB 128-bit SipHash seed in meta.json."),
                Confidentiality::public(),
                Role::Reviewer,
                "bot",
            )
            .unwrap();

        // 3. Commit verbatim-grounded epistemic assertion pointing to canonical SourceRef!
        let a1 = harness
            .assert_fact(
                ProposalInput {
                    entity: "prolly".into(),
                    attribute: "max_leaf_entries".into(),
                    value: Value::Int(512),
                    polarity: Polarity::Positive,
                    claim: "Prolly leaves cap at 512 entries with SipHash-2-4 boundaries.".into(),
                    particulars: None,
                    kind: "fact".into(),
                    provenance: Provenance::Recorded,
                    grounding: EvidenceGrounding::FullQuote {
                        quote: "max_leaf_entries = 512".into(),
                        source_line: "L1".into(),
                    },
                    source_ids: vec![repo_ref.as_canonical_id()],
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
                        by: "bot".into(),
                        at: "2026-12-28".into(),
                    },
                    approval_id: None,
                },
                Role::Reviewer,
                "bot",
            )
            .unwrap();

        // 4. Unified BM25 Search works via BOTH Rust API and SQL!
        let bm25_rust = harness.search_bm25("SipHash 512", 5, None).unwrap();
        assert!(
            bm25_rust.iter().any(|h| h.doc_id == "repo:src/storage/prolly.rs@71ba085"),
            "BM25 should return canonical repo:path@commit source, got {:?}",
            bm25_rust
        );
        let bm25_sql = harness.sql("SEARCH BM25 'SipHash 512' LIMIT 5").unwrap();
        assert!(!bm25_sql[0].rows.is_empty());

        // 5. Proof Witness resolves cleanly via BOTH Rust API and SQL!
        let bundle = harness
            .get_witness("prolly", "max_leaf_entries", None)
            .unwrap();
        assert_eq!(bundle.resolution.verdict, Verdict::Yes);
        assert_eq!(bundle.resolution.values, vec![Value::Int(512)]);
        assert_eq!(bundle.resolved_sources.len(), 1);
        assert_eq!(bundle.resolved_sources[0].id, "repo:src/storage/prolly.rs@71ba085");
        assert_eq!(bundle.resolved_sources[0].scheme, "repo");
        assert_eq!(bundle.resolved_sources[0].content_hash, src_repo.content_hash);

        let witness_sql = harness.sql("WITNESS prolly.max_leaf_entries").unwrap();
        assert_eq!(witness_sql[0].rows[0][0].as_deref(), Some("YES"));
        assert!(witness_sql[0].rows[0][3]
            .as_deref()
            .unwrap()
            .contains("repo:src/storage/prolly.rs@71ba085#"));

        // 6. Vector search AND SQL rows remain seamlessly queryable on the exact same DB!
        let vhits = harness
            .vector_search("chunks", "emb", &[1.0, 0.0, 0.0, 0.0], 1)
            .unwrap();
        assert_eq!(vhits.len(), 1);

        // 7. Single O(1) branch fork isolates BOTH SQL tables AND epistemic assertions together!
        harness.fork_branch("exp").unwrap();
        harness.use_branch("exp").unwrap();
        harness
            .sql("INSERT INTO chunks VALUES (3, 'src/unified.rs', [0.0, 0.0, 1.0, 0.0]);")
            .unwrap();
        let a2 = harness
            .assert_fact(
                ProposalInput::axiomatic("exp_only", "flag", Value::Bool(true), "run:exp-1"),
                Role::System,
                "bot",
            )
            .unwrap();
        assert_ne!(a1.id, a2.id);

        harness.use_branch("main").unwrap();
        let main_chunks = harness.sql("SELECT COUNT(*) FROM chunks").unwrap();
        assert_eq!(main_chunks[0].rows[0][0].as_deref(), Some("2"));
        let main_exp = harness.get_witness("exp_only", "flag", None).unwrap();
        assert_eq!(main_exp.resolution.verdict, Verdict::NotStated);
    }

    // Reopen from disk and confirm unified state persisted intact!
    {
        let mut reopened = WitnessHarness::open_disk(&dir).unwrap();
        let w = reopened.get_witness("prolly", "max_leaf_entries", None).unwrap();
        assert_eq!(w.resolution.verdict, Verdict::Yes);
        assert_eq!(w.resolved_sources[0].id, "repo:src/storage/prolly.rs@71ba085");
        let rows = reopened.sql("SELECT path FROM chunks WHERE id = 1").unwrap();
        assert_eq!(rows[0].rows[0][0].as_deref(), Some("src/storage/prolly.rs"));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn bounded_graph_walk_context_packing_hops_nodes_edges_and_clearance() {
    let mut harness = WitnessHarness::in_memory().unwrap();
    let run_ref = SourceRef::run("ci-run-42").unwrap();
    harness
        .register_source(
            &run_ref,
            "CI Run 42",
            None,
            None,
            Some(b"test run output"),
            Confidentiality::public(),
            Role::Reviewer,
            "ci",
        )
        .unwrap();

    // Build causal chain A1 -> A2 -> A3 -> A4, plus conflict A2 <-> A_conf,
    // supersession A1 -> A1_new, and a Secret downstream node A_secret from A1!
    let make_input = |ent: &str, val: i64, derived: Vec<String>, conf: Confidentiality| {
        let mut p = ProposalInput::axiomatic(ent, "val", Value::Int(val), run_ref.as_canonical_id());
        p.source_ids = vec![run_ref.as_canonical_id()];
        p.derived_from = derived;
        p.confidentiality = conf;
        p
    };

    let a1 = harness
        .assert_fact(make_input("n1", 1, vec![], Confidentiality::public()), Role::System, "sys")
        .unwrap();
    let a2 = harness
        .assert_fact(
            make_input("n2", 2, vec![a1.id.clone()], Confidentiality::public()),
            Role::System,
            "sys",
        )
        .unwrap();
    let a3 = harness
        .assert_fact(
            make_input("n3", 3, vec![a2.id.clone()], Confidentiality::public()),
            Role::System,
            "sys",
        )
        .unwrap();
    let a4 = harness
        .assert_fact(
            make_input("n4", 4, vec![a3.id.clone()], Confidentiality::public()),
            Role::System,
            "sys",
        )
        .unwrap();
    let a_conf = harness
        .assert_fact(make_input("n2_alt", 99, vec![], Confidentiality::public()), Role::System, "sys")
        .unwrap();
    let a1_new = harness
        .assert_fact(make_input("n1", 10, vec![], Confidentiality::public()), Role::System, "sys")
        .unwrap();
    let a_secret = harness
        .assert_fact(
            make_input(
                "n_secret",
                777,
                vec![a1.id.clone()],
                Confidentiality::single(Label::Secret),
            ),
            Role::System,
            "sys",
        )
        .unwrap();

    harness
        .record_conflict(&a2.id, &a_conf.id, Role::Maintainer, "maint")
        .unwrap();
    harness
        .record_replacement(&a1.id, &a1_new.id, Role::Maintainer, "maint")
        .unwrap();

    // 1. 1-hop walk from A1 with public clearance: gets {A1, A2, A1_new}, NEVER A_secret, and truncates before A3/A_conf!
    let w1 = harness
        .walk_graph(
            &[a1.id.as_str()],
            &GraphWalkOptions {
                max_hops: 1,
                max_nodes: 32,
                allowed_edges: Vec::new(),
                clearance: Clearance::public_only(),
                include_evidence: true,
            },
        )
        .unwrap();
    let ids1: Vec<&str> = w1.nodes.iter().map(|n| n.id.as_str()).collect();
    assert!(ids1.contains(&a1.id.as_str()));
    assert!(ids1.contains(&a2.id.as_str()));
    assert!(ids1.contains(&a1_new.id.as_str()));
    assert!(!ids1.contains(&a3.id.as_str()), "hop 2 must not appear in 1-hop walk");
    assert!(!ids1.contains(&a_secret.id.as_str()), "secret node must be filtered by clearance");
    assert!(w1.truncated);

    // 2. 2-hop walk from A1: packs {A1, A2, A1_new, A3, A_conf} (including conflict edge!), stops before A4!
    let w2 = harness
        .walk_graph(
            &[a1.id.as_str()],
            &GraphWalkOptions {
                max_hops: 2,
                max_nodes: 32,
                allowed_edges: Vec::new(),
                clearance: Clearance::public_only(),
                include_evidence: true,
            },
        )
        .unwrap();
    let ids2: Vec<&str> = w2.nodes.iter().map(|n| n.id.as_str()).collect();
    assert!(ids2.contains(&a3.id.as_str()));
    assert!(ids2.contains(&a_conf.id.as_str()));
    assert!(!ids2.contains(&a4.id.as_str()), "hop 3 must not appear in 2-hop walk");
    assert!(w2.edges.iter().any(|e| e.kind == EdgeKind::ConflictsWith));
    assert!(w2.edges.iter().any(|e| e.kind == EdgeKind::ReplacedBy));
    assert!(w2.edges.iter().any(|e| e.kind == EdgeKind::DerivedBy));
    assert!(w2.truncated);

    // 3. Hard `max_nodes` cap works cleanly
    let w_cap = harness
        .walk_graph(&[a1.id.as_str()], &GraphWalkOptions::bounded(4, 3))
        .unwrap();
    assert_eq!(w_cap.nodes.len(), 3);
    assert!(w_cap.truncated);

    // 4. Edge-kind filter (`ConflictsWith` only from A2)
    let w_conf = harness
        .walk_graph(
            &[a2.id.as_str()],
            &GraphWalkOptions {
                max_hops: 2,
                max_nodes: 16,
                allowed_edges: vec![EdgeKind::ConflictsWith],
                clearance: Clearance::admin(),
                include_evidence: true,
            },
        )
        .unwrap();
    assert_eq!(w_conf.nodes.len(), 2);
    assert!(w_conf.edges.iter().all(|e| e.kind == EdgeKind::ConflictsWith));

    // 5. SQL `GRAPH WALK` returns the exact 2-hop bounded context table!
    let sql_walk = harness
        .sql(&format!("GRAPH WALK '{}' MAX_HOPS 2 MAX_NODES 10", a1.id))
        .unwrap();
    assert!(sql_walk[0].rows.len() >= 5);
}
