//! Tests for Causal Truth Maintenance (TMS), Standing Watch Triggers, Confidentiality
//! Lattice enforcement, Conflict-Tolerant 3-Way Branch Merge (all 5 policies), and
//! Progressive Crystallization with content-hash memoization.

use std::collections::BTreeMap;

use witnessdb::engine::{CommitError, ProposalInput, QueryContext, WitnessDB};
use witnessdb::model::{
    Clearance, CommitLane, Confidentiality, EvidenceGrounding, KeySpec, Label, MergePolicy,
    Polarity, Provenance, Role, SourceType, TriState, ValidWindow, Value, Verdict, Warning,
};

#[test]
fn causal_truth_maintenance_propagates_taint_across_multihop_dag() {
    let mut db = WitnessDB::in_memory().unwrap();
    let a = db
        .commit_assertion(
            ProposalInput::axiomatic("base_rate", "pct", Value::Int(5), "e1"),
            Role::System,
            "sys",
        )
        .unwrap();
    let mut b_inp = ProposalInput::axiomatic("loan_quote", "apr", Value::Int(7), "e2");
    b_inp.derived_from = vec![a.id.clone()];
    let b = db.commit_assertion(b_inp, Role::System, "sys").unwrap();

    let mut c_inp = ProposalInput::axiomatic("customer_offer", "monthly", Value::Int(1200), "e3");
    c_inp.derived_from = vec![b.id.clone()];
    let c = db.commit_assertion(c_inp, Role::System, "sys").unwrap();

    // Supersede `a` -> BOTH `b` and `c` must automatically flip to premise_tainted!
    let a2 = db
        .commit_assertion(
            ProposalInput::axiomatic("base_rate", "pct", Value::Int(6), "e4"),
            Role::System,
            "sys",
        )
        .unwrap();
    let taint = db
        .maintain_replace(&a.id, &a2.id, Role::Maintainer, "maint")
        .unwrap();
    assert_eq!(taint.tainted_downstream.len(), 2);
    assert!(taint.tainted_downstream.contains(&b.id));
    assert!(taint.tainted_downstream.contains(&c.id));

    let res_c = db
        .get("customer_offer", "monthly", &BTreeMap::new(), &QueryContext::default(), None)
        .unwrap();
    assert!(res_c
        .warnings
        .iter()
        .any(|w| matches!(w, Warning::StalePremise { .. })));

    let tr = db.trace(&c.id).unwrap();
    assert_eq!(tr.upstream_ancestors.len(), 2);
    assert!(tr.premise_tainted.is_some());
}

#[test]
fn standing_watches_fire_only_on_epistemic_transitions() {
    let mut db = WitnessDB::in_memory().unwrap();
    db.add_watch("deploy", "state", "ops").unwrap();
    assert!(db.last_watch_events.is_empty());

    // First write: None -> YES (fires!)
    let a1 = db
        .commit_assertion(
            ProposalInput::axiomatic("deploy", "state", Value::Str("green".into()), "e1"),
            Role::System,
            "ops",
        )
        .unwrap();
    assert_eq!(db.last_watch_events.len(), 1);
    assert_eq!(db.last_watch_events[0].to_verdict, Verdict::Yes);

    // Redundant same-value write: YES -> YES (does NOT fire!)
    db.commit_assertion(
        ProposalInput::axiomatic("deploy", "state", Value::Str("green".into()), "e2"),
        Role::System,
        "ops",
    )
    .unwrap();
    assert_eq!(db.last_watch_events.len(), 1);

    // Conflict transition: YES -> DISPUTED (fires!)
    let a2 = db
        .commit_assertion(
            ProposalInput::axiomatic("deploy", "state", Value::Str("red".into()), "e3"),
            Role::System,
            "ops",
        )
        .unwrap();
    db.maintain_conflict(&a1.id, &a2.id, Role::Maintainer, "maint")
        .unwrap();
    assert_eq!(db.last_watch_events.len(), 2);
    assert_eq!(db.last_watch_events[1].to_verdict, Verdict::Disputed);
}

#[test]
fn confidentiality_lattice_blocks_downgrades_and_enforces_clearance() {
    let mut db = WitnessDB::in_memory().unwrap();
    let priv_src = db
        .register_source(
            "Client Contract",
            "https://vault.local/c1",
            SourceType::OfficialDoc,
            None,
            None,
            None,
            Confidentiality::single(Label::Private("client:globex".into())),
            Role::Reviewer,
            "rev",
        )
        .unwrap();

    // Attempting to commit a Public fact backed by a Private source MUST fail!
    let leak = ProposalInput {
        entity: "globex".into(),
        attribute: "discount".into(),
        value: Value::Int(25),
        polarity: Polarity::Positive,
        claim: "Globex gets 25% off.".into(),
        particulars: None,
        kind: "fact".into(),
        provenance: Provenance::Recorded,
        grounding: EvidenceGrounding::NoQuoteYet,
        source_ids: vec![priv_src.id.clone()],
        source_date: None,
        source_timestamp: None,
        feature_version: None,
        valid_window: ValidWindow::default(),
        properties: BTreeMap::new(),
        key_spec: None,
        derived_from: Vec::new(),
        confidentiality: Confidentiality::public(),
        lane: CommitLane::Lane1Autonomous,
        hedged: TriState::Unattested,
        approval_id: None,
    };
    assert!(matches!(
        db.commit_assertion(leak.clone(), Role::Reviewer, "rev"),
        Err(CommitError::ConfidentialityLeak { .. })
    ));

    // Properly labeled fact commits cleanly!
    let mut safe = leak;
    safe.confidentiality = Confidentiality::single(Label::Private("client:globex".into()));
    db.commit_assertion(safe, Role::Reviewer, "rev").unwrap();

    // Public reader sees NOT_STATED with NO redaction leak; auditor with report_redaction_count sees RedactedRows(1)
    let mut pub_ctx = QueryContext::default();
    pub_ctx.clearance = Clearance::public_only();
    let r_pub = db
        .get("globex", "discount", &BTreeMap::new(), &pub_ctx, None)
        .unwrap();
    assert_eq!(r_pub.verdict, Verdict::NotStated);
    assert!(r_pub.warnings.is_empty());

    let mut audit_ctx = QueryContext::default();
    audit_ctx.clearance = Clearance::with_labels(vec![], true);
    let r_aud = db
        .get("globex", "discount", &BTreeMap::new(), &audit_ctx, None)
        .unwrap();
    assert_eq!(r_aud.verdict, Verdict::NotStated);
    assert!(r_aud
        .warnings
        .iter()
        .any(|w| matches!(w, Warning::RedactedRows { count: 1 })));
}

#[test]
fn conflict_tolerant_three_way_merge_policies() {
    let mut db = WitnessDB::in_memory().unwrap();
    for (name, policy) in [
        ("ks_dispute", MergePolicy::MaterializeDispute),
        ("ks_counter", MergePolicy::CrdtCounter),
        ("ks_set", MergePolicy::CrdtAddSet),
        ("ks_strict", MergePolicy::StrictAbort),
    ] {
        db.register_key_spec(
            KeySpec {
                name: name.into(),
                key_fields: vec!["entity".into(), "attribute".into()],
                merge_policy: policy,
                min_provenance: Provenance::Reported,
                recheck_days: None,
                requires_owner_approval: false,
            },
            Role::Reviewer,
            "rev",
        )
        .unwrap();
    }

    // Seed base counter = 10 on main
    let mut base_c = ProposalInput::axiomatic("metrics", "visits", Value::Int(10), "base");
    base_c.key_spec = Some("ks_counter".into());
    db.commit_assertion(base_c, Role::System, "sys").unwrap();

    // Fork two concurrent agent branches from main
    db.fork_branch(Some("main"), "agent_1").unwrap();
    db.fork_branch(Some("main"), "agent_2").unwrap();

    // Branch agent_1 writes: visits +5 (=15), tags=["rust"], config="A"
    db.checkout("agent_1").unwrap();
    let mut c1 = ProposalInput::axiomatic("metrics", "visits", Value::Int(5), "a1_c");
    c1.key_spec = Some("ks_counter".into());
    db.commit_assertion(c1, Role::System, "a1").unwrap();
    let mut s1 = ProposalInput::axiomatic("repo", "tags", Value::List(vec![Value::Str("rust".into())]), "a1_s");
    s1.key_spec = Some("ks_set".into());
    db.commit_assertion(s1, Role::System, "a1").unwrap();
    let mut d1 = ProposalInput::axiomatic("svc", "mode", Value::Str("fast".into()), "a1_d");
    d1.key_spec = Some("ks_dispute".into());
    db.commit_assertion(d1, Role::System, "a1").unwrap();

    // Branch agent_2 writes: visits +7 (=17), tags=["db"], config="safe"
    db.checkout("agent_2").unwrap();
    let mut c2 = ProposalInput::axiomatic("metrics", "visits", Value::Int(7), "a2_c");
    c2.key_spec = Some("ks_counter".into());
    db.commit_assertion(c2, Role::System, "a2").unwrap();
    let mut s2 = ProposalInput::axiomatic("repo", "tags", Value::List(vec![Value::Str("db".into())]), "a2_s");
    s2.key_spec = Some("ks_set".into());
    db.commit_assertion(s2, Role::System, "a2").unwrap();
    let mut d2 = ProposalInput::axiomatic("svc", "mode", Value::Str("safe".into()), "a2_d");
    d2.key_spec = Some("ks_dispute".into());
    db.commit_assertion(d2, Role::System, "a2").unwrap();

    // Merge agent_1 then agent_2 into main
    db.checkout("main").unwrap();
    db.merge_branch("agent_1", Some("main"), "coord", Role::Owner)
        .unwrap();
    let m2 = db
        .merge_branch("agent_2", Some("main"), "coord", Role::Owner)
        .unwrap();
    assert_eq!(m2.conflicts.len(), 3);

    // Verify all 3 merged results!
    let ctx = QueryContext::default();
    let visits = db.get("metrics", "visits", &BTreeMap::new(), &ctx, None).unwrap();
    assert_eq!(visits.values, vec![Value::Int(22)]); // 10 + 5 + 7 = 22!

    let tags = db.get("repo", "tags", &BTreeMap::new(), &ctx, None).unwrap();
    assert_eq!(
        tags.values,
        vec![Value::List(vec![Value::Str("rust".into()), Value::Str("db".into())])]
    );

    let mode = db.get("svc", "mode", &BTreeMap::new(), &ctx, None).unwrap();
    assert_eq!(mode.verdict, Verdict::Disputed);
    assert_eq!(mode.disputed_sides.len(), 2);

    // Test StrictAbort rejects concurrent collision
    db.fork_branch(Some("main"), "s_a").unwrap();
    db.fork_branch(Some("main"), "s_b").unwrap();
    db.checkout("s_a").unwrap();
    let mut sa = ProposalInput::axiomatic("vault", "pin", Value::Int(1111), "sa");
    sa.key_spec = Some("ks_strict".into());
    db.commit_assertion(sa, Role::System, "sa").unwrap();
    db.checkout("s_b").unwrap();
    let mut sb = ProposalInput::axiomatic("vault", "pin", Value::Int(2222), "sb");
    sb.key_spec = Some("ks_strict".into());
    db.commit_assertion(sb, Role::System, "sb").unwrap();
    db.checkout("main").unwrap();
    db.merge_branch("s_a", Some("main"), "coord", Role::Owner).unwrap();
    assert!(db.merge_branch("s_b", Some("main"), "coord", Role::Owner).is_err());
}

#[test]
fn progressive_crystallization_bm25_memoization_and_taint_inheritance() {
    let mut db = WitnessDB::in_memory().unwrap();
    db.register_source(
        "Team Notes",
        "https://notes.internal/arch",
        SourceType::OfficialDoc,
        None,
        Some("2026-12-19".into()),
        Some(b"Architecture notes: gateway.timeout_ms = 2500. billing.legacy_mode is not enabled."),
        Confidentiality::single(Label::Team("infra".into())),
        Role::Reviewer,
        "rev",
    )
    .unwrap();

    // Pass 1: extracts lazily & stages proposals inheriting `team:infra` confidentiality!
    let r1 = db
        .crystallize("gateway timeout_ms billing", 5, true, &QueryContext::default(), "crys")
        .unwrap();
    assert_eq!(r1.docs_scanned, 1);
    assert_eq!(r1.cache_hits, 0);
    assert_eq!(r1.hits.len(), 2);
    let staged_id = r1.hits[0].staged_assertion_id.clone().unwrap();
    let staged = db.get_assertion_by_id(&staged_id).unwrap().unwrap();
    assert!(staged.confidentiality.labels().contains(&Label::Team("infra".into())));

    // Pass 2: exact same artifact hash hits memoization cache!
    let r2 = db
        .crystallize("gateway timeout_ms billing", 5, false, &QueryContext::default(), "crys")
        .unwrap();
    assert_eq!(r2.cache_hits, 1);
    assert_eq!(r2.hits.len(), 2);
}
