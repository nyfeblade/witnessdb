//! End-to-end interactive showcase demonstrating all 7 WitnessDB breakthroughs.

use std::collections::BTreeMap;

use crate::engine::{AggOp, ProposalInput, QueryContext, WitnessDB};
use crate::model::{
    CommitLane, Confidentiality, EvidenceGrounding, KeySpec, Label, MergePolicy, Polarity,
    Procedure, ProcedureBranch, ProcedureStep, Provenance, Role, SourceType, TriState, ValidWindow,
    Value,
};
use crate::query::execute_wql;

pub fn run_demo() -> Result<(), String> {
    println!("==================================================================");
    println!("  WitnessDB — Causal, Epistemic, Content-Addressed Database Demo");
    println!("==================================================================\n");

    let mut db = WitnessDB::in_memory()?;

    // 1. Governance, Quote Grounding, Separation of Powers & Valid-Time Splicing
    println!("[1] Evidence-Grounded Assertions, Separation of Powers & Valid-Time Splicing");
    let src_docs = db
        .register_source(
            "Official Product Docs",
            "https://docs.example.com/lamp",
            SourceType::OfficialDoc,
            Some("Docs Team".to_string()),
            Some("2026-08-20".to_string()),
            Some(b"Turn the lamp on at 08:00 local time. Starting 2026-10-01, turn the lamp on at 09:00 local time. The lamp may turn on from the porch."),
            Confidentiality::public(),
            Role::Reviewer,
            "alice",
        )
        .map_err(|e| e.to_string())?;

    // Contributor proposes old schedule (Lane 2 Governed -> Proposed)
    let p1 = db
        .commit_assertion(
            ProposalInput {
                entity: "lamp".into(),
                attribute: "on_time".into(),
                value: Value::Str("08:00".into()),
                polarity: Polarity::Positive,
                claim: "The lamp turns on at 08:00 local time.".into(),
                particulars: None,
                kind: "product_fact".into(),
                provenance: Provenance::Recorded,
                grounding: EvidenceGrounding::FullQuote {
                    quote: "Turn the lamp on at 08:00 local time".into(),
                    source_line: format!("Source: {}", src_docs.url),
                },
                source_ids: vec![src_docs.id.clone()],
                source_date: Some("2026-08-20".into()),
                source_timestamp: None,
                feature_version: None,
                valid_window: ValidWindow::default(),
                properties: BTreeMap::new(),
                key_spec: None,
                derived_from: Vec::new(),
                confidentiality: Confidentiality::public(),
                lane: CommitLane::Lane2Governed,
                hedged: TriState::Unattested,
                approval_id: None,
            },
            Role::Contributor,
            "scout-bot",
        )
        .map_err(|e| e.to_string())?;

    // Structural separation-of-powers enforcement: Maintainer tries to accept -> BLOCKED!
    let blocked = db.review_accept(&p1.id, None, None, Role::Maintainer, "maint-bot");
    println!("  - Maintainer tried to accept {}: {}", p1.id, blocked.unwrap_err());

    // Reviewer accepts p1; Maintainer verifies it
    db.review_accept(
        &p1.id,
        Some(TriState::AttestedFalse {
            by: "alice".into(),
            at: "2026-08-21".into(),
        }),
        None,
        Role::Reviewer,
        "alice",
    )
    .map_err(|e| e.to_string())?;
    db.maintain_verify(&p1.id, "2026-08-21", Role::Maintainer, "maint-bot")
        .map_err(|e| e.to_string())?;

    // New schedule starting 2026-10-01 supersedes p1
    let p2 = db
        .commit_assertion(
            ProposalInput {
                entity: "lamp".into(),
                attribute: "on_time".into(),
                value: Value::Str("09:00".into()),
                polarity: Polarity::Positive,
                claim: "Starting 2026-10-01, the lamp turns on at 09:00 local time.".into(),
                particulars: None,
                kind: "product_fact".into(),
                provenance: Provenance::Recorded,
                grounding: EvidenceGrounding::FullQuote {
                    quote: "Starting 2026-10-01, turn the lamp on at 09:00 local time".into(),
                    source_line: format!("Source: {}", src_docs.url),
                },
                source_ids: vec![src_docs.id.clone()],
                source_date: Some("2026-09-25".into()),
                source_timestamp: None,
                feature_version: None,
                valid_window: ValidWindow {
                    start: Some("2026-10-01".into()),
                    end: None,
                    condition: None,
                },
                properties: BTreeMap::new(),
                key_spec: None,
                derived_from: Vec::new(),
                confidentiality: Confidentiality::public(),
                lane: CommitLane::Lane2Governed,
                hedged: TriState::Unattested,
                approval_id: None,
            },
            Role::Contributor,
            "scout-bot",
        )
        .map_err(|e| e.to_string())?;

    // Counterfactual query BEFORE accepting p2!
    let cf = execute_wql(&mut db, &format!("GET lamp.on_time AT 2026-10-15 WITH PROPOSAL {}", p2.id))?;
    println!("  - Counterfactual preview before accept: {}", cf.summary.lines().next().unwrap_or(""));

    db.review_accept(&p2.id, None, None, Role::Reviewer, "alice")
        .map_err(|e| e.to_string())?;
    db.maintain_replace(&p1.id, &p2.id, Role::Maintainer, "maint-bot")
        .map_err(|e| e.to_string())?;

    let sept = execute_wql(&mut db, "GET lamp.on_time AT 2026-09-15")?;
    let oct = execute_wql(&mut db, "GET lamp.on_time AT 2026-10-15")?;
    println!("  - Valid-time splice (Sept 15): {}", sept.summary.lines().next().unwrap_or(""));
    println!("  - Valid-time splice (Oct 15):  {}\n", oct.summary.lines().next().unwrap_or(""));

    // 2. Provenance Semiring Math (Uncertainty-Preserving Aggregation!)
    println!("[2] Provenance Semiring Math: SUM(arr) across clean + disputed + hedged deals");
    let src_crm = db
        .register_source(
            "CRM Export",
            "https://crm.internal/q4",
            SourceType::OfficialDoc,
            None,
            Some("2026-12-01".into()),
            None,
            Confidentiality::single(Label::Team("sales".into())),
            Role::Reviewer,
            "alice",
        )
        .map_err(|e| e.to_string())?;
    let src_call = db
        .register_source(
            "Sales Call Notes",
            "https://calls.internal/acme",
            SourceType::OfficialDoc,
            None,
            Some("2026-12-05".into()),
            None,
            Confidentiality::single(Label::Private("client:acme".into())),
            Role::Reviewer,
            "alice",
        )
        .map_err(|e| e.to_string())?;

    // Clean deal: 100k
    db.commit_assertion(
        ProposalInput::axiomatic("deal_beta", "arr", Value::Int(100_000), "stripe:beta"),
        Role::System,
        "stripe",
    )
    .map_err(|e| e.to_string())?;
    // Disputed deal (CRM says 50k, Call Notes say 75k)
    let d1 = db
        .commit_assertion(
            ProposalInput {
                entity: "deal_acme".into(),
                attribute: "arr".into(),
                value: Value::Int(50_000),
                polarity: Polarity::Positive,
                claim: "Acme ARR is 50000.".into(),
                particulars: None,
                kind: "fact".into(),
                provenance: Provenance::Recorded,
                grounding: EvidenceGrounding::NoQuoteYet,
                source_ids: vec![src_crm.id.clone()],
                source_date: Some("2026-12-01".into()),
                source_timestamp: None,
                feature_version: None,
                valid_window: ValidWindow::default(),
                properties: BTreeMap::new(),
                key_spec: None,
                derived_from: Vec::new(),
                confidentiality: Confidentiality::single(Label::Team("sales".into())),
                lane: CommitLane::Lane1Autonomous,
                hedged: TriState::AttestedFalse { by: "alice".into(), at: "2026-12-01".into() },
                approval_id: None,
            },
            Role::Reviewer,
            "alice",
        )
        .map_err(|e| e.to_string())?;
    let d2 = db
        .commit_assertion(
            ProposalInput {
                entity: "deal_acme".into(),
                attribute: "arr".into(),
                value: Value::Int(75_000),
                polarity: Polarity::Positive,
                claim: "Acme ARR is 75000.".into(),
                particulars: None,
                kind: "fact".into(),
                provenance: Provenance::Recorded,
                grounding: EvidenceGrounding::NoQuoteYet,
                source_ids: vec![src_call.id.clone()],
                source_date: Some("2026-12-05".into()),
                source_timestamp: None,
                feature_version: None,
                valid_window: ValidWindow::default(),
                properties: BTreeMap::new(),
                key_spec: None,
                derived_from: Vec::new(),
                confidentiality: Confidentiality::single(Label::Private("client:acme".into())),
                lane: CommitLane::Lane1Autonomous,
                hedged: TriState::AttestedFalse { by: "alice".into(), at: "2026-12-05".into() },
                approval_id: None,
            },
            Role::Reviewer,
            "alice",
        )
        .map_err(|e| e.to_string())?;
    db.maintain_conflict(&d1.id, &d2.id, Role::Maintainer, "maint-bot")
        .map_err(|e| e.to_string())?;
    // Hedged deal: maybe 40k
    db.commit_assertion(
        ProposalInput {
            entity: "deal_gamma".into(),
            attribute: "arr".into(),
            value: Value::Int(40_000),
            polarity: Polarity::Positive,
            claim: "Gamma ARR may be 40000.".into(),
            particulars: None,
            kind: "fact".into(),
            provenance: Provenance::Reported,
            grounding: EvidenceGrounding::NoQuoteYet,
            source_ids: vec![src_crm.id.clone()],
            source_date: None,
            source_timestamp: None,
            feature_version: None,
            valid_window: ValidWindow::default(),
            properties: BTreeMap::new(),
            key_spec: None,
            derived_from: Vec::new(),
            confidentiality: Confidentiality::single(Label::Team("sales".into())),
            lane: CommitLane::Lane1Autonomous,
            hedged: TriState::AttestedTrue { by: "alice".into(), at: "2026-12-06".into() },
            approval_id: None,
        },
        Role::Reviewer,
        "alice",
    )
    .map_err(|e| e.to_string())?;

    let agg = db.aggregate(
        AggOp::Sum,
        "arr",
        &[],
        &BTreeMap::new(),
        &QueryContext::default(),
        None,
    )?;
    println!(
        "  - SUM(arr): confirmed_floor={:?}, disputed_interval=[{:?}, {:?}], hedged_delta={}, bound={:?}",
        agg.confirmed_value, agg.interval_min, agg.interval_max, agg.hedged_delta, agg.bound
    );
    println!(
        "  - Automatic confidentiality join of aggregate: [{}]\n",
        agg.confidentiality
    );

    // 3. Confidentiality Lattice Leak Protection & Causal Truth Maintenance
    println!("[3] Information-Flow Confidentiality Gate & Causal Truth Maintenance (TMS)");
    let leak_attempt = db.commit_assertion(
        ProposalInput {
            entity: "public_report".into(),
            attribute: "summary".into(),
            value: Value::Str("Acme is at 75k".into()),
            polarity: Polarity::Positive,
            claim: "Public report cites Acme.".into(),
            particulars: None,
            kind: "derived".into(),
            provenance: Provenance::Recorded,
            grounding: EvidenceGrounding::NoQuoteYet,
            source_ids: Vec::new(),
            source_date: None,
            source_timestamp: None,
            feature_version: None,
            valid_window: ValidWindow::default(),
            properties: BTreeMap::new(),
            key_spec: None,
            derived_from: vec![d2.id.clone()],
            confidentiality: Confidentiality::public(), // Attempt to downgrade Private -> Public!
            lane: CommitLane::Lane1Autonomous,
            hedged: TriState::Unattested,
            approval_id: None,
        },
        Role::Reviewer,
        "rogue-agent",
    );
    println!("  - Rogue agent tried leaking private:client:acme -> public: {}", leak_attempt.unwrap_err());

    // Properly classified derived decision depending on p2 (lamp.on_time = 09:00)
    let derived = db
        .commit_assertion(
            ProposalInput {
                entity: "building_hvac".into(),
                attribute: "warmup_time".into(),
                value: Value::Str("08:45".into()),
                polarity: Polarity::Positive,
                claim: "HVAC starts 15m before lamp on_time.".into(),
                particulars: None,
                kind: "derived".into(),
                provenance: Provenance::Recorded,
                grounding: EvidenceGrounding::NoQuoteYet,
                source_ids: Vec::new(),
                source_date: None,
                source_timestamp: None,
                feature_version: None,
                valid_window: ValidWindow::default(),
                properties: BTreeMap::new(),
                key_spec: None,
                derived_from: vec![p2.id.clone()],
                confidentiality: Confidentiality::public(),
                lane: CommitLane::Lane1Autonomous,
                hedged: TriState::Unattested,
                approval_id: None,
            },
            Role::Reviewer,
            "planner-agent",
        )
        .map_err(|e| e.to_string())?;

    // Supersede p2 -> TMS automatically taints `derived`!
    let p3 = db
        .commit_assertion(
            ProposalInput::axiomatic("lamp", "on_time", Value::Str("10:00".into()), "ops:override"),
            Role::System,
            "ops",
        )
        .map_err(|e| e.to_string())?;
    let taint = db
        .maintain_replace(&p2.id, &p3.id, Role::Maintainer, "maint-bot")
        .map_err(|e| e.to_string())?;
    println!(
        "  - Replacing {} -> {} automatically tainted downstream: {:?}",
        p2.id, p3.id, taint.tainted_downstream
    );
    let trace = db.trace(&derived.id)?;
    println!("  - TRACE {}: premise_tainted={:?}\n", derived.id, trace.premise_tainted);

    // 4. O(1) Agent Sandbox Branching & Conflict-Tolerant 3-Way Merge
    println!("[4] O(1) Agent Branches & Conflict-Tolerant 3-Way Merge");
    db.register_key_spec(
        KeySpec {
            name: "service_limit".into(),
            key_fields: vec!["entity".into(), "attribute".into()],
            merge_policy: MergePolicy::MaterializeDispute,
            min_provenance: Provenance::Reported,
            recheck_days: Some(30),
            requires_owner_approval: false,
        },
        Role::Reviewer,
        "alice",
    )
    .map_err(|e| e.to_string())?;

    db.fork_branch(Some("main"), "agent_alpha")?;
    db.fork_branch(Some("main"), "agent_beta")?;

    db.checkout("agent_alpha")?;
    let mut inp_a = ProposalInput::axiomatic("api_gateway", "rate_limit", Value::Int(500), "alpha:1");
    inp_a.key_spec = Some("service_limit".into());
    db.commit_assertion(inp_a, Role::System, "agent-alpha")
        .map_err(|e| e.to_string())?;

    db.checkout("agent_beta")?;
    let mut inp_b = ProposalInput::axiomatic("api_gateway", "rate_limit", Value::Int(1000), "beta:1");
    inp_b.key_spec = Some("service_limit".into());
    db.commit_assertion(inp_b, Role::System, "agent-beta")
        .map_err(|e| e.to_string())?;

    db.checkout("main")?;
    let m1 = db.merge_branch("agent_alpha", Some("main"), "coord", Role::Owner)?;
    let m2 = db.merge_branch("agent_beta", Some("main"), "coord", Role::Owner)?;
    println!(
        "  - Merged agent_alpha ({} conflicts) and agent_beta ({} conflict -> {:?})",
        m1.conflicts.len(),
        m2.conflicts.len(),
        m2.conflicts.first().map(|c| c.resolution.as_str())
    );
    let merged_q = execute_wql(&mut db, "GET api_gateway.rate_limit")?;
    println!("  - Post-merge read on main: {}\n", merged_q.summary.lines().next().unwrap_or(""));

    // 5. Safe Open-World Procedure Execution (Suspends instead of silent `else` fallthrough!)
    println!("[5] Safe Open-World Procedure Execution (Suspends on NOT_STATED)");
    let proc = db
        .register_procedure(
            Procedure {
                id: "restart_lamp".into(),
                name: "Failed lamp restart".into(),
                steps: vec![
                    ProcedureStep {
                        step_num: 1,
                        actor: Some("Clerk".into()),
                        action: "Check lamp health status".into(),
                        branches: vec![
                            ProcedureBranch {
                                entity: "lamp".into(),
                                attribute: "health".into(),
                                expected: Value::Str("failed".into()),
                                is_otherwise: false,
                                next_step: 2,
                            },
                            ProcedureBranch {
                                entity: String::new(),
                                attribute: String::new(),
                                expected: Value::Null,
                                is_otherwise: true,
                                next_step: 3,
                            },
                        ],
                        next: None,
                        ends: false,
                    },
                    ProcedureStep {
                        step_num: 2,
                        actor: Some("Clerk".into()),
                        action: "Restart the lamp".into(),
                        branches: Vec::new(),
                        next: None,
                        ends: true,
                    },
                    ProcedureStep {
                        step_num: 3,
                        actor: Some("Clerk".into()),
                        action: "Leave lamp untouched".into(),
                        branches: Vec::new(),
                        next: None,
                        ends: true,
                    },
                ],
            },
            Role::Reviewer,
            "alice",
        )
        .map_err(|e| e.to_string())?;
    let p_wait = db.eval_procedure_by_id(&proc.id, &QueryContext::default())?;
    println!("  - When lamp.health is NOT_STATED -> {:?}\n", p_wait.status);

    // 6. Progressive Crystallization with Content-Hash Memoization
    println!("[6] Progressive Crystallization & Transactional BM25 Memoization");
    db.register_source(
        "Ops Runbook Raw",
        "https://wiki.internal/ops",
        SourceType::OfficialDoc,
        None,
        Some("2026-12-20".into()),
        Some(b"Deployment standards: cache_cluster.ttl_seconds = 300. backup_worker.region is us-east-1."),
        Confidentiality::public(),
        Role::Reviewer,
        "alice",
    )
    .map_err(|e| e.to_string())?;
    let c1 = db.crystallize("cache_cluster backup_worker", 5, true, &QueryContext::default(), "crys-agent")?;
    let c2 = db.crystallize("cache_cluster backup_worker", 5, false, &QueryContext::default(), "crys-agent")?;
    println!(
        "  - Pass 1: scanned={} cache_hits={} extracted={} (staged proposals)",
        c1.docs_scanned, c1.cache_hits, c1.hits.len()
    );
    println!(
        "  - Pass 2 (same artifact hash): scanned={} cache_hits={} (zero redundant extraction!)",
        c2.docs_scanned, c2.cache_hits
    );

    let status = execute_wql(&mut db, "STATUS")?;
    println!("\nFinal DB Status:\n  {}", status.summary);
    Ok(())
}
