//! Tests for Uncertainty-Preserving Provenance Semiring math, Open-World Procedure
//! suspension semantics, WQL execution, and the JSON-RPC 2.0 MCP server.

use std::collections::BTreeMap;

use witnessdb::engine::{AggOp, BoundKind, ProcedureStatus, ProposalInput, QueryContext, WitnessDB};
use witnessdb::json::Json;
use witnessdb::mcp::handle_rpc;
use witnessdb::model::{
    CommitLane, CompletenessWitness, Confidentiality, EvidenceGrounding, Label, Polarity,
    Procedure, ProcedureBranch, ProcedureStep, Provenance, Role, SourceType, Status, TriState,
    ValidWindow, Value,
};
use witnessdb::query::execute_wql;

#[test]
fn provenance_semiring_sum_interval_hedge_bounds_and_confidentiality_join() {
    let mut db = WitnessDB::in_memory().unwrap();
    let s_sales = db
        .register_source(
            "CRM",
            "https://crm.local",
            SourceType::OfficialDoc,
            None,
            None,
            None,
            Confidentiality::single(Label::Team("sales".into())),
            Role::Reviewer,
            "rev",
        )
        .unwrap();
    let s_priv = db
        .register_source(
            "Private Call",
            "https://call.local",
            SourceType::OfficialDoc,
            None,
            None,
            None,
            Confidentiality::single(Label::Private("client:x".into())),
            Role::Reviewer,
            "rev",
        )
        .unwrap();

    // Two clean deals: 100 and 200 -> confirmed_floor = 300
    db.commit_assertion(
        ProposalInput::axiomatic("d1", "arr", Value::Int(100), "e1"),
        Role::System,
        "sys",
    )
    .unwrap();
    db.commit_assertion(
        ProposalInput::axiomatic("d2", "arr", Value::Int(200), "e2"),
        Role::System,
        "sys",
    )
    .unwrap();

    // One disputed deal: 50 vs 80 -> interval becomes [350, 380]
    let da = db
        .commit_assertion(
            ProposalInput {
                entity: "d3".into(),
                attribute: "arr".into(),
                value: Value::Int(50),
                polarity: Polarity::Positive,
                claim: "d3 is 50.".into(),
                particulars: None,
                kind: "fact".into(),
                provenance: Provenance::Recorded,
                grounding: EvidenceGrounding::NoQuoteYet,
                source_ids: vec![s_sales.id.clone()],
                source_date: None,
                source_timestamp: None,
                feature_version: None,
                valid_window: ValidWindow::default(),
                properties: BTreeMap::new(),
                key_spec: None,
                derived_from: Vec::new(),
                confidentiality: Confidentiality::single(Label::Team("sales".into())),
                lane: CommitLane::Lane1Autonomous,
                hedged: TriState::Unattested,
                approval_id: None,
            },
            Role::Reviewer,
            "rev",
        )
        .unwrap();
    let db_row = db
        .commit_assertion(
            ProposalInput {
                entity: "d3".into(),
                attribute: "arr".into(),
                value: Value::Int(80),
                polarity: Polarity::Positive,
                claim: "d3 is 80.".into(),
                particulars: None,
                kind: "fact".into(),
                provenance: Provenance::Recorded,
                grounding: EvidenceGrounding::NoQuoteYet,
                source_ids: vec![s_priv.id.clone()],
                source_date: None,
                source_timestamp: None,
                feature_version: None,
                valid_window: ValidWindow::default(),
                properties: BTreeMap::new(),
                key_spec: None,
                derived_from: Vec::new(),
                confidentiality: Confidentiality::single(Label::Private("client:x".into())),
                lane: CommitLane::Lane1Autonomous,
                hedged: TriState::Unattested,
                approval_id: None,
            },
            Role::Reviewer,
            "rev",
        )
        .unwrap();
    db.maintain_conflict(&da.id, &db_row.id, Role::Maintainer, "m")
        .unwrap();

    // One hedged deal: 40 -> hedged_delta = 40
    db.commit_assertion(
        ProposalInput {
            entity: "d4".into(),
            attribute: "arr".into(),
            value: Value::Int(40),
            polarity: Polarity::Positive,
            claim: "d4 may be 40.".into(),
            particulars: None,
            kind: "fact".into(),
            provenance: Provenance::Reported,
            grounding: EvidenceGrounding::NoQuoteYet,
            source_ids: vec![s_sales.id.clone()],
            source_date: None,
            source_timestamp: None,
            feature_version: None,
            valid_window: ValidWindow::default(),
            properties: BTreeMap::new(),
            key_spec: None,
            derived_from: Vec::new(),
            confidentiality: Confidentiality::single(Label::Team("sales".into())),
            lane: CommitLane::Lane1Autonomous,
            hedged: TriState::AttestedTrue { by: "rev".into(), at: "now".into() },
            approval_id: None,
        },
        Role::Reviewer,
        "rev",
    )
    .unwrap();

    let agg = db
        .aggregate(AggOp::Sum, "arr", &[], &BTreeMap::new(), &QueryContext::default(), None)
        .unwrap();
    assert_eq!(agg.confirmed_value, Some(300.0));
    assert_eq!(agg.confirmed_count, 2);
    assert_eq!(agg.disputed_groups, 1);
    assert_eq!(agg.interval_min, Some(350.0));
    assert_eq!(agg.interval_max, Some(380.0));
    assert_eq!(agg.hedged_count, 1);
    assert_eq!(agg.hedged_delta, 40.0);
    assert_eq!(agg.bound, BoundKind::OpenWorldLowerBound);
    // Automatic confidentiality join must include BOTH Team("sales") and Private("client:x")!
    assert!(agg.confidentiality.labels().contains(&Label::Team("sales".into())));
    assert!(agg.confidentiality.labels().contains(&Label::Private("client:x".into())));

    // Now close scope with a CompletenessWitness -> bound flips to Exact!
    let cw = db
        .register_completeness(
            CompletenessWitness {
                id: String::new(),
                key_spec: "deal_arr".into(),
                scope_entity: None,
                scope_attr: Some("arr".into()),
                scope_props: BTreeMap::new(),
                status: Status::InEffect,
                hedged: TriState::AttestedFalse { by: "rev".into(), at: "now".into() },
                source_ids: vec![s_sales.id],
                note: "all Q4 deals".into(),
            },
            Role::Reviewer,
            "rev",
        )
        .unwrap();
    let agg_closed = db
        .aggregate(AggOp::Sum, "arr", &[], &BTreeMap::new(), &QueryContext::default(), None)
        .unwrap();
    assert_eq!(agg_closed.bound, BoundKind::Exact { witness_id: cw.id });
}

#[test]
fn open_world_procedure_suspends_instead_of_taking_otherwise_on_missing() {
    let mut db = WitnessDB::in_memory().unwrap();
    let proc = db
        .register_procedure(
            Procedure {
                id: "p_restart".into(),
                name: "Restart Check".into(),
                steps: vec![
                    ProcedureStep {
                        step_num: 1,
                        actor: Some("Ops".into()),
                        action: "Inspect log".into(),
                        branches: vec![
                            ProcedureBranch {
                                entity: "node1".into(),
                                attribute: "status".into(),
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
                        actor: Some("Ops".into()),
                        action: "Restart node".into(),
                        branches: Vec::new(),
                        next: None,
                        ends: true,
                    },
                    ProcedureStep {
                        step_num: 3,
                        actor: Some("Ops".into()),
                        action: "Leave untouched".into(),
                        branches: Vec::new(),
                        next: None,
                        ends: true,
                    },
                ],
            },
            Role::Reviewer,
            "rev",
        )
        .unwrap();

    // 1. node1.status is NOT_STATED -> MUST suspend (Waiting), NOT jump to `otherwise`!
    let t1 = db
        .eval_procedure_by_id(&proc.id, &QueryContext::default())
        .unwrap();
    assert!(matches!(t1.status, ProcedureStatus::Waiting { at_step: 1, .. }));

    // 2. Assert explicit Negative (node1.status != "failed") -> NOW `otherwise` fires cleanly!
    let mut neg = ProposalInput::axiomatic("node1", "status", Value::Str("failed".into()), "e_neg");
    neg.polarity = Polarity::Negative;
    db.commit_assertion(neg, Role::System, "sys").unwrap();
    let t2 = db
        .eval_procedure_by_id(&proc.id, &QueryContext::default())
        .unwrap();
    assert!(matches!(t2.status, ProcedureStatus::Completed));
    assert_eq!(t2.steps_taken.last().unwrap().step_num, 3);
}

#[test]
fn wql_and_mcp_jsonrpc_end_to_end() {
    let mut db = WitnessDB::in_memory().unwrap();
    execute_wql(&mut db, "ASSERT svc.replicas = 3 LANE 0").unwrap();
    let ask = execute_wql(&mut db, "ASK svc.replicas == 3").unwrap();
    assert_eq!(ask.json.get("verdict").and_then(|v| v.as_str()), Some("YES"));

    // Exercise MCP initialize, tools/list, and tools/call
    let init_req = Json::parse(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#).unwrap();
    let init_resp = handle_rpc(&mut db, &init_req).unwrap();
    assert_eq!(
        init_resp
            .get("result")
            .and_then(|r| r.get("serverInfo"))
            .and_then(|s| s.get("name"))
            .and_then(|n| n.as_str()),
        Some("witnessdb")
    );

    let list_req = Json::parse(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#).unwrap();
    let list_resp = handle_rpc(&mut db, &list_req).unwrap();
    let tools = list_resp
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(|t| t.as_array())
        .unwrap();
    assert!(tools.len() >= 10);

    let call_req = Json::parse(
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"wql","arguments":{"query":"GET svc.replicas"}}}"#,
    )
    .unwrap();
    let call_resp = handle_rpc(&mut db, &call_req).unwrap();
    assert_eq!(
        call_resp
            .get("result")
            .and_then(|r| r.get("isError"))
            .and_then(|b| b.as_bool()),
        Some(false)
    );
}
