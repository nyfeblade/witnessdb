//! End-to-End Tests for Clause-Level Context Hashing, `needs_recheck` Minimal Diffs,
//! `RESOLVE RECHECK` (API + SQL), Backward Compatibility, and `witness sync-git`.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use witnessdb::engine::ProposalInput;
use witnessdb::json::Json;
use witnessdb::model::{
    Assertion, CommitLane, Confidentiality, EvidenceGrounding, Polarity, Provenance,
    RecheckVerdict, Role, SourceRef, Status, TriState, ValidWindow, Value,
};
use witnessdb::unified::WitnessHarness;

static SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "witnessdb_recheck_{}_{}_{}",
        tag,
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn clause_qualifier_flip_all_to_enterprise_triggers_needs_recheck_cascade_and_sql_resolve() {
    let mut h = WitnessHarness::in_memory().unwrap();
    let v1_ref = SourceRef::adr("refund-policy-v1").unwrap();
    let v2_ref = SourceRef::adr("refund-policy-v2").unwrap();

    // Source v1: "All customers are eligible for a refund within 30 days."
    let body_v1 = b"All customers are eligible for a refund within 30 days.";
    h.register_source(
        &v1_ref,
        "Refund Policy v1",
        None,
        None,
        Some(body_v1),
        Confidentiality::public(),
        Role::Reviewer,
        "legal",
    )
    .unwrap();

    // A-1: grounded on quote substring "eligible for a refund within 30 days"
    // (does NOT include the governing qualifier "All" inside the quote!)
    let a1 = h
        .assert_fact(
            ProposalInput {
                entity: "policy".into(),
                attribute: "refund_scope".into(),
                value: Value::Str("all_customers".into()),
                polarity: Polarity::Positive,
                claim: "Refund policy covers all customers.".into(),
                particulars: None,
                kind: "fact".into(),
                provenance: Provenance::Recorded,
                grounding: EvidenceGrounding::FullQuote {
                    quote: "eligible for a refund within 30 days".into(),
                    source_line: "L1".into(),
                },
                source_ids: vec![v1_ref.as_canonical_id()],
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
                    by: "legal".into(),
                    at: "2026-12-28".into(),
                },
                approval_id: None,
            },
            Role::Reviewer,
            "legal",
        )
        .unwrap();

    // Clause anchor was captured & hashed at commit time!
    let anchor = a1
        .clause_anchor
        .as_ref()
        .expect("clause_anchor must be stored at commit time");
    assert_eq!(
        anchor.clause_text,
        "All customers are eligible for a refund within 30 days."
    );
    assert!(!anchor.clause_hash.is_zero());

    // A-2: dependent conclusion derived from A-1 ("Customer X qualifies for a 30-day refund")
    let a2 = h
        .assert_fact(
            ProposalInput {
                entity: "customer_x".into(),
                attribute: "qualifies_30d_refund".into(),
                value: Value::Bool(true),
                polarity: Polarity::Positive,
                claim: "Customer X qualifies for a 30-day refund.".into(),
                particulars: None,
                kind: "fact".into(),
                provenance: Provenance::Axiomatic,
                grounding: EvidenceGrounding::Axiomatic {
                    event_ref: "derived:eligibility".into(),
                },
                source_ids: Vec::new(),
                source_date: Some("2026-12-28".into()),
                source_timestamp: None,
                feature_version: None,
                valid_window: ValidWindow::default(),
                properties: BTreeMap::new(),
                key_spec: None,
                derived_from: vec![a1.id.clone()],
                confidentiality: Confidentiality::public(),
                lane: CommitLane::Lane0Axiomatic,
                hedged: TriState::AttestedFalse {
                    by: "system".into(),
                    at: "2026-12-28".into(),
                },
                approval_id: None,
            },
            Role::System,
            "planner",
        )
        .unwrap();

    // Source v2: "Enterprise customers are eligible for a refund within 30 days."
    // The quote substring "eligible for a refund within 30 days" STILL MATCHES verbatim,
    // yet the governing qualifier flipped from "All" -> "Enterprise"!
    let body_v2 = b"Enterprise customers are eligible for a refund within 30 days.";
    let ripple = h
        .supersede_source(
            &v1_ref.as_canonical_id(),
            &v2_ref,
            "Refund Policy v2",
            None,
            None,
            body_v2,
            Confidentiality::public(),
            Role::Reviewer,
            "legal",
        )
        .unwrap();

    // NEVER silently still_backed!
    assert!(
        ripple.still_backed.is_empty(),
        "qualifier flip must never be silently still_backed: {:?}",
        ripple
    );
    assert!(ripple.directly_invalidated.is_empty());
    assert_eq!(ripple.needs_recheck.len(), 1);
    let item = &ripple.needs_recheck[0];
    assert_eq!(item.assertion_id, a1.id);
    assert_eq!(
        item.old_clause,
        "All customers are eligible for a refund within 30 days."
    );
    assert_eq!(
        item.new_clause,
        "Enterprise customers are eligible for a refund within 30 days."
    );
    assert_eq!(item.minimal_diff, "\"All\" -> \"Enterprise\"");

    // A-2 cascades to `cascaded_stale` at hop 1!
    assert_eq!(ripple.cascaded_stale.len(), 1);
    assert_eq!(ripple.cascaded_stale[0].assertion_id, a2.id);
    assert_eq!(ripple.cascaded_stale[0].hop, 1);
    assert_eq!(ripple.cascaded_stale[0].root_cause_id, a1.id);

    // Persisted assertion & World Health both surface `needs_recheck` and `premise_tainted`!
    let a1_after = h.get_assertion(&a1.id).unwrap().unwrap();
    assert_eq!(
        a1_after.needs_recheck.as_ref().unwrap().minimal_diff,
        "\"All\" -> \"Enterprise\""
    );
    let health = h.world_health(None).unwrap();
    assert_eq!(health.needs_recheck_assertions, vec![a1.id.clone()]);
    assert!(health.premise_tainted_assertions.contains(&a2.id));

    // Resolve via SQL `RESOLVE RECHECK <id> AS refuted REASON "..."` (using unquoted ID & double-quoted reason!)
    let rs = h
        .sql(&format!(
            "RESOLVE RECHECK {} AS refuted REASON \"Policy narrowed from All to Enterprise; Customer X is Free tier\"",
            a1.id
        ))
        .unwrap();
    assert_eq!(rs[0].command_tag, "RESOLVE RECHECK");
    assert_eq!(rs[0].rows[0][0].as_deref(), Some(a1.id.as_str()));
    assert_eq!(rs[0].rows[0][1].as_deref(), Some("refuted"));
    assert_eq!(rs[0].rows[0][2].as_deref(), Some("rejected"));
    assert_eq!(rs[0].rows[0][5].as_deref(), Some(a2.id.as_str()));

    let a1_final = h.get_assertion(&a1.id).unwrap().unwrap();
    assert!(a1_final.needs_recheck.is_none());
    assert_eq!(a1_final.status, Status::Rejected);
    assert!(a1_final
        .recheck_resolution
        .as_deref()
        .unwrap()
        .contains("Policy narrowed from All to Enterprise"));

    let a2_final = h.get_assertion(&a2.id).unwrap().unwrap();
    assert!(a2_final
        .premise_tainted
        .as_deref()
        .unwrap()
        .contains("refuted on recheck"));

    let health_after = h.world_health(None).unwrap();
    assert!(health_after.needs_recheck_assertions.is_empty());
}

#[test]
fn resolve_recheck_still_backed_and_disputed_and_legacy_json_backward_compat() {
    // 1. Legacy Assertion JSON without `clause_anchor` / `needs_recheck` / `recheck_resolution` deserializes cleanly!
    let legacy_json = Json::parse(
        r#"{"approval_id":null,"attribute":"k","author":"a","claim":"c","clocks":{"source_date":null,"tx_time_ms":1,"valid_window":{"condition":null,"end":null,"start":null},"verified_date":null},"confidentiality":{"labels":["public"]},"conflicts_with":[],"derived_from":[],"entity":"e","feature_version":null,"grounding":{"kind":"no_quote_yet"},"hedged":{"state":"unattested"},"id":"A-0001","key_spec":null,"kind":"fact","lane":"lane1_autonomous","merged_into":null,"particulars":null,"polarity":"positive","premise_tainted":null,"properties":{},"provenance":"recorded","reject_reason":null,"related_to":[],"replaced_by":[],"replaces":[],"source_ids":[],"source_timestamp":null,"status":"in_effect","value":{"t":"int","v":1}}"#,
    )
    .unwrap();
    let parsed = Assertion::from_json(&legacy_json).unwrap();
    assert!(parsed.clause_anchor.is_none());
    assert!(parsed.needs_recheck.is_none());
    assert!(parsed.recheck_resolution.is_none());

    // 2. `still_backed` resolution clears `needs_recheck`, updates clause anchor, AND clears downstream taint!
    let h = WitnessHarness::in_memory().unwrap();
    let s1 = SourceRef::adr("sla-v1").unwrap();
    let s2 = SourceRef::adr("sla-v2").unwrap();
    let s3 = SourceRef::adr("sla-v3").unwrap();
    h.register_source(
        &s1,
        "SLA v1",
        None,
        None,
        Some(b"Paid accounts receive 99.9% uptime."),
        Confidentiality::public(),
        Role::Reviewer,
        "ops",
    )
    .unwrap();
    let a1 = h
        .assert_fact(
            ProposalInput {
                entity: "sla".into(),
                attribute: "uptime".into(),
                value: Value::Str("99.9%".into()),
                polarity: Polarity::Positive,
                claim: "Accounts receive 99.9% uptime.".into(),
                particulars: None,
                kind: "fact".into(),
                provenance: Provenance::Recorded,
                grounding: EvidenceGrounding::FullQuote {
                    quote: "receive 99.9% uptime".into(),
                    source_line: "L1".into(),
                },
                source_ids: vec![s1.as_canonical_id()],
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
            },
            Role::Reviewer,
            "ops",
        )
        .unwrap();
    let a2 = h
        .assert_fact(
            ProposalInput {
                entity: "dashboard".into(),
                attribute: "badge".into(),
                value: Value::Str("three_nines".into()),
                polarity: Polarity::Positive,
                claim: "Dashboard badge shows three nines.".into(),
                particulars: None,
                kind: "fact".into(),
                provenance: Provenance::Axiomatic,
                grounding: EvidenceGrounding::Axiomatic {
                    event_ref: "derived".into(),
                },
                source_ids: Vec::new(),
                source_date: None,
                source_timestamp: None,
                feature_version: None,
                valid_window: ValidWindow::default(),
                properties: BTreeMap::new(),
                key_spec: None,
                derived_from: vec![a1.id.clone()],
                confidentiality: Confidentiality::public(),
                lane: CommitLane::Lane0Axiomatic,
                hedged: TriState::AttestedFalse {
                    by: "system".into(),
                    at: "init".into(),
                },
                approval_id: None,
            },
            Role::System,
            "ops",
        )
        .unwrap();

    // Paid -> Active paid (qualifier wording changed, still applies!)
    let r1 = h
        .supersede_source(
            &s1.as_canonical_id(),
            &s2,
            "SLA v2",
            None,
            None,
            b"Active paid accounts receive 99.9% uptime.",
            Confidentiality::public(),
            Role::Reviewer,
            "ops",
        )
        .unwrap();
    assert_eq!(r1.needs_recheck.len(), 1);
    assert_eq!(r1.cascaded_stale.len(), 1);

    let res_ok = h
        .resolve_recheck(
            &a1.id,
            RecheckVerdict::StillBacked,
            "All customers in scope are active paid accounts",
            Role::Reviewer,
            "ops",
        )
        .unwrap();
    assert_eq!(res_ok.cleared_downstream, vec![a2.id.clone()]);
    assert!(h.get_assertion(&a2.id).unwrap().unwrap().premise_tainted.is_none());

    // 3. Subsequent change triggers recheck again -> resolve as `disputed`!
    let r2 = h
        .supersede_source(
            &s2.as_canonical_id(),
            &s3,
            "SLA v3",
            None,
            None,
            b"Legacy paid accounts receive 99.9% uptime.",
            Confidentiality::public(),
            Role::Reviewer,
            "ops",
        )
        .unwrap();
    assert_eq!(r2.needs_recheck.len(), 1);
    let res_disp = h
        .resolve_recheck(
            &a1.id,
            RecheckVerdict::Disputed,
            "Ambiguous whether legacy applies to v2 signups",
            Role::Reviewer,
            "ops",
        )
        .unwrap();
    assert_eq!(res_disp.verdict, RecheckVerdict::Disputed);
    assert_eq!(res_disp.updated_downstream, vec![a2.id.clone()]);
    let a1_d = h.get_assertion(&a1.id).unwrap().unwrap();
    assert!(a1_d.hedged.is_true());
    assert!(a1_d.premise_tainted.as_deref().unwrap().contains("disputed"));
}

#[test]
fn cli_sync_git_detects_clause_qualifier_flip_in_real_git_repo() {
    let root = temp_dir("cli_sync_git");
    let repo = root.join("repo");
    let db_dir = root.join(".witness");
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
    run_git(&["config", "user.name", "Tester"]);
    run_git(&["config", "user.email", "tester@witnessdb.local"]);

    fs::create_dir_all(repo.join("docs")).unwrap();
    let v1 = b"All customers are eligible for a refund within 30 days.\n";
    fs::write(repo.join("docs/refund.md"), v1).unwrap();
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "v1 refund doc"]);
    let c1 = run_git(&["rev-parse", "--short=12", "HEAD"]);

    {
        let h = WitnessHarness::open_disk(&db_dir).unwrap();
        let sref = SourceRef::repo("docs/refund.md", &c1).unwrap();
        h.register_source(
            &sref,
            "docs/refund.md",
            None,
            None,
            Some(v1),
            Confidentiality::public(),
            Role::Reviewer,
            "agent",
        )
        .unwrap();
        h.assert_fact(
            ProposalInput {
                entity: "policy".into(),
                attribute: "refund".into(),
                value: Value::Str("all_30d".into()),
                polarity: Polarity::Positive,
                claim: "All customers get 30d refund.".into(),
                particulars: None,
                kind: "fact".into(),
                provenance: Provenance::Recorded,
                grounding: EvidenceGrounding::FullQuote {
                    quote: "eligible for a refund within 30 days".into(),
                    source_line: "L1".into(),
                },
                source_ids: vec![sref.as_canonical_id()],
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
            },
            Role::Reviewer,
            "agent",
        )
        .unwrap();
    }

    // Commit v2 narrowing All -> Enterprise
    fs::write(
        repo.join("docs/refund.md"),
        b"Enterprise customers are eligible for a refund within 30 days.\n",
    )
    .unwrap();
    run_git(&["add", "docs/refund.md"]);
    run_git(&["commit", "-m", "narrow refund to Enterprise"]);

    // Run `witness --db <db> --json sync-git --repo <repo> --from HEAD~1 --to HEAD`
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_witness"));
    let out = Command::new(bin)
        .args([
            "--db",
            db_dir.to_str().unwrap(),
            "--json",
            "sync-git",
            "--repo",
            repo.to_str().unwrap(),
            "--from",
            "HEAD~1",
            "--to",
            "HEAD",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "witness sync-git failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"total_needs_recheck\": 1"), "{}", stdout);
    assert!(stdout.contains("\\\"All\\\" -> \\\"Enterprise\\\""), "{}", stdout);

    let _ = fs::remove_dir_all(&root);
}
