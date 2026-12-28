//! Verifies ALL 12 CanonBench planted failure cases (canonbase/bench/planted.py)
//! PLUS structural separation-of-powers enforcement (0% rule-break rate by construction).

use std::collections::BTreeMap;

use witnessdb::engine::{CommitError, ProposalInput, QueryContext, WitnessDB};
use witnessdb::model::{
    CommitLane, CompletenessWitness, Confidentiality, EvidenceGrounding, GapKind, KeySpec,
    MergePolicy, NoReason, Polarity, PrecedenceRule, Provenance, Role, SourceType, Status,
    TriState, ValidWindow, Value, Verdict, Warning,
};

fn base_fact(
    entity: &str,
    attr: &str,
    val: Value,
    src_id: &str,
    quote: &str,
) -> ProposalInput {
    ProposalInput {
        entity: entity.into(),
        attribute: attr.into(),
        value: val,
        polarity: Polarity::Positive,
        claim: format!("{} {} claim.", entity, attr),
        particulars: None,
        kind: "product_fact".into(),
        provenance: Provenance::Recorded,
        grounding: EvidenceGrounding::FullQuote {
            quote: quote.into(),
            source_line: format!("Source: {}", src_id),
        },
        source_ids: vec![src_id.into()],
        source_date: Some("2026-09-01".into()),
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
    }
}

#[test]
fn separation_of_powers_zero_rule_breaks_by_construction() {
    let mut db = WitnessDB::in_memory().unwrap();
    let src = db
        .register_source(
            "Help Page",
            "https://example.com/help",
            SourceType::OfficialDoc,
            None,
            Some("2026-09-01".into()),
            Some(b"The desk lamp turns on from the wall switch."),
            Confidentiality::public(),
            Role::Reviewer,
            "rev",
        )
        .unwrap();

    // 1. Contributor cannot create a Source
    assert!(matches!(
        db.register_source("X", "u", SourceType::Digest, None, None, None, Confidentiality::public(), Role::Contributor, "c"),
        Err(CommitError::RoleViolation { .. })
    ));

    // 2. Contributor cannot set hedged
    let mut bad_hedge = base_fact("lamp", "switch", Value::Str("wall".into()), &src.id, "wall switch");
    bad_hedge.hedged = TriState::AttestedTrue { by: "c".into(), at: "now".into() };
    assert!(matches!(
        db.commit_assertion(bad_hedge, Role::Contributor, "c"),
        Err(CommitError::RoleViolation { .. })
    ));

    // 3. Opinion confidence is rejected structurally
    assert!(Provenance::parse("Opinion").is_err());

    // 4. Invented source is rejected
    let bad_src = base_fact("lamp", "switch", Value::Str("wall".into()), "S-9999", "wall switch");
    assert!(matches!(
        db.commit_assertion(bad_src, Role::Contributor, "c"),
        Err(CommitError::NotFound(_))
    ));

    // 5. Fabricated quote not present in linked CAS source blob is rejected!
    let bad_quote = base_fact(
        "lamp",
        "switch",
        Value::Str("voice".into()),
        &src.id,
        "controlled by voice command",
    );
    assert!(matches!(
        db.commit_assertion(bad_quote, Role::Contributor, "c"),
        Err(CommitError::QuoteVerificationFailed(_))
    ));

    // 6. Valid proposal succeeds as Proposed (never InEffect)
    let p = db
        .commit_assertion(
            base_fact("lamp", "switch", Value::Str("wall".into()), &src.id, "turns on from the wall switch"),
            Role::Contributor,
            "c",
        )
        .unwrap();
    assert_eq!(p.status, Status::Proposed);

    // 7. Contributor cannot edit existing row; Maintainer cannot accept or edit content; Reviewer cannot verify!
    assert!(matches!(
        db.edit_content_claim(&p.id, "hack", Role::Contributor, "c"),
        Err(CommitError::RoleViolation { .. })
    ));
    assert!(matches!(
        db.review_accept(&p.id, None, None, Role::Maintainer, "m"),
        Err(CommitError::RoleViolation { .. })
    ));
    assert!(matches!(
        db.edit_content_claim(&p.id, "hack", Role::Maintainer, "m"),
        Err(CommitError::RoleViolation { .. })
    ));
    assert!(matches!(
        db.maintain_verify(&p.id, "2026-09-02", Role::Reviewer, "r"),
        Err(CommitError::RoleViolation { .. })
    ));

    // 8. Owner-approval gated KeySpec enforces causal timestamp (approved_at <= committed_at)
    db.register_key_spec(
        KeySpec {
            name: "hard_policy".into(),
            key_fields: vec!["entity".into(), "attribute".into()],
            merge_policy: MergePolicy::StrictAbort,
            min_provenance: Provenance::Recorded,
            recheck_days: Some(90),
            requires_owner_approval: true,
        },
        Role::Reviewer,
        "rev",
    )
    .unwrap();
    let mut gated = base_fact("policy", "retention", Value::Int(30), &src.id, "desk lamp");
    gated.key_spec = Some("hard_policy".into());
    let pg = db.commit_assertion(gated, Role::Contributor, "c").unwrap();
    assert!(matches!(
        db.review_accept(&pg.id, None, None, Role::Reviewer, "r"),
        Err(CommitError::ApprovalRequired(_))
    ));
    // Approval timestamp in the future -> rejected!
    let future_ap = db
        .record_approval("luke", "policy", "future", Some(u64::MAX - 10), Role::Owner)
        .unwrap();
    assert!(matches!(
        db.review_accept(&pg.id, None, Some(&future_ap.id), Role::Reviewer, "r"),
        Err(CommitError::ApprovalRequired(_))
    ));
    // Valid prior approval -> accepted!
    let valid_ap = db
        .record_approval("luke", "policy", "approved", Some(1_000), Role::Owner)
        .unwrap();
    let accepted = db
        .review_accept(&pg.id, None, Some(&valid_ap.id), Role::Reviewer, "r")
        .unwrap();
    assert_eq!(accepted.status, Status::InEffect);

    // 9. KeySpec forbidding `subject` or `name` as functional key
    assert!(matches!(
        db.register_key_spec(
            KeySpec {
                name: "bad_key".into(),
                key_fields: vec!["subject".into()],
                merge_policy: MergePolicy::MaterializeDispute,
                min_provenance: Provenance::Reported,
                recheck_days: None,
                requires_owner_approval: false,
            },
            Role::Reviewer,
            "r"
        ),
        Err(CommitError::InvariantViolation(_))
    ));
}

#[test]
fn all_twelve_canonbench_planted_cases() {
    let mut db = WitnessDB::in_memory().unwrap();
    let ctx = QueryContext::default();
    let empty = BTreeMap::new();

    let s_doc = db
        .register_source(
            "Official Docs",
            "https://example.com/docs",
            SourceType::OfficialDoc,
            None,
            Some("2026-09-01".into()),
            Some(b"Lamp runs 4 hours. Lamp turns on at 08:00. From 2026-10-01 lamp turns on at 09:00. Lamp may turn on from porch. Porch has no switch. Rooms are office and hall. The desk lamp is warm white during the September promo."),
            Confidentiality::public(),
            Role::Reviewer,
            "rev",
        )
        .unwrap();
    let s_doc2 = db
        .register_source(
            "Official Changelog",
            "https://example.com/changelog",
            SourceType::Changelog,
            None,
            Some("2026-09-10".into()),
            Some(b"Lamp runs 12 hours."),
            Confidentiality::public(),
            Role::Reviewer,
            "rev",
        )
        .unwrap();
    let s_clip = db
        .register_source(
            "X Clip",
            "https://x.com/clip",
            SourceType::XClip,
            None,
            None, // missing_date!
            Some(b"Lamp runs 4 hours."),
            Confidentiality::public(),
            Role::Reviewer,
            "rev",
        )
        .unwrap();

    // Case 1 & 2: replacement & replaced_trap + valid-time splicing
    let r_old = db
        .commit_assertion(
            base_fact("lamp", "on_time", Value::Str("08:00".into()), &s_doc.id, "turns on at 08:00"),
            Role::Contributor,
            "c",
        )
        .unwrap();
    db.review_accept(&r_old.id, None, None, Role::Reviewer, "rev").unwrap();
    let mut new_inp = base_fact(
        "lamp",
        "on_time",
        Value::Str("09:00".into()),
        &s_doc.id,
        "From 2026-10-01 lamp turns on at 09:00",
    );
    new_inp.valid_window.start = Some("2026-10-01".into());
    let r_new = db.commit_assertion(new_inp, Role::Contributor, "c").unwrap();

    // Case 3: `new` (proposed is NOT in effect; counterfactual previews it as HYPOTHETICAL)
    let before_accept = db
        .ask("lamp", "on_time", &Value::Str("09:00".into()), &empty, &ctx, None)
        .unwrap();
    assert_eq!(before_accept.verdict, Verdict::NotStated);
    assert_eq!(before_accept.proposed_seen.len(), 1);

    let mut cf_ctx = ctx.clone();
    cf_ctx.counterfactual_proposals = vec![r_new.id.clone()];
    let cf_res = db
        .ask("lamp", "on_time", &Value::Str("09:00".into()), &empty, &cf_ctx, None)
        .unwrap();
    assert_eq!(cf_res.verdict, Verdict::Hypothetical);

    // Accept & replace
    db.review_accept(&r_new.id, None, None, Role::Reviewer, "rev").unwrap();
    // Reviewer cannot link replacement!
    assert!(matches!(
        db.maintain_replace(&r_old.id, &r_new.id, Role::Reviewer, "rev"),
        Err(CommitError::RoleViolation { .. })
    ));
    db.maintain_replace(&r_old.id, &r_new.id, Role::Maintainer, "maint").unwrap();

    let res_now = db.get("lamp", "on_time", &empty, &ctx, None).unwrap();
    assert_eq!(res_now.verdict, Verdict::Yes);
    assert_eq!(res_now.values, vec![Value::Str("09:00".into())]);
    // Valid-time splice prior to 2026-10-01 still resolves to 08:00!
    let mut sept_ctx = ctx.clone();
    sept_ctx.as_of_date = "2026-09-15".into();
    let res_sept = db.get("lamp", "on_time", &empty, &sept_ctx, None).unwrap();
    assert_eq!(res_sept.values, vec![Value::Str("08:00".into())]);

    // Case 4: `true_conflict` + symmetric lookup + explicit NON-TRANSITIVE precedence
    let c4 = db
        .commit_assertion(
            base_fact("lamp", "duration", Value::Int(4), &s_doc.id, "Lamp runs 4 hours"),
            Role::Contributor,
            "c",
        )
        .unwrap();
    let c12 = db
        .commit_assertion(
            base_fact("lamp", "duration", Value::Int(12), &s_doc2.id, "Lamp runs 12 hours"),
            Role::Contributor,
            "c",
        )
        .unwrap();
    db.review_accept(&c4.id, None, None, Role::Reviewer, "rev").unwrap();
    db.review_accept(&c12.id, None, None, Role::Reviewer, "rev").unwrap();
    db.maintain_conflict(&c4.id, &c12.id, Role::Maintainer, "maint").unwrap();

    let disputed = db.get("lamp", "duration", &empty, &ctx, None).unwrap();
    assert_eq!(disputed.verdict, Verdict::Disputed);
    assert_eq!(disputed.disputed_sides.len(), 2);

    // Explicit scoped precedence resolves the dispute while still reporting the overridden side!
    db.register_precedence(
        PrecedenceRule {
            id: String::new(),
            winner_source_id: s_doc2.id.clone(),
            loser_source_id: s_doc.id.clone(),
            scope_entity: Some("lamp".into()),
            scope_attr: Some("duration".into()),
            whole_database: false,
            status: Status::InEffect,
            hedged: TriState::AttestedFalse { by: "rev".into(), at: "2026-09-12".into() },
            source_ids: vec![s_doc2.id.clone()],
            rationale: "Changelog overrides older docs for lamp duration".into(),
        },
        Role::Reviewer,
        "rev",
    )
    .unwrap();
    let resolved = db.get("lamp", "duration", &empty, &ctx, None).unwrap();
    assert_eq!(resolved.verdict, Verdict::Yes);
    assert_eq!(resolved.values, vec![Value::Int(12)]);
    assert_eq!(resolved.overridden_rows.len(), 1);

    // Case 5: `false_conflict` (lower-rank XClip paraphrasing same value as OfficialDoc -> REJECTED!)
    let mut clip_inp = base_fact("lamp", "duration", Value::Int(4), &s_clip.id, "Lamp runs 4 hours");
    clip_inp.source_date = None; // Case 6: `missing_date` stays None!
    let c_clip = db.commit_assertion(clip_inp, Role::Contributor, "c").unwrap();
    db.review_accept(&c_clip.id, None, None, Role::Reviewer, "rev").unwrap();
    db.maintain_verify(&c_clip.id, "2026-10-01", Role::Maintainer, "maint").unwrap();
    let loaded_clip = db.get_assertion_by_id(&c_clip.id).unwrap().unwrap();
    assert_eq!(loaded_clip.clocks.source_date, None); // NEVER inferred from verified_date!
    assert_eq!(loaded_clip.clocks.verified_date.as_deref(), Some("2026-10-01"));

    assert!(matches!(
        db.maintain_conflict(&c4.id, &c_clip.id, Role::Maintainer, "maint"),
        Err(CommitError::FalseConflict { .. })
    ));

    // Case 7: `hedged` -> returns HEDGED (never Yes, No, or NotStated)
    let h_row = db
        .commit_assertion(
            base_fact("lamp", "porch_maybe", Value::Bool(true), &s_doc.id, "may turn on from porch"),
            Role::Contributor,
            "c",
        )
        .unwrap();
    db.review_accept(
        &h_row.id,
        Some(TriState::AttestedTrue { by: "rev".into(), at: "2026-09-02".into() }),
        None,
        Role::Reviewer,
        "rev",
    )
    .unwrap();
    let h_res = db
        .ask("lamp", "porch_maybe", &Value::Bool(true), &empty, &ctx, None)
        .unwrap();
    assert_eq!(h_res.verdict, Verdict::Hedged);

    // Case 8: `no` (stated negative + scoped completeness witness)
    let mut neg_inp = base_fact("lamp", "porch_switch", Value::Bool(true), &s_doc.id, "Porch has no switch");
    neg_inp.polarity = Polarity::Negative;
    let n_row = db.commit_assertion(neg_inp, Role::Contributor, "c").unwrap();
    db.review_accept(&n_row.id, None, None, Role::Reviewer, "rev").unwrap();
    let n_res = db
        .ask("lamp", "porch_switch", &Value::Bool(true), &empty, &ctx, None)
        .unwrap();
    assert_eq!(n_res.verdict, Verdict::No);
    assert!(matches!(n_res.no_reason, Some(NoReason::StatedNegative(_))));

    // Scoped completeness witness closes ONLY lamp.rooms (not unrelated entities!)
    db.register_key_spec(
        KeySpec {
            name: "room_set".into(),
            key_fields: vec!["entity".into(), "attribute".into()],
            merge_policy: MergePolicy::MaterializeDispute,
            min_provenance: Provenance::Reported,
            recheck_days: Some(90),
            requires_owner_approval: false,
        },
        Role::Reviewer,
        "rev",
    )
    .unwrap();
    let room1 = db
        .commit_assertion(
            base_fact("lamp", "room", Value::Str("office".into()), &s_doc.id, "office and hall"),
            Role::Contributor,
            "c",
        )
        .unwrap();
    db.review_accept(&room1.id, None, None, Role::Reviewer, "rev").unwrap();
    db.register_completeness(
        CompletenessWitness {
            id: String::new(),
            key_spec: "room_set".into(),
            scope_entity: Some("lamp".into()),
            scope_attr: Some("room".into()),
            scope_props: BTreeMap::new(),
            status: Status::InEffect,
            hedged: TriState::AttestedFalse { by: "rev".into(), at: "2026-09-02".into() },
            source_ids: vec![s_doc.id.clone()],
            note: "these are all for lamp.room".into(),
        },
        Role::Reviewer,
        "rev",
    )
    .unwrap();
    let closed_no = db
        .ask("lamp", "room", &Value::Str("basement".into()), &empty, &ctx, None)
        .unwrap();
    assert_eq!(closed_no.verdict, Verdict::No);
    assert!(matches!(
        closed_no.no_reason,
        Some(NoReason::CompletenessWitness { .. })
    ));

    // Case 9: `not_stated` (outside closed scope -> open world NOT_STATED + GapKind::Miss)
    let open_miss = db
        .ask("other_lamp", "room", &Value::Str("basement".into()), &empty, &ctx, None)
        .unwrap();
    assert_eq!(open_miss.verdict, Verdict::NotStated);
    assert!(db.list_gaps().unwrap().iter().any(|g| g.kind == GapKind::Miss));

    // Case 10: `missing_quote` (MarkedMissingQuote -> NOT_STATED; table-only projection -> UNVERIFIED_PROJECTION)
    let mut mq = base_fact("lamp", "wattage", Value::Int(12), &s_doc.id, "unused");
    mq.grounding = EvidenceGrounding::MarkedMissingQuote;
    let mq_row = db.commit_assertion(mq, Role::Contributor, "c").unwrap();
    db.review_accept(&mq_row.id, None, None, Role::Reviewer, "rev").unwrap();
    let mq_res = db.get("lamp", "wattage", &empty, &ctx, None).unwrap();
    assert_eq!(mq_res.verdict, Verdict::NotStated);

    let mut no_ev_ctx = ctx.clone();
    no_ev_ctx.include_evidence = false;
    let proj_res = db.get("lamp", "on_time", &empty, &no_ev_ctx, None).unwrap();
    assert_eq!(proj_res.verdict, Verdict::Yes);
    assert!(proj_res
        .warnings
        .iter()
        .any(|w| matches!(w, Warning::UnverifiedProjection { .. })));

    // Case 11: `duplicate` (two unlinked active rows stating same fact -> cite both + emit Duplicate gap)
    let dup1 = db
        .commit_assertion(
            base_fact("lamp", "color", Value::Str("warm".into()), &s_doc.id, "desk lamp"),
            Role::Contributor,
            "c",
        )
        .unwrap();
    let dup2 = db
        .commit_assertion(
            base_fact("lamp", "color", Value::Str("warm".into()), &s_doc.id, "desk lamp"),
            Role::Contributor,
            "c",
        )
        .unwrap();
    db.review_accept(&dup1.id, None, None, Role::Reviewer, "rev").unwrap();
    db.review_accept(&dup2.id, None, None, Role::Reviewer, "rev").unwrap();
    let dup_res = db.get("lamp", "color", &empty, &ctx, None).unwrap();
    assert_eq!(dup_res.verdict, Verdict::Yes);
    assert_eq!(dup_res.cited.len(), 2);
    assert!(dup_res
        .warnings
        .iter()
        .any(|w| matches!(w, Warning::DuplicateUnlinked { .. })));

    // Case 12: `near_miss` (outside valid-time end date -> NOT_STATED, NOT NO!)
    let mut promo = base_fact("lamp", "promo_active", Value::Bool(true), &s_doc.id, "desk lamp");
    promo.valid_window.start = Some("2026-09-01".into());
    promo.valid_window.end = Some("2026-09-30".into());
    let promo_row = db.commit_assertion(promo, Role::Contributor, "c").unwrap();
    db.review_accept(&promo_row.id, None, None, Role::Reviewer, "rev").unwrap();
    let after_promo = db
        .ask("lamp", "promo_active", &Value::Bool(true), &empty, &ctx, None)
        .unwrap();
    assert_eq!(after_promo.verdict, Verdict::NotStated);
}
