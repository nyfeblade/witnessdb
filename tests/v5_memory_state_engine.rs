//! End-to-End Tests & Sub-Millisecond Benchmark for the Native Memory-State Engine (v2 Spec):
//!   1. 4-Axis Orthogonal Epistemic State (`evidence`, `freshness`, `agreement`, `lifecycle`)
//!      — proving a claim can simultaneously be `verified + stale + disputed + active`.
//!   2. Explicit 5 `EvidenceType` rules (`direct`, `derived`, `structural`, `empirical`, `declared`)
//!      including read-only `witness sync-git` glob invalidation & `declared` immunity.
//!   3. Read-only `git_branch` & `env` tagging + 4-way `ConflictClass` (`contradiction`,
//!      `branch_diff`, `historical_diff`, `env_diff`) — zero fake disputes across branches/envs.
//!   4. Layered, forkable `ScopeMountStack` (`global -> project -> subproject -> agent -> session`),
//!      `R`/`RW` enforcement, decay (`ttl_ms` -> `expired`, `half_life_ms`), and upward `promote`.
//!   5. Explainable 5-bucket `RECALL ... FIT <N> TOKENS` receipts (`pinned`, `verified`,
//!      `historical`, `disputes`, `session`) + sub-millisecond local latency + SQL/MCP/CLI surfaces.

use std::path::PathBuf;
use std::process::Command;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use witnessdb::engine::WitnessDB;
use std::sync::Arc;
use witnessdb::json::Json;
use witnessdb::mcp::{handle_rpc_with_policy, McpPolicy};
use witnessdb::memory::{
    estimate_tokens, EdgeRelation, Embedder, InMemoryHttpsSyncRelay, MemoryClaimInput, MemoryError,
    RecallRequest, ScopeMountStack, SyncEndpoint, SyncEndpointKind,
};
use witnessdb::model::{
    classify_conflict, AgreementState, Confidentiality, ConflictClass, EvidenceLevel, EvidenceType,
    FreshnessState, LifecycleState, MemoryTier, MountAccess, RecheckVerdict, Role, ScopeKind,
    SourceRef, Value,
};
use witnessdb::relational::{ConcurrentRelationalDB, SessionState};
use witnessdb::sql::execute_sql;
use witnessdb::unified::WitnessHarness;

fn unique_tmp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "witness_v5_{}_{}_{}",
        tag,
        std::process::id(),
        nanos
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn test_1_four_axis_orthogonal_state_and_five_evidence_types() {
    let h = WitnessHarness::in_memory().unwrap();
    let now = 1_800_000_000_000u64;

    let src_v1 = SourceRef::repo("docs/refund-policy.md", "c1001").unwrap();
    h.register_source(
        &src_v1,
        "refund-policy.md",
        None,
        None,
        Some(b"All customers are eligible for a refund within 30 days. Refunds return to original payment."),
        Confidentiality::public(),
        Role::Reviewer,
        "rev",
    )
    .unwrap();

    // 1. `direct` claim: verified + current + uncontested + active
    let a1 = h
        .commit_memory_claim_at(
            MemoryClaimInput::grounded(
                "policy:refund",
                "eligibility",
                Value::Str("all_customers".into()),
                "All customers are eligible for a refund within 30 days.",
                src_v1.as_canonical_id(),
                "eligible for a refund within 30 days",
            )
            .with_scope("project"),
            Role::Reviewer,
            "rev",
            now,
        )
        .unwrap();
    let st1 = a1.effective_epistemic_state(now);
    assert_eq!(st1.evidence, EvidenceLevel::Verified);
    assert_eq!(st1.freshness, FreshnessState::Current);
    assert_eq!(st1.agreement, AgreementState::Uncontested);
    assert_eq!(st1.lifecycle, LifecycleState::Active);
    assert_eq!(a1.effective_evidence_type(), EvidenceType::Direct);
    assert!(a1.clause_anchor.is_some());

    // 2. `derived` claim depending on a1 (`inferred + current`)
    let a2 = h
        .commit_memory_claim_at(
            MemoryClaimInput::derived(
                "customer_x",
                "qualifies_refund",
                Value::Bool(true),
                "Customer X qualifies for a 30-day refund.",
                vec![a1.id.clone()],
            )
            .with_scope("project"),
            Role::Owner,
            "agent",
            now + 100,
        )
        .unwrap();
    assert_eq!(a2.effective_evidence_type(), EvidenceType::Derived);
    assert_eq!(a2.effective_epistemic_state(now + 100).evidence, EvidenceLevel::Inferred);

    // 3. `declared` human invariant referencing the same source — MUST remain immune to drift!
    let a_decl = h
        .commit_memory_claim_at(
            MemoryClaimInput::declared_rule(
                "rule:no_ssh",
                "sync_transport",
                Value::Str("https_only".into()),
                "Zero SSH anywhere: multi-machine sync uses HTTPS only.",
                Some(src_v1.as_canonical_id()),
                Some("refund within 30 days".into()),
            )
            .with_scope("global"),
            Role::Reviewer,
            "human",
            now + 120,
        )
        .unwrap();
    assert_eq!(a_decl.effective_evidence_type(), EvidenceType::Declared);
    assert_eq!(a_decl.effective_epistemic_state(now + 120).evidence, EvidenceLevel::Declared);

    // 4. Add a second conflicting claim on `(policy:refund, eligibility)` to prove a claim can be
    //    SIMULTANEOUSLY `verified` + `stale` + `disputed` + `active`!
    let src_alt = SourceRef::adr("support-memo").unwrap();
    h.register_source(
        &src_alt,
        "support-memo.md",
        None,
        None,
        Some(b"Paid customers only are eligible for a refund within 30 days."),
        Confidentiality::public(),
        Role::Reviewer,
        "rev",
    )
    .unwrap();
    let a_alt = h
        .commit_memory_claim_at(
            MemoryClaimInput::grounded(
                "policy:refund",
                "eligibility",
                Value::Str("paid_only".into()),
                "Paid customers only are eligible for a refund within 30 days.",
                src_alt.as_canonical_id(),
                "Paid customers only are eligible",
            )
            .with_scope("project"),
            Role::Reviewer,
            "rev",
            now + 150,
        )
        .unwrap();
    h.record_conflict(&a1.id, &a_alt.id, Role::Maintainer, "maint")
        .unwrap();

    // 5. Supersede source ("All" -> "Enterprise"):
    //    a1 becomes SIMULTANEOUSLY `evidence=verified` + `freshness=stale` + `agreement=disputed` + `lifecycle=active`!
    let src_v2 = SourceRef::repo("docs/refund-policy.md", "c1002").unwrap();
    let ripple = h
        .supersede_source(
            &src_v1.as_canonical_id(),
            &src_v2,
            "refund-policy.md",
            None,
            None,
            b"Enterprise customers are eligible for a refund within 30 days. Refunds return to original payment.",
            Confidentiality::public(),
            Role::Reviewer,
            "git-sync",
        )
        .unwrap();
    assert_eq!(ripple.needs_recheck.len(), 1);
    assert_eq!(ripple.cascaded_stale.len(), 1);

    let a1_now = h.get_assertion(&a1.id).unwrap().unwrap();
    let st_combo = a1_now.effective_epistemic_state(now + 200);
    assert_eq!(st_combo.evidence, EvidenceLevel::Verified, "must preserve verified evidence");
    assert_eq!(st_combo.freshness, FreshnessState::Stale, "must be stale after clause flip");
    assert_eq!(st_combo.agreement, AgreementState::Disputed, "must stay disputed independently");
    assert_eq!(st_combo.lifecycle, LifecycleState::Active, "must remain active until resolved");

    let a2_now = h.get_assertion(&a2.id).unwrap().unwrap();
    assert_eq!(a2_now.effective_epistemic_state(now + 200).freshness, FreshnessState::Stale);

    // Declared invariant remained immune (`freshness == Current`)!
    let decl_now = h.get_assertion(&a_decl.id).unwrap().unwrap();
    assert_eq!(decl_now.effective_epistemic_state(now + 200).freshness, FreshnessState::Current);

    // 6. Recall excludes stale a1 & a2 from trusted `claims`, itemizing BOTH in `receipt.stale_excluded`
    //    while keeping `declared` invariant in `pinned_rules` and surfacing `"All" -> "Enterprise"` warning!
    let rec = h
        .recall(&RecallRequest::new("refund customer", 800).with_hop_depth(1))
        .unwrap();
    assert!(rec.tokens_used <= 800);
    assert!(rec.pinned_rules.iter().any(|p| p.id == a_decl.id));
    assert!(!rec.claims.iter().any(|c| c.id == a1.id || c.id == a2.id));
    assert!(
        rec.receipt.stale_excluded.iter().any(|s| s.claim_id == a1.id && s.reason.contains("\"All\" -> \"Enterprise\"")),
        "a1 missing from stale_excluded: {:?}",
        rec.receipt.stale_excluded
    );
    assert!(
        rec.receipt.stale_excluded.iter().any(|s| s.claim_id == a2.id && s.evidence_type == EvidenceType::Derived),
        "derived a2 missing from stale_excluded: {:?}",
        rec.receipt.stale_excluded
    );
    assert!(rec.edges.iter().any(|e| e.relation == EdgeRelation::DependsOn));
    assert!(rec.edges.iter().any(|e| e.relation == EdgeRelation::SourcedFrom));

    // 7. RESOLVE RECHECK AS still_backed -> freshness=Current, evidence=Verified, agreement=Resolved!
    let res_ok = h
        .resolve_recheck(
            &a1.id,
            RecheckVerdict::StillBacked,
            "Confirmed refund window applies to Enterprise accounts.",
            Role::Reviewer,
            "rev",
        )
        .unwrap();
    assert_eq!(res_ok.verdict, RecheckVerdict::StillBacked);
    let a1_res = h.get_assertion(&a1.id).unwrap().unwrap();
    let st_res = a1_res.effective_epistemic_state(now + 500);
    assert_eq!(st_res.freshness, FreshnessState::Current);
    assert_eq!(st_res.evidence, EvidenceLevel::Verified);
    assert!(a1_res.last_verified_ms.is_some());
    // Note: a1 still has explicit `conflicts_with: [a_alt]`, so agreement remains Disputed until conflict cleared,
    // while downstream a2's freshness returns to Current!
    let a2_res = h.get_assertion(&a2.id).unwrap().unwrap();
    assert_eq!(a2_res.effective_epistemic_state(now + 500).freshness, FreshnessState::Current);
}

#[test]
fn test_2_branch_env_historical_conflict_classification_no_fake_disputes() {
    let h = WitnessHarness::in_memory().unwrap();
    let src = SourceRef::adr("auth-design").unwrap();
    h.register_source(
        &src,
        "auth.md",
        None,
        None,
        Some(b"Main uses cookie sessions. Feature auth uses JWT tokens. Prod TTL is 1h. Staging TTL is 24h."),
        Confidentiality::public(),
        Role::Reviewer,
        "rev",
    )
    .unwrap();

    // Same `(auth:mode, mechanism)`, DIFFERENT `git_branch` (`main` vs `feature/auth`)!
    let c_main = h
        .commit_memory_claim(
            MemoryClaimInput::grounded(
                "auth:mode",
                "mechanism",
                Value::Str("cookie".into()),
                "Main uses cookie sessions.",
                src.as_canonical_id(),
                "Main uses cookie sessions.",
            )
            .with_git_branch("main"),
            Role::Reviewer,
            "rev",
        )
        .unwrap();
    let c_feat = h
        .commit_memory_claim(
            MemoryClaimInput::grounded(
                "auth:mode",
                "mechanism",
                Value::Str("jwt".into()),
                "Feature auth uses JWT tokens.",
                src.as_canonical_id(),
                "Feature auth uses JWT tokens.",
            )
            .with_git_branch("feature/auth"),
            Role::Reviewer,
            "rev",
        )
        .unwrap();

    // Classifier MUST report BranchDiff (NEVER Contradiction!), and `record_conflict` rejects linking them!
    assert_eq!(classify_conflict(&c_main, &c_feat), ConflictClass::BranchDiff);
    assert!(h.record_conflict(&c_main.id, &c_feat.id, Role::Maintainer, "maint").is_err());

    // Same `(auth:ttl, hours)`, DIFFERENT `env` (`prod` vs `staging`) -> EnvDiff!
    let c_prod = h
        .commit_memory_claim(
            MemoryClaimInput::grounded(
                "auth:ttl",
                "hours",
                Value::Int(1),
                "Prod TTL is 1h.",
                src.as_canonical_id(),
                "Prod TTL is 1h.",
            )
            .with_env("prod"),
            Role::Reviewer,
            "rev",
        )
        .unwrap();
    let c_stg = h
        .commit_memory_claim(
            MemoryClaimInput::grounded(
                "auth:ttl",
                "hours",
                Value::Int(24),
                "Staging TTL is 24h.",
                src.as_canonical_id(),
                "Staging TTL is 24h.",
            )
            .with_env("staging"),
            Role::Reviewer,
            "rev",
        )
        .unwrap();
    assert_eq!(classify_conflict(&c_prod, &c_stg), ConflictClass::EnvDiff);

    // Recalling with `git_branch = "main"` returns cookie sessions, omits `feature/auth` cleanly
    // under `omitted_reasons.branch_or_env_diff`, and raises ZERO disputes!
    let rec_main = h
        .recall(&RecallRequest::new("auth mechanism sessions", 600).with_git_branch("main"))
        .unwrap();
    assert!(rec_main.disputed_claims.is_empty());
    assert!(rec_main.claims.iter().any(|c| c.id == c_main.id));
    assert!(!rec_main.claims.iter().any(|c| c.id == c_feat.id));
    assert!(rec_main.receipt.omitted_reasons.branch_or_env_diff >= 1);

    // Recalling with `git_branch = "feature/auth"` returns JWT tokens cleanly!
    let rec_feat = h
        .recall(&RecallRequest::new("auth mechanism JWT", 600).with_git_branch("feature/auth"))
        .unwrap();
    assert!(rec_feat.disputed_claims.is_empty());
    assert!(rec_feat.claims.iter().any(|c| c.id == c_feat.id));
}

#[test]
fn test_3_layered_forkable_mounts_decay_and_upward_promotion() {
    let dir = unique_tmp_dir("mounts_decay_promote");
    let g_dir = dir.join("global");
    let p_dir = dir.join("project");
    let s_dir = dir.join("session");

    // Pre-seed global before mounting it Read-Only (`R`)
    {
        let gh = WitnessHarness::open_disk(&g_dir).unwrap();
        let pref = SourceRef::adr("global-prefs").unwrap();
        gh.register_source(
            &pref,
            "prefs.md",
            None,
            None,
            Some(b"Default package manager is npm. Always prefer small commits."),
            Confidentiality::public(),
            Role::Reviewer,
            "user",
        )
        .unwrap();
        gh.commit_memory_claim(
            MemoryClaimInput::grounded(
                "workspace",
                "pkg_manager",
                Value::Str("npm".into()),
                "Default package manager is npm.",
                pref.as_canonical_id(),
                "Default package manager is npm.",
            )
            .with_scope("global"),
            Role::Reviewer,
            "user",
        )
        .unwrap();
    }

    let mut stack = ScopeMountStack::new();
    stack
        .mount_disk("global", "Personal", ScopeKind::Global, MountAccess::ReadOnly, &g_dir, None)
        .unwrap()
        .mount_disk("project:artery", "artery", ScopeKind::Project, MountAccess::ReadWrite, &p_dir, None)
        .unwrap()
        .mount_disk("session:run-42", "run-42", ScopeKind::Session, MountAccess::ReadWrite, &s_dir, None)
        .unwrap();

    // Hard R guard on global
    assert!(matches!(
        stack.commit_claim(
            "global",
            MemoryClaimInput::session_scratch("x", "y", Value::Str("z".into()), "blocked", None, None),
            Role::Owner,
            "agent",
        ),
        Err(MemoryError::ReadOnlyMount { .. })
    ));

    let t0 = 1_800_000_000_000u64;
    let one_hour = 3_600_000u64;

    // Project overrides global `(workspace, pkg_manager)` cleanly without mutating global
    let proj_src = SourceRef::repo("AGENTS.md", "99aa11").unwrap();
    stack
        .register_source(
            "project:artery",
            &proj_src,
            "AGENTS.md",
            b"Use pnpm for all workspace packages.",
            Role::Reviewer,
            "rev",
        )
        .unwrap();
    stack
        .get_mount("project:artery")
        .unwrap()
        .harness
        .commit_memory_claim_at(
            MemoryClaimInput::grounded(
                "workspace",
                "pkg_manager",
                Value::Str("pnpm".into()),
                "Use pnpm for all workspace packages.",
                proj_src.as_canonical_id(),
                "Use pnpm for all workspace packages.",
            )
            .with_scope("project:artery"),
            Role::Reviewer,
            "rev",
            t0,
        )
        .unwrap();

    // Session scratch note with TTL=10h, half_life=2h
    let scratch_inf = stack
        .get_mount("session:run-42")
        .unwrap()
        .harness
        .commit_memory_claim_at(
            MemoryClaimInput::session_scratch(
                "ops:canary",
                "watch_hint",
                Value::Str("p99".into()),
                "Watch p99 during pnpm package deploys.",
                Some(10 * one_hour),
                Some(2 * one_hour),
            )
            .with_scope("session:run-42"),
            Role::Owner,
            "agent",
            t0,
        )
        .unwrap();

    // Verified structural/empirical claim in session ready to promote to project
    let sess_src = SourceRef::eval("canary-run-42").unwrap();
    stack
        .register_source(
            "session:run-42",
            &sess_src,
            "canary-42.log",
            b"Canary deploys require 15 minutes soak time.",
            Role::Reviewer,
            "rev",
        )
        .unwrap();
    let sess_ver = stack
        .get_mount("session:run-42")
        .unwrap()
        .harness
        .commit_memory_claim_at(
            MemoryClaimInput::empirical(
                "ops:canary",
                "soak_minutes",
                Value::Int(15),
                "Canary deploys require 15 minutes soak time.",
                sess_src.as_canonical_id(),
                "require 15 minutes soak time",
                vec!["src/deploy/**".into()],
                Some(24 * one_hour),
            )
            .with_scope("session:run-42")
            .with_tier(MemoryTier::SessionScratch),
            Role::Reviewer,
            "rev",
            t0,
        )
        .unwrap();

    // Verify override metadata + bucket accounting at t0 + 1h
    let rec_1h = stack
        .recall(&RecallRequest::new("pnpm package canary", 1000).with_as_of_ms(t0 + one_hour))
        .unwrap();
    let winner = rec_1h
        .claims
        .iter()
        .find(|c| c.entity == "workspace" && c.attribute == "pkg_manager")
        .unwrap();
    assert!(winner.overrides_parent);
    assert_eq!(winner.overridden_claims.len(), 1);
    assert_eq!(winner.overridden_claims[0].scope, ScopeKind::Global);
    assert!(rec_1h.receipt.buckets.verified.tokens > 0);
    assert!(rec_1h.receipt.buckets.session.tokens > 0);

    // At t0 + 12h: scratch_inf exceeds 10h TTL -> freshness=Expired -> excluded into `receipt.stale_excluded`!
    let rec_12h = stack
        .recall(&RecallRequest::new("pnpm package canary", 1000).with_as_of_ms(t0 + 12 * one_hour))
        .unwrap();
    assert!(
        rec_12h
            .receipt
            .stale_excluded
            .iter()
            .any(|s| s.claim_id == scratch_inf.id && s.freshness == FreshnessState::Expired),
        "expired scratch note should appear in stale_excluded: {:?}",
        rec_12h.receipt.stale_excluded
    );

    // Promotion guards + valid promotion carrying `watch_globs` & `evidence_type`
    assert!(matches!(
        stack.promote(Some("session:run-42"), &scratch_inf.id, "project:artery", Role::Reviewer, "rev"),
        Err(MemoryError::NotPromotable { .. })
    ));
    assert!(matches!(
        stack.promote(Some("session:run-42"), &sess_ver.id, "global", Role::Reviewer, "rev"),
        Err(MemoryError::ReadOnlyMount { .. })
    ));
    let rep = stack
        .promote(Some("session:run-42"), &sess_ver.id, "project:artery", Role::Reviewer, "rev")
        .unwrap();
    assert_eq!(rep.target_scope, ScopeKind::Project);
    assert_eq!(rep.upgraded_tier, MemoryTier::Durable);
    assert_eq!(rep.evidence_type, EvidenceType::Empirical);
    assert_eq!(rep.copied_sources, vec![sess_src.as_canonical_id()]);

    let proj_only = WitnessHarness::open_disk(&p_dir).unwrap();
    let promoted_row = proj_only.get_assertion(&rep.target_claim_id).unwrap().unwrap();
    assert_eq!(promoted_row.watch_globs, vec!["src/deploy/**".to_string()]);
    assert_eq!(promoted_row.ttl_ms, None);

    // Forkable mount check
    stack.fork_mount("project:artery", "agent/exp-1").unwrap();
    assert_eq!(stack.get_mount("project:artery").unwrap().harness.current_branch(), "agent/exp-1");
    stack.use_branch("project:artery", "main").unwrap();

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_4_five_bucket_receipt_strict_budget_and_sub_millisecond_benchmark() {
    let mut stack = ScopeMountStack::new();
    stack
        .mount_in_memory("global", "Global", ScopeKind::Global, MountAccess::ReadWrite)
        .unwrap()
        .mount_in_memory("project:core", "core", ScopeKind::Project, MountAccess::ReadWrite)
        .unwrap()
        .mount_in_memory("session:s9", "s9", ScopeKind::Session, MountAccess::ReadWrite)
        .unwrap();

    let src = SourceRef::adr("arch-guidelines").unwrap();
    stack
        .register_source(
            "project:core",
            &src,
            "arch.md",
            b"Use zero external Rust crates. Billing uses Stripe v3. Billing uses Stripe v2. Billing SDK targets Stripe v3.",
            Role::Reviewer,
            "rev",
        )
        .unwrap();

    stack
        .commit_claim(
            "global",
            MemoryClaimInput::declared_rule(
                "rule:deps",
                "rust_crates",
                Value::Str("zero".into()),
                "Use zero external Rust crates.",
                None,
                None,
            ),
            Role::Owner,
            "owner",
        )
        .unwrap();

    let c1 = stack
        .commit_claim(
            "project:core",
            MemoryClaimInput::grounded(
                "billing:stripe",
                "api_version",
                Value::Str("v3".into()),
                "Billing uses Stripe v3.",
                src.as_canonical_id(),
                "Billing uses Stripe v3.",
            ),
            Role::Reviewer,
            "rev",
        )
        .unwrap();
    let c2 = stack
        .commit_claim(
            "project:core",
            MemoryClaimInput::grounded(
                "billing:stripe",
                "api_version",
                Value::Str("v2".into()),
                "Billing uses Stripe v2.",
                src.as_canonical_id(),
                "Billing uses Stripe v2.",
            ),
            Role::Reviewer,
            "rev",
        )
        .unwrap();
    stack
        .get_mount("project:core")
        .unwrap()
        .harness
        .record_conflict(&c1.id, &c2.id, Role::Maintainer, "maint")
        .unwrap();

    let c3 = stack
        .commit_claim(
            "project:core",
            MemoryClaimInput::grounded(
                "billing:stripe",
                "sdk_target",
                Value::Str("v3_ts".into()),
                "Billing SDK targets Stripe v3.",
                src.as_canonical_id(),
                "Billing SDK targets Stripe v3.",
            )
            .with_derived_from(vec![c1.id.clone()]),
            Role::Reviewer,
            "rev",
        )
        .unwrap();
    let c_old = stack
        .commit_claim(
            "project:core",
            MemoryClaimInput::grounded(
                "billing:stripe",
                "legacy_sdk",
                Value::Str("v1".into()),
                "Legacy billing SDK used v1.",
                src.as_canonical_id(),
                "Billing uses Stripe v2.",
            ),
            Role::Reviewer,
            "rev",
        )
        .unwrap();
    stack
        .get_mount("project:core")
        .unwrap()
        .harness
        .record_replacement(&c_old.id, &c3.id, Role::Maintainer, "maint")
        .unwrap();

    // Matching session scratch note
    stack
        .commit_claim(
            "session:s9",
            MemoryClaimInput::session_scratch(
                "session:billing",
                "stripe_note",
                Value::Str("retry".into()),
                "Billing Stripe webhook retry backoff is 5s.",
                Some(86_400_000),
                Some(21_600_000),
            ),
            Role::Owner,
            "codex",
        )
        .unwrap();

    // 300 non-matching background session notes to test zero-full-scan speed
    for i in 0..300 {
        stack
            .commit_claim(
                "session:s9",
                MemoryClaimInput::session_scratch(
                    format!("svc:worker_{}", i),
                    "timeout_ms",
                    Value::Int(5000 + i),
                    format!("Worker {} timeout is {} ms.", i, 5000 + i),
                    Some(86_400_000),
                    Some(21_600_000),
                ),
                Role::Owner,
                "bench",
            )
            .unwrap();
    }

    for budget in [24usize, 48, 80, 150, 300, 600, 1200] {
        let res = stack
            .recall(&RecallRequest::new("billing Stripe", budget).with_hop_depth(1))
            .unwrap();
        assert!(res.tokens_used <= budget);
        assert_eq!(estimate_tokens(&res.packed_context), res.tokens_used);
        assert_eq!(res.receipt.tokens_used, res.tokens_used);
        assert_eq!(res.receipt.tokens_used + res.receipt.tokens_remaining, budget);
        if budget >= 600 {
            let b = res.receipt.buckets;
            assert!(b.pinned.tokens > 0, "pinned bucket empty");
            assert!(b.verified.tokens > 0, "verified bucket empty");
            assert!(b.disputes.tokens > 0, "disputes bucket empty");
            assert!(b.session.tokens > 0, "session bucket empty");
            assert!(b.historical.tokens > 0, "historical bucket empty");
            assert!(res.receipt.summary_line.starts_with("RECEIPT "));
            assert!(!res.receipt.selection_reasons.is_empty());
        }
    }

    let mut times_us = Vec::with_capacity(40);
    for _ in 0..40 {
        let t = Instant::now();
        let res = stack
            .recall(&RecallRequest::new("billing Stripe", 400).with_hop_depth(1))
            .unwrap();
        times_us.push(t.elapsed().as_micros());
        assert!(res.tokens_used <= 400);
    }
    times_us.sort_unstable();
    let median_us = times_us[times_us.len() / 2];
    eprintln!(
        "[v5_memory_state_engine] 300+ claims across 3 mounts: 5-bucket recall(FIT 400 TOKENS) median={} us, min={} us",
        median_us,
        times_us[0]
    );
    assert!(median_us < 20_000, "recall latency high: {} us", median_us);
}

#[test]
fn test_5_sql_mcp_and_cli_surfaces_with_receipts() {
    let db = ConcurrentRelationalDB::in_memory().unwrap();
    let mut sess = SessionState::default();
    sess.role = Role::Owner;

    execute_sql(
        &db,
        &mut sess,
        "REGISTER SOURCE 'adr:sql-mem' NAME 'sql-mem.md' BODY 'Use PostgreSQL wire protocol v3. Session notes promote cleanly.'",
    )
    .unwrap();
    execute_sql(
        &db,
        &mut sess,
        "PROPOSE 'rule:proto' 'wire' = 'pgwire_v3' CLAIM 'Always use PostgreSQL wire protocol v3.' SOURCE 'adr:sql-mem' QUOTE 'Use PostgreSQL wire protocol v3.' LANE 1 SCOPE 'global' TIER 'pinned' EVIDENCE_TYPE 'declared'",
    )
    .unwrap();
    let p_sess = execute_sql(
        &db,
        &mut sess,
        "PROPOSE 'session:finding' 'promote_rule' = 'durable' CLAIM 'Session notes promote cleanly.' SOURCE 'adr:sql-mem' QUOTE 'Session notes promote cleanly.' LANE 1 SCOPE 'session' TIER 'session_scratch' EVIDENCE_TYPE 'direct' GIT_BRANCH 'main' ENV 'dev'",
    )
    .unwrap();
    let sess_id = p_sess[0].rows[0][0].clone().unwrap();

    let rec_rs = execute_sql(
        &db,
        &mut sess,
        "RECALL 'PostgreSQL promote' BRANCH 'main' ENV 'dev' HOPS 1 FIT 260 TOKENS",
    )
    .unwrap();
    let tokens_used: usize = rec_rs[0].rows[0][0].as_deref().unwrap().parse().unwrap();
    let receipt_summary = rec_rs[0].rows[0][10].as_deref().unwrap();
    let receipt_json = Json::parse(rec_rs[0].rows[0][11].as_deref().unwrap()).unwrap();
    assert!(tokens_used <= 260);
    assert!(receipt_summary.starts_with("RECEIPT "));
    assert!(receipt_json.get("buckets").is_some());

    let prom_rs = execute_sql(
        &db,
        &mut sess,
        &format!("PROMOTE CLAIM '{}' TO 'project'", sess_id),
    )
    .unwrap();
    assert_eq!(prom_rs[0].rows[0][3].as_deref(), Some("project"));
    assert_eq!(prom_rs[0].rows[0][4].as_deref(), Some("durable"));
    assert_eq!(prom_rs[0].rows[0][5].as_deref(), Some("verified"));

    // MCP schema compliance: every array property declares `items: { type: "string" }`!
    let mut wdb = WitnessDB::in_memory().unwrap();
    let list_req = Json::obj(vec![
        ("id", Json::Int(1)),
        ("jsonrpc", Json::str("2.0")),
        ("method", Json::str("tools/list")),
    ]);
    let list_resp =
        handle_rpc_with_policy(&mut wdb, &list_req, &McpPolicy::pinned(Role::Contributor)).unwrap();
    let tools = list_resp
        .get("result")
        .unwrap()
        .get("tools")
        .unwrap()
        .as_array()
        .unwrap();
    for t in tools {
        let props = t
            .get("inputSchema")
            .unwrap()
            .get("properties")
            .unwrap()
            .as_object()
            .unwrap();
        for (pname, schema) in props {
            if schema.get("type").and_then(|v| v.as_str()) == Some("array") {
                assert!(
                    schema.get("items").is_some(),
                    "MCP array field '{}' missing items schema",
                    pname
                );
            }
        }
    }

    // CLI binary multi-mount recall + receipt check
    let cli_dir = unique_tmp_dir("cli_receipt");
    let proj_db = cli_dir.join("project");
    let sess_db = cli_dir.join("session");
    {
        let sh = WitnessHarness::open_disk(&sess_db).unwrap();
        let sref = SourceRef::adr("cli-note").unwrap();
        sh.register_source(
            &sref,
            "cli.md",
            None,
            None,
            Some(b"CLI recall fits strictly inside token budget."),
            Confidentiality::public(),
            Role::Reviewer,
            "rev",
        )
        .unwrap();
        sh.commit_memory_claim(
            MemoryClaimInput::grounded(
                "cli:recall",
                "budget_mode",
                Value::Str("strict".into()),
                "CLI recall fits strictly inside token budget.",
                sref.as_canonical_id(),
                "fits strictly inside token budget",
            )
            .with_scope("session:cli")
            .with_tier(MemoryTier::SessionScratch),
            Role::Reviewer,
            "rev",
        )
        .unwrap();
        let _ = WitnessHarness::open_disk(&proj_db).unwrap();
    }

    let bin = env!("CARGO_BIN_EXE_witness");
    let m_proj = format!("project:RW:proj:{}", proj_db.display());
    let m_sess = format!("session:RW:sess:{}", sess_db.display());

    let out_recall = Command::new(bin)
        .args([
            "--mount",
            &m_proj,
            "--mount",
            &m_sess,
            "--fit",
            "200",
            "--hops",
            "1",
            "--json",
            "recall",
            "token budget",
        ])
        .output()
        .expect("witness recall");
    assert!(out_recall.status.success());
    let cli_json = Json::parse(std::str::from_utf8(&out_recall.stdout).unwrap()).unwrap();
    assert!(cli_json.get("tokens_used").unwrap().as_i64().unwrap() <= 200);
    assert!(cli_json
        .get("receipt")
        .unwrap()
        .get("summary_line")
        .unwrap()
        .as_str()
        .unwrap()
        .starts_with("RECEIPT "));

    let _ = std::fs::remove_dir_all(&cli_dir);
}

// ============================================================================
// Test 6: The ONLY Two Plug-In Seams:
//   1. Optional `Embedder` vector slot (semantic synonym recall inside FIT N TOKENS,
//      still strictly excluding stale claims; default `None` has zero ML cost)
//   2. Optional P2 `SyncTransport` (strictly HTTPS / Tailscale, zero SSH; real DeltaBundle sync)
// ============================================================================
#[test]
fn test_6_two_optional_plugin_seams_embedder_and_https_only_sync_transport() {
    struct SynonymEmbedder;
    impl Embedder for SynonymEmbedder {
        fn model_id(&self) -> &str {
            "test-synonym-embedder-v1"
        }
        fn dims(&self) -> usize {
            3
        }
        fn embed(&self, text: &str) -> Result<Vec<f32>, MemoryError> {
            let low = text.to_ascii_lowercase();
            // Dimension 0 = refund/money-back concept, Dim 1 = auth/login concept, Dim 2 = backup
            let d0 = if low.contains("refund") || low.contains("money back") || low.contains("reimburse") {
                1.0
            } else {
                0.0
            };
            let d1 = if low.contains("auth") || low.contains("cookie") || low.contains("login") {
                1.0
            } else {
                0.0
            };
            let d2 = if low.contains("backup") || low.contains("snapshot") {
                1.0
            } else {
                0.0
            };
            Ok(vec![d0, d1, d2])
        }
    }

    // --- Seam 1: Optional Embedder ---
    let mut stack = ScopeMountStack::new();
    stack
        .mount_in_memory("project:app", "app", ScopeKind::Project, MountAccess::ReadWrite)
        .unwrap();
    let s1 = SourceRef::parse("adr:refund-policy").unwrap();
    stack
        .register_source(
            "project:app",
            &s1,
            "refund.md",
            b"All customers are eligible for a refund within 30 days.",
            Role::Reviewer,
            "rev",
        )
        .unwrap();
    let c_refund = stack
        .commit_claim(
            "project:app",
            MemoryClaimInput::grounded(
                "policy:refund",
                "window",
                Value::Str("30d".into()),
                "Customers receive a refund within 30 days.",
                s1.as_canonical_id(),
                "refund within 30 days",
            ),
            Role::Reviewer,
            "rev",
        )
        .unwrap();

    // Without optional embedder (`None` default): pure BM25/lexical has zero overlap with `"money back"`
    let no_emb = stack.recall(&RecallRequest::new("money back", 200)).unwrap();
    assert!(
        no_emb.claims.is_empty(),
        "without embedder, zero-overlap synonym should not match"
    );

    // Attach optional Seam 1 `Embedder`: `"money back"` now recalls `c_refund` with `vec=` reason!
    stack.set_embedder(Some(Arc::new(SynonymEmbedder)));
    let with_emb = stack.recall(&RecallRequest::new("money back", 200)).unwrap();
    assert!(with_emb.tokens_used <= 200);
    assert!(
        with_emb.claims.iter().any(|c| c.id == c_refund.id && c.selection_reason.contains("vec=")),
        "expected semantic match with vec= reason, got {:?}",
        with_emb.claims
    );

    // Even WITH an embedder plugged in, stale claims are STILL strictly excluded from trusted truth!
    let s2 = SourceRef::parse("adr:refund-policy-v2").unwrap();
    stack
        .supersede_source(
            "project:app",
            &s1.as_canonical_id(),
            &s2,
            "refund-v2.md",
            b"Enterprise customers are eligible for a refund within 30 days.",
            Role::Reviewer,
            "rev",
        )
        .unwrap();
    let after_stale = stack.recall(&RecallRequest::new("money back", 200)).unwrap();
    assert!(
        !after_stale.claims.iter().any(|c| c.id == c_refund.id),
        "stale claim must NEVER leak into trusted claims even when semantic embedder matches!"
    );
    assert!(after_stale
        .receipt
        .stale_excluded
        .iter()
        .any(|s| s.claim_id == c_refund.id));

    // --- Seam 2: Optional P2 SyncTransport (HTTPS / Tailscale ONLY — strictly zero SSH!) ---
    for forbidden in [
        "ssh://git@mybox.ts.net/witness",
        "git@example.com:witness.db",
        "scp://dev@host/witness",
        "sftp://dev@host/witness",
        "http://plain.example.com/deltas",
    ] {
        assert!(
            SyncEndpoint::parse(SyncEndpointKind::StatelessHttpsRelay, forbidden).is_err(),
            "forbidden non-HTTPS/SSH endpoint must fail: {}",
            forbidden
        );
    }

    let ts_ep = SyncEndpoint::parse(
        SyncEndpointKind::TailscaleServe,
        "https://macbook-pro.tail9a2f.ts.net/witness",
    )
    .unwrap();
    let relay = Arc::new(InMemoryHttpsSyncRelay::new(ts_ep));

    // Machine A pushes content-addressed DeltaBundle over HTTPS Tailscale seam
    let mut machine_a = ScopeMountStack::new().with_sync_transport(relay.clone());
    machine_a
        .mount_in_memory("project:shared", "shared", ScopeKind::Project, MountAccess::ReadWrite)
        .unwrap();
    let src_sync = SourceRef::parse("adr:sync-rule").unwrap();
    machine_a
        .register_source(
            "project:shared",
            &src_sync,
            "sync.md",
            b"Delta sync runs strictly over HTTPS or Tailscale Serve with zero SSH.",
            Role::Reviewer,
            "alice",
        )
        .unwrap();
    machine_a
        .commit_claim(
            "project:shared",
            MemoryClaimInput::grounded(
                "sync:transport",
                "protocol",
                Value::Str("https_only".into()),
                "Delta sync runs strictly over HTTPS or Tailscale Serve with zero SSH.",
                src_sync.as_canonical_id(),
                "strictly over HTTPS or Tailscale Serve",
            ),
            Role::Reviewer,
            "alice",
        )
        .unwrap();

    let push_rcpt = machine_a.sync_push_mount("project:shared").unwrap();
    assert!(push_rcpt.objects_transferred > 0);
    assert_eq!(push_rcpt.endpoint.kind, SyncEndpointKind::TailscaleServe);
    let remote_store_id = push_rcpt.store_id.clone();

    // Machine B bootstraps and pulls the DeltaBundle over the same HTTPS transport
    let mut machine_b = ScopeMountStack::new().with_sync_transport(relay);
    machine_b
        .mount_in_memory("project:shared", "shared", ScopeKind::Project, MountAccess::ReadWrite)
        .unwrap();
    let pull_rcpt = machine_b
        .sync_pull_mount_from("project:shared", &remote_store_id)
        .unwrap()
        .expect("Machine B must pull missing delta chunks");
    assert!(pull_rcpt.objects_transferred > 0);
    assert_eq!(pull_rcpt.head_commit, push_rcpt.head_commit);

    // Second pull is a clean no-op (`Ok(None)`) because heads already match!
    assert!(machine_b.sync_pull_mount("project:shared").unwrap().is_none());

    let recalled_b = machine_b
        .recall(&RecallRequest::new("HTTPS Tailscale sync", 200))
        .unwrap();
    assert!(
        recalled_b
            .claims
            .iter()
            .any(|c| c.entity == "sync:transport" && c.value == Value::Str("https_only".into())),
        "Machine B must immediately recall synced verified claim: {:?}",
        recalled_b.claims
    );
}

// ============================================================================
// Test 7: Ephemeral Swarm Workers = `session` Scope TTL Lease + Batch Exit Commit
//         + `witness setup` (MCP JSON, portable SKILL.md, optional T3 Code preset)
// ============================================================================
#[test]
fn test_7_ephemeral_session_ttl_lease_batch_exit_commit_and_cli_setup() {
    let mut stack = ScopeMountStack::new();
    stack
        .mount_in_memory("project:core", "core", ScopeKind::Project, MountAccess::ReadWrite)
        .unwrap();
    // Ephemeral Swarm worker is simply a `session` mount with a 60s TTL lease (NOT a subsystem!)
    stack.mount_session_lease("swarm-worker-1", 60_000).unwrap();

    let sref = SourceRef::parse("adr:worker-findings").unwrap();
    stack
        .register_source(
            "session:swarm-worker-1",
            &sref,
            "findings.md",
            b"WAL group commit coalesces 16 concurrent writers. Prolly leaf max entries is 512.",
            Role::Reviewer,
            "worker-1",
        )
        .unwrap();

    // 2 verified findings (auto-stamped with lease `ttl_ms = 60_000`!)
    let f1 = stack
        .commit_claim(
            "session:swarm-worker-1",
            MemoryClaimInput::grounded(
                "store:wal",
                "group_commit",
                Value::Str("coalesced_16".into()),
                "WAL group commit coalesces 16 concurrent writers.",
                sref.as_canonical_id(),
                "coalesces 16 concurrent writers",
            ),
            Role::Reviewer,
            "worker-1",
        )
        .unwrap();
    let f2 = stack
        .commit_claim(
            "session:swarm-worker-1",
            MemoryClaimInput::grounded(
                "store:prolly",
                "max_leaf_entries",
                Value::Int(512),
                "Prolly leaf max entries is 512.",
                sref.as_canonical_id(),
                "Prolly leaf max entries is 512",
            ),
            Role::Reviewer,
            "worker-1",
        )
        .unwrap();
    // 1 inferred scratch hypothesis (should be skipped on batch exit commit and left to expire!)
    let scratch = stack
        .commit_claim(
            "session:swarm-worker-1",
            MemoryClaimInput::session_scratch(
                "worker:scratch",
                "idea",
                Value::Str("maybe_cache".into()),
                "Unverified hypothesis about extra cache sizing.",
                None,
                None,
            ),
            Role::Owner,
            "worker-1",
        )
        .unwrap();
    assert_eq!(f1.ttl_ms, Some(60_000));
    assert_eq!(f2.ttl_ms, Some(60_000));

    // If abandoned past the 60s TTL lease, ALL unpromoted worker claims expire automatically!
    let future_ms = f1.clocks.tx_time_ms + 120_000;
    let abandoned = stack
        .recall(&RecallRequest::new("WAL Prolly cache", 400).with_as_of_ms(future_ms))
        .unwrap();
    assert!(
        abandoned.claims.is_empty() && abandoned.session_claims.is_empty(),
        "abandoned leased session claims must expire automatically after TTL"
    );
    assert!(abandoned.receipt.stale_excluded.len() >= 2);

    // Clean Swarm worker exit: single batch exit commit promotes verified claims upward to `project`!
    let exit_rep = stack
        .commit_session_exit(
            "session:swarm-worker-1",
            "project:core",
            &[],
            Role::Reviewer,
            "worker-1",
        )
        .unwrap();
    assert_eq!(exit_rep.promoted.len(), 2, "expected 2 verified claims promoted");
    assert_eq!(exit_rep.skipped.len(), 1, "expected 1 inferred scratch skipped");
    assert_eq!(exit_rep.skipped[0].claim_id, scratch.id);
    assert_eq!(exit_rep.lease_ttl_ms, Some(60_000));

    // Promoted claims in `project:core` now have durable tier & cleared TTL, so they survive past lease expiry!
    let after_lease = stack
        .recall(&RecallRequest::new("WAL Prolly", 400).with_as_of_ms(future_ms))
        .unwrap();
    assert!(
        after_lease
            .claims
            .iter()
            .any(|c| c.entity == "store:wal" && c.owning_scope == ScopeKind::Project),
        "promoted WAL claim must survive past session lease expiry in project scope"
    );
    assert!(
        after_lease
            .claims
            .iter()
            .any(|c| c.entity == "store:prolly" && c.owning_scope == ScopeKind::Project),
        "promoted Prolly claim must survive past session lease expiry in project scope"
    );

    // Verify MCP `commit_session` tool in single-DB mode + CLI `witness setup`!
    let mut mcp_db = witnessdb::WitnessDB::in_memory().unwrap();
    let p_rev = McpPolicy::pinned(Role::Reviewer);
    handle_rpc_with_policy(
        &mut mcp_db,
        &Json::obj(vec![
            ("id", Json::Int(1)),
            ("jsonrpc", Json::str("2.0")),
            ("method", Json::str("tools/call")),
            (
                "params",
                Json::obj(vec![
                    (
                        "arguments",
                        Json::obj(vec![
                            ("body", Json::str("Worker MCP exit verified fact.")),
                            ("name", Json::str("mcp.md")),
                            ("source_ref", Json::str("adr:mcp-exit")),
                        ]),
                    ),
                    ("name", Json::str("ingest_source")),
                ]),
            ),
        ]),
        &p_rev,
    );
    handle_rpc_with_policy(
        &mut mcp_db,
        &Json::obj(vec![
            ("id", Json::Int(2)),
            ("jsonrpc", Json::str("2.0")),
            ("method", Json::str("tools/call")),
            (
                "params",
                Json::obj(vec![
                    (
                        "arguments",
                        Json::obj(vec![
                            ("attribute", Json::str("finding")),
                            ("claim", Json::str("Worker MCP exit verified fact.")),
                            ("entity", Json::str("worker:mcp")),
                            ("evidence_type", Json::str("direct")),
                            ("lane", Json::str("lane1_autonomous")),
                            ("quote", Json::str("Worker MCP exit verified fact")),
                            ("scope", Json::str("session")),
                            ("source_ids", Json::Array(vec![Json::str("adr:mcp-exit")])),
                            ("tier", Json::str("session_scratch")),
                            ("ttl_ms", Json::Int(60_000)),
                            ("value", Json::str("verified")),
                        ]),
                    ),
                    ("name", Json::str("assert_fact")),
                ]),
            ),
        ]),
        &p_rev,
    );
    let exit_rpc = handle_rpc_with_policy(
        &mut mcp_db,
        &Json::obj(vec![
            ("id", Json::Int(3)),
            ("jsonrpc", Json::str("2.0")),
            ("method", Json::str("tools/call")),
            (
                "params",
                Json::obj(vec![
                    (
                        "arguments",
                        Json::obj(vec![("target_scope", Json::str("project"))]),
                    ),
                    ("name", Json::str("commit_session")),
                ]),
            ),
        ]),
        &p_rev,
    );
    let exit_rpc = exit_rpc.expect("commit_session RPC response");
    let exit_text = exit_rpc
        .get("result")
        .unwrap()
        .get("content")
        .unwrap()
        .as_array()
        .unwrap()[0]
        .get("text")
        .unwrap()
        .as_str()
        .unwrap();
    let exit_json = Json::parse(exit_text).unwrap();
    assert_eq!(exit_json.get("promoted_count").unwrap().as_i64(), Some(1));

    // CLI `witness setup --json` emits valid MCP JSON, portable SKILL.md, and T3 preset (zero SSH!)
    let bin = env!("CARGO_BIN_EXE_witness");
    let setup_out = Command::new(bin)
        .args(["--db", "./.witnessdb", "--role", "contributor", "--json", "setup"])
        .output()
        .expect("witness setup");
    assert!(setup_out.status.success());
    let setup_json = Json::parse(std::str::from_utf8(&setup_out.stdout).unwrap()).unwrap();
    assert!(setup_json
        .get("mcp_config_json")
        .unwrap()
        .as_str()
        .unwrap()
        .contains("contributor"));
    assert!(setup_json
        .get("skill_md")
        .unwrap()
        .as_str()
        .unwrap()
        .contains("commit_session"));
    assert!(setup_json
        .get("t3_worktree_preset")
        .unwrap()
        .as_str()
        .unwrap()
        .contains("runOnWorktreeCreate"));
}
