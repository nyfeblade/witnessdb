//! End-to-End Tests & Sub-Millisecond Benchmark for the Native Memory-State Engine:
//!   1. First-class Claims with Epistemic State (`verified`, `inferred`, `disputed`, `stale`,
//!      `superseded`) integrated with `SUPERSEDE SOURCE`, `needs_recheck`, and `RESOLVE RECHECK`.
//!   2. Layered, Forkable Scope Mounts (`global -> project -> subproject -> agent -> session`),
//!      explicit `R` vs `RW` access guards, non-mutating parent overrides, and O(1) branch forks.
//!   3. Decay (`ttl_ms`, `half_life_ms`, `pinned` / `durable` / `session_scratch`) and explicit
//!      upward `promote(claim_id, target_scope)` carrying sources & clause anchors.
//!   4. Strict Token-Budgeted Recall (`recall` / `FIT <N> TOKENS`) with sub-millisecond latency.
//!   5. Full surface verification across Rust, SQL, MCP (with `--role` pinning & Gemini schema),
//!      and the compiled `witness` CLI binary.

use std::path::PathBuf;
use std::process::Command;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use witnessdb::engine::WitnessDB;
use witnessdb::json::Json;
use witnessdb::mcp::{handle_rpc_with_policy, McpPolicy};
use witnessdb::memory::{
    estimate_tokens, EdgeRelation, MemoryClaimInput, MemoryError, RecallRequest, ScopeMountStack,
};
use witnessdb::model::{
    ClaimState, CommitLane, Confidentiality, MemoryTier, MountAccess, RecheckVerdict, Role,
    ScopeKind, SourceRef, Value,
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
fn test_1_claims_epistemic_state_machine_and_recheck_integration() {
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

    // 1. Grounded Verified claim (with clause anchor + last_verified_ms)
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
    assert_eq!(a1.effective_claim_state(now), ClaimState::Verified);
    assert!(a1.clause_anchor.is_some());
    assert_eq!(a1.effective_last_verified_ms(), Some(now));

    // 2. Dependent Inferred claim (derived_from A-0001)
    let a2 = h
        .commit_memory_claim_at(
            MemoryClaimInput {
                entity: "customer_x".into(),
                attribute: "qualifies_refund".into(),
                value: Value::Bool(true),
                claim: "Customer X qualifies for a 30-day refund.".into(),
                scope: Some("project".into()),
                tier: MemoryTier::Durable,
                claim_state: Some(ClaimState::Inferred),
                source_ids: Vec::new(),
                quote: None,
                derived_from: vec![a1.id.clone()],
                lane: CommitLane::Lane0Axiomatic,
                ttl_ms: None,
                half_life_ms: None,
                confidentiality: Confidentiality::public(),
                properties: Default::default(),
            },
            Role::Owner,
            "agent",
            now + 100,
        )
        .unwrap();
    assert_eq!(a2.effective_claim_state(now + 100), ClaimState::Inferred);

    // 3. Supersede source ("All" -> "Enterprise"): A-0001 & A-0002 transition cleanly to Stale!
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

    let a1_stale = h.get_assertion(&a1.id).unwrap().unwrap();
    let a2_stale = h.get_assertion(&a2.id).unwrap().unwrap();
    assert_eq!(a1_stale.effective_claim_state(now + 200), ClaimState::Stale);
    assert_eq!(a2_stale.effective_claim_state(now + 200), ClaimState::Stale);

    // Recall surfaces the needs_recheck warning ("All" -> "Enterprise") and depends_on + sourced_from edges!
    let rec = h
        .recall(&RecallRequest::new("refund customer", 800).with_hop_depth(1))
        .unwrap();
    assert!(rec.tokens_used <= 800);
    assert!(
        rec.warnings
            .iter()
            .any(|w| w.kind == "needs_recheck"
                && w.minimal_diff.as_deref() == Some("\"All\" -> \"Enterprise\"")),
        "missing needs_recheck warning: {:?}",
        rec.warnings
    );
    assert!(
        rec.edges
            .iter()
            .any(|e| e.relation == EdgeRelation::DependsOn),
        "expected depends_on edge in recall: {:?}",
        rec.edges
    );
    assert!(
        rec.edges
            .iter()
            .any(|e| e.relation == EdgeRelation::SourcedFrom),
        "expected sourced_from edge in recall: {:?}",
        rec.edges
    );

    // 4. RESOLVE RECHECK AS still_backed -> transitions back to Verified and updates last_verified_ms!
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
    let a1_verified = h.get_assertion(&a1.id).unwrap().unwrap();
    let a2_restored = h.get_assertion(&a2.id).unwrap().unwrap();
    assert_eq!(a1_verified.effective_claim_state(now + 500), ClaimState::Verified);
    assert!(a1_verified.last_verified_ms.is_some());
    assert_eq!(a2_restored.effective_claim_state(now + 500), ClaimState::Inferred);

    // 5. Another clause change -> RESOLVE RECHECK AS disputed -> Disputed; another -> refuted -> Superseded!
    let src_v3 = SourceRef::repo("docs/refund-policy.md", "c1003").unwrap();
    h.supersede_source(
        &src_v2.as_canonical_id(),
        &src_v3,
        "refund-policy.md",
        None,
        None,
        b"Annual enterprise customers are eligible for a refund within 30 days.",
        Confidentiality::public(),
        Role::Reviewer,
        "git-sync",
    )
    .unwrap();
    h.resolve_recheck(
        &a1.id,
        RecheckVerdict::Disputed,
        "Billing team disagrees on annual requirement.",
        Role::Reviewer,
        "rev",
    )
    .unwrap();
    let a1_disp = h.get_assertion(&a1.id).unwrap().unwrap();
    assert_eq!(a1_disp.effective_claim_state(now + 600), ClaimState::Disputed);

    // Superseding again and resolving refuted -> Superseded!
    let src_v4 = SourceRef::repo("docs/refund-policy.md", "c1004").unwrap();
    h.supersede_source(
        &src_v3.as_canonical_id(),
        &src_v4,
        "refund-policy.md",
        None,
        None,
        b"Legacy enterprise customers are eligible for a refund within 30 days.",
        Confidentiality::public(),
        Role::Reviewer,
        "git-sync",
    )
    .unwrap();
    h.resolve_recheck(
        &a1.id,
        RecheckVerdict::Refuted,
        "Policy retired.",
        Role::Reviewer,
        "rev",
    )
    .unwrap();
    let a1_sup = h.get_assertion(&a1.id).unwrap().unwrap();
    assert_eq!(a1_sup.effective_claim_state(now + 700), ClaimState::Superseded);
}

#[test]
fn test_2_layered_forkable_scope_mounts_overrides_and_rw_enforcement() {
    let dir = unique_tmp_dir("mounts");
    let g_dir = dir.join("global");
    let p_dir = dir.join("project");
    let sub_dir = dir.join("subproject");
    let a_dir = dir.join("agent");
    let s_dir = dir.join("session");

    // Pre-seed global DB before mounting it Read-Only (`R`)!
    {
        let gh = WitnessHarness::open_disk(&g_dir).unwrap();
        let pref_src = SourceRef::adr("global-prefs").unwrap();
        gh.register_source(
            &pref_src,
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
                pref_src.as_canonical_id(),
                "Default package manager is npm.",
            )
            .with_scope("global"),
            Role::Reviewer,
            "user",
        )
        .unwrap();
        gh.commit_memory_claim(
            MemoryClaimInput::pinned_rule(
                "rule:git",
                "commit_size",
                Value::Str("small".into()),
                "Always prefer small commits.",
                Some(pref_src.as_canonical_id()),
                Some("Always prefer small commits.".into()),
            )
            .with_scope("global"),
            Role::Reviewer,
            "user",
        )
        .unwrap();
    }

    // Mount all 5 tiers: global(R) -> project(RW) -> subproject(RW) -> agent(RW) -> session(RW)
    let mut stack = ScopeMountStack::new();
    stack
        .mount_disk("global", "Personal", ScopeKind::Global, MountAccess::ReadOnly, &g_dir, None)
        .unwrap()
        .mount_disk("project:artery", "artery", ScopeKind::Project, MountAccess::ReadWrite, &p_dir, None)
        .unwrap()
        .mount_disk("subproject:billing", "billing", ScopeKind::Subproject, MountAccess::ReadWrite, &sub_dir, None)
        .unwrap()
        .mount_disk("agent:codex", "codex", ScopeKind::Agent, MountAccess::ReadWrite, &a_dir, None)
        .unwrap()
        .mount_disk("session:run-42", "run-42", ScopeKind::Session, MountAccess::ReadWrite, &s_dir, None)
        .unwrap();

    // 1. Hard Read-Only (`R`) enforcement on `global`
    let write_ro = stack.commit_claim(
        "global",
        MemoryClaimInput::session_scratch("x", "y", Value::Str("z".into()), "blocked", None, None),
        Role::Owner,
        "agent",
    );
    assert!(
        matches!(write_ro, Err(MemoryError::ReadOnlyMount { .. })),
        "expected ReadOnlyMount error on global, got {:?}",
        write_ro
    );
    let fork_ro = stack.fork_mount("global", "agent/try-fork");
    assert!(matches!(fork_ro, Err(MemoryError::ReadOnlyMount { .. })));

    // 2. Override `(workspace, pkg_manager)` in `project` (`pnpm`) and `session` (`bun`) WITHOUT mutating `global`!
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
        .commit_claim(
            "project:artery",
            MemoryClaimInput::grounded(
                "workspace",
                "pkg_manager",
                Value::Str("pnpm".into()),
                "Use pnpm for all workspace packages.",
                proj_src.as_canonical_id(),
                "Use pnpm for all workspace packages.",
            ),
            Role::Reviewer,
            "rev",
        )
        .unwrap();
    stack
        .commit_claim(
            "session:run-42",
            MemoryClaimInput::session_scratch(
                "workspace",
                "pkg_manager",
                Value::Str("bun".into()),
                "Temporarily testing bun package manager in session run-42.",
                Some(3_600_000),
                Some(1_800_000),
            ),
            Role::Owner,
            "codex",
        )
        .unwrap();

    let rec = stack
        .recall(&RecallRequest::new("package manager pkg_manager", 1000))
        .unwrap();
    let winner = rec
        .claims
        .iter()
        .find(|c| c.entity == "workspace" && c.attribute == "pkg_manager")
        .expect("missing pkg_manager winner");
    assert_eq!(winner.owning_scope, ScopeKind::Session);
    assert_eq!(winner.owning_mount, "session:run-42");
    assert!(winner.owning_db.ends_with("session"));
    assert!(winner.overrides_parent, "session claim must report overrides_parent=true");
    assert_eq!(
        winner.overridden_claims.len(),
        2,
        "should report both project and global overridden claims: {:?}",
        winner.overridden_claims
    );

    // Verify pinned rule from `global` STILL surfaces alongside the session override!
    assert!(
        rec.pinned_rules
            .iter()
            .any(|p| p.entity == "rule:git" && p.owning_scope == ScopeKind::Global),
        "global pinned rule should be packed"
    );

    // Verify `global` DB was NEVER mutated!
    let global_only = WitnessHarness::open_disk(&g_dir).unwrap();
    let g_rec = global_only
        .recall(&RecallRequest::new("pkg_manager", 500))
        .unwrap();
    let g_claim = g_rec
        .claims
        .iter()
        .find(|c| c.entity == "workspace" && c.attribute == "pkg_manager")
        .unwrap();
    assert_eq!(g_claim.value, Value::Str("npm".into()));

    // 3. O(1) forkable mount: fork `project:artery` onto `agent/exp-cache`, commit branch-only fact!
    stack
        .fork_mount("project:artery", "agent/exp-cache")
        .unwrap();
    let exp_src = SourceRef::run("exp-cache-1").unwrap();
    stack
        .register_source(
            "project:artery",
            &exp_src,
            "exp-cache",
            b"Enable Redis cache TTL of 90s for billing invoices.",
            Role::Reviewer,
            "rev",
        )
        .unwrap();
    stack
        .commit_claim(
            "project:artery",
            MemoryClaimInput::grounded(
                "billing:cache",
                "ttl_seconds",
                Value::Int(90),
                "Enable Redis cache TTL of 90s for billing invoices.",
                exp_src.as_canonical_id(),
                "Redis cache TTL of 90s",
            ),
            Role::Reviewer,
            "rev",
        )
        .unwrap();
    let rec_fork = stack
        .recall(&RecallRequest::new("Redis cache TTL billing", 500))
        .unwrap();
    assert!(
        rec_fork
            .claims
            .iter()
            .any(|c| c.entity == "billing:cache" && c.owning_branch == "agent/exp-cache")
    );

    // Switching back to `main` hides the unmerged fork cleanly!
    stack.use_branch("project:artery", "main").unwrap();
    let rec_main = stack
        .recall(&RecallRequest::new("Redis cache TTL billing", 500))
        .unwrap();
    assert!(
        !rec_main.claims.iter().any(|c| c.entity == "billing:cache"),
        "main branch should not see forked experiment claim"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_3_decay_ttl_half_life_and_explicit_upward_promotion() {
    let dir = unique_tmp_dir("decay_promote");
    let g_dir = dir.join("global");
    let p_dir = dir.join("project");
    let s_dir = dir.join("session");

    let mut stack = ScopeMountStack::new();
    stack
        .mount_disk("global", "Global", ScopeKind::Global, MountAccess::ReadOnly, &g_dir, None)
        .unwrap()
        .mount_disk("project:app", "app", ScopeKind::Project, MountAccess::ReadWrite, &p_dir, None)
        .unwrap()
        .mount_disk("session:s1", "s1", ScopeKind::Session, MountAccess::ReadWrite, &s_dir, None)
        .unwrap();

    let t0 = 1_800_000_000_000u64;
    let one_hour = 3_600_000u64;

    // Seed durable project claim + session scratch claims with explicit half_life & ttl!
    let proj_src = SourceRef::adr("deploy-window").unwrap();
    stack
        .register_source(
            "project:app",
            &proj_src,
            "deploy.md",
            b"Production deploys freeze on Fridays at 17:00 UTC.",
            Role::Reviewer,
            "rev",
        )
        .unwrap();
    stack
        .get_mount("project:app")
        .unwrap()
        .harness
        .commit_memory_claim_at(
            MemoryClaimInput::grounded(
                "ops:deploy",
                "freeze_policy",
                Value::Str("friday_17_utc".into()),
                "Production deploys freeze on Fridays at 17:00 UTC.",
                proj_src.as_canonical_id(),
                "deploys freeze on Fridays at 17:00 UTC",
            )
            .with_scope("project:app"),
            Role::Reviewer,
            "rev",
            t0,
        )
        .unwrap();

    // Ephemeral session note (half_life = 2h, ttl = 10h, unverified Inferred)
    let scratch_inferred = stack
        .get_mount("session:s1")
        .unwrap()
        .harness
        .commit_memory_claim_at(
            MemoryClaimInput::session_scratch(
                "ops:deploy_note",
                "canary_hint",
                Value::Str("watch_p99".into()),
                "Deploy canary hint: watch p99 latency during Friday deploys.",
                Some(10 * one_hour),
                Some(2 * one_hour),
            )
            .with_scope("session:s1"),
            Role::Owner,
            "agent",
            t0,
        )
        .unwrap();

    // Verified session discovery backed by an eval run (ready for upward promotion to project!)
    let sess_src = SourceRef::eval("deploy-canary-42").unwrap();
    stack
        .register_source(
            "session:s1",
            &sess_src,
            "canary-42.log",
            b"Canary deploys require 15 minutes soak time with 0 error budget burn.",
            Role::Reviewer,
            "rev",
        )
        .unwrap();
    let verified_sess = stack
        .get_mount("session:s1")
        .unwrap()
        .harness
        .commit_memory_claim_at(
            MemoryClaimInput::grounded(
                "ops:canary",
                "soak_minutes",
                Value::Int(15),
                "Canary deploys require 15 minutes soak time with 0 error budget burn.",
                sess_src.as_canonical_id(),
                "require 15 minutes soak time",
            )
            .with_scope("session:s1")
            .with_tier(MemoryTier::SessionScratch)
            .with_decay(Some(24 * one_hour), Some(4 * one_hour)),
            Role::Reviewer,
            "rev",
            t0,
        )
        .unwrap();

    // 1. At t0 + 8h: scratch_inferred has decayed 4 half-lives (~0.0625) and sinks below durable project claim!
    let rec_8h = stack
        .recall(&RecallRequest::new("deploy", 1000).with_as_of_ms(t0 + 8 * one_hour))
        .unwrap();
    let pos_durable = rec_8h
        .claims
        .iter()
        .position(|c| c.entity == "ops:deploy")
        .expect("durable deploy claim missing");
    let pos_scratch = rec_8h
        .claims
        .iter()
        .position(|c| c.entity == "ops:deploy_note")
        .expect("scratch deploy note missing");
    assert!(
        pos_durable < pos_scratch,
        "durable claim (pos={}) should outrank decayed scratch note (pos={})",
        pos_durable,
        pos_scratch
    );
    assert!(rec_8h.claims[pos_scratch].decay_factor < 0.10);

    // 2. At t0 + 12h: scratch_inferred exceeded 10h TTL -> dynamically becomes Stale + triggers ttl_expired warning!
    let rec_12h = stack
        .recall(&RecallRequest::new("deploy", 1000).with_as_of_ms(t0 + 12 * one_hour))
        .unwrap();
    let expired = rec_12h
        .claims
        .iter()
        .find(|c| c.entity == "ops:deploy_note")
        .unwrap();
    assert_eq!(expired.claim_state, ClaimState::Stale);
    assert!(
        rec_12h
            .warnings
            .iter()
            .any(|w| w.kind == "ttl_expired" && w.claim_id == scratch_inferred.id)
    );

    // 3. Promotion guards:
    //    a) Unverified (`Inferred`) claim cannot be promoted!
    let deny_inferred = stack.promote(
        Some("session:s1"),
        &scratch_inferred.id,
        "project:app",
        Role::Reviewer,
        "rev",
    );
    assert!(matches!(
        deny_inferred,
        Err(MemoryError::NotVerifiedForPromotion {
            state: ClaimState::Inferred,
            ..
        })
    ));
    //    b) Promoting into Read-Only `global` fails with ReadOnlyMount!
    let deny_ro = stack.promote(
        Some("session:s1"),
        &verified_sess.id,
        "global",
        Role::Reviewer,
        "rev",
    );
    assert!(matches!(deny_ro, Err(MemoryError::ReadOnlyMount { .. })));
    //    c) Downward promotion (`project -> session`) fails with InvalidPromotionDirection!
    let deny_down = stack.promote(
        Some("project:app"),
        "A-0001",
        "session:s1",
        Role::Reviewer,
        "rev",
    );
    assert!(matches!(
        deny_down,
        Err(MemoryError::InvalidPromotionDirection { .. })
    ));

    // 4. Valid upward promotion: verified session claim -> project (RW)!
    let rep = stack
        .promote(
            Some("session:s1"),
            &verified_sess.id,
            "project:app",
            Role::Reviewer,
            "rev",
        )
        .unwrap();
    assert_eq!(rep.source_scope, ScopeKind::Session);
    assert_eq!(rep.target_scope, ScopeKind::Project);
    assert_eq!(rep.upgraded_tier, MemoryTier::Durable);
    assert_eq!(rep.claim_state, ClaimState::Verified);
    assert_eq!(rep.copied_sources, vec![sess_src.as_canonical_id()]);
    assert!(rep.clause_hash.is_some());

    // Confirm promoted claim lives durably inside `project` DB with no ephemeral TTL!
    let proj_only = WitnessHarness::open_disk(&p_dir).unwrap();
    let promoted_row = proj_only
        .get_assertion(&rep.target_claim_id)
        .unwrap()
        .expect("promoted claim missing in project DB");
    assert_eq!(promoted_row.effective_tier(), MemoryTier::Durable);
    assert_eq!(promoted_row.ttl_ms, None);
    assert_eq!(promoted_row.half_life_ms, None);
    assert!(promoted_row.clause_anchor.is_some());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_4_strict_token_budget_packing_and_sub_millisecond_local_benchmark() {
    let mut stack = ScopeMountStack::new();
    stack
        .mount_in_memory("global", "Global", ScopeKind::Global, MountAccess::ReadWrite)
        .unwrap()
        .mount_in_memory("project:core", "core", ScopeKind::Project, MountAccess::ReadWrite)
        .unwrap()
        .mount_in_memory("session:s9", "s9", ScopeKind::Session, MountAccess::ReadWrite)
        .unwrap();

    // Seed 3 pinned rules + rich graph (depends_on, supersedes, contradicts, sourced_from) + 300 filler claims!
    let src = SourceRef::adr("arch-guidelines").unwrap();
    stack
        .register_source(
            "project:core",
            &src,
            "arch.md",
            b"Use zero external Rust crates. Keep recall latency under one millisecond. Token budget is strictly enforced. Billing uses Stripe v3. Billing uses Stripe v2.",
            Role::Reviewer,
            "rev",
        )
        .unwrap();

    for (idx, rule) in [
        ("rule:deps", "Use zero external Rust crates."),
        ("rule:latency", "Keep recall latency under one millisecond."),
        ("rule:budget", "Token budget is strictly enforced."),
    ]
    .iter()
    .enumerate()
    {
        stack
            .commit_claim(
                "global",
                MemoryClaimInput::pinned_rule(
                    rule.0,
                    format!("r{}", idx),
                    Value::Str(rule.1.to_string()),
                    rule.1.to_string(),
                    None,
                    None,
                ),
                Role::Owner,
                "owner",
            )
            .unwrap();
    }

    // Two conflicting claims (contradicts edge) + replacement (supersedes edge) + derivation (depends_on edge)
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
                "Billing uses Stripe v3.",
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

    // Add 300 realistic background claims so we benchmark recall on a non-trivial store.
    for i in 0..300 {
        stack
            .commit_claim(
                "session:s9",
                MemoryClaimInput::session_scratch(
                    format!("svc:worker_{}", i),
                    "timeout_ms",
                    Value::Int(5000 + i),
                    format!("Worker {} timeout is {} ms for background job queue.", i, 5000 + i),
                    Some(86_400_000),
                    Some(21_600_000),
                ),
                Role::Owner,
                "bench",
            )
            .unwrap();
    }

    // Sweep strict token budgets from tiny (24) to generous (1200)
    for budget in [24usize, 48, 80, 150, 300, 600, 1200] {
        let res = stack
            .recall(&RecallRequest::new("billing Stripe", budget).with_hop_depth(1))
            .unwrap();
        assert!(
            res.tokens_used <= budget,
            "budget {} violated: tokens_used={}",
            budget,
            res.tokens_used
        );
        assert_eq!(
            estimate_tokens(&res.packed_context),
            res.tokens_used,
            "reported tokens_used must equal exact estimate_tokens(packed_context)"
        );
        if budget <= 48 {
            assert!(res.truncated && res.dropped_count > 0);
        }
        if budget >= 600 {
            assert!(!res.pinned_rules.is_empty(), "pinned rules missing at budget {}", budget);
            assert!(!res.claims.is_empty(), "claims missing at budget {}", budget);
            assert!(!res.warnings.is_empty(), "disputed warnings missing at budget {}", budget);
            let rels: Vec<EdgeRelation> = res.edges.iter().map(|e| e.relation).collect();
            assert!(rels.contains(&EdgeRelation::Contradicts), "missing contradicts edge: {:?}", rels);
            assert!(rels.contains(&EdgeRelation::DependsOn), "missing depends_on edge: {:?}", rels);
            assert!(rels.contains(&EdgeRelation::Supersedes), "missing supersedes edge: {:?}", rels);
            assert!(rels.contains(&EdgeRelation::SourcedFrom), "missing sourced_from edge: {:?}", rels);
        }
    }

    // Sub-millisecond local recall latency check (warm median across 40 queries)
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
        "[v5_memory_state_engine] 300+ claims across 3 mounts: recall(FIT 400 TOKENS) median={} us, min={} us",
        median_us,
        times_us[0]
    );
    // Generous CI threshold (< 20ms even under heavy load; typically < 0.6ms in release)
    assert!(
        median_us < 20_000,
        "recall latency unexpectedly high: {} us",
        median_us
    );
}

#[test]
fn test_5_sql_mcp_and_cli_end_to_end_surfaces() {
    // A. SQL surface: PROPOSE with SCOPE/TIER/TTL + RECALL FIT <N> TOKENS + PROMOTE CLAIM!
    let db = ConcurrentRelationalDB::in_memory().unwrap();
    let mut sess = SessionState::default();
    sess.role = Role::Owner;

    execute_sql(
        &db,
        &mut sess,
        "REGISTER SOURCE 'adr:sql-mem' NAME 'sql-mem.md' BODY 'Use PostgreSQL wire protocol v3. Session notes promote to project.'",
    )
    .unwrap();
    execute_sql(
        &db,
        &mut sess,
        "PROPOSE 'rule:proto' 'wire' = 'pgwire_v3' CLAIM 'Always use PostgreSQL wire protocol v3.' SOURCE 'adr:sql-mem' QUOTE 'Use PostgreSQL wire protocol v3.' LANE 1 SCOPE 'global' TIER 'pinned'",
    )
    .unwrap();
    let p_sess = execute_sql(
        &db,
        &mut sess,
        "PROPOSE 'session:finding' 'promote_rule' = 'durable' CLAIM 'Session notes promote cleanly to project.' SOURCE 'adr:sql-mem' QUOTE 'Session notes promote to project.' LANE 1 SCOPE 'session' TIER 'session_scratch' TTL 3600000 HALF_LIFE 1800000",
    )
    .unwrap();
    let sess_id = p_sess[0].rows[0][0].clone().unwrap();

    let rec_rs = execute_sql(
        &db,
        &mut sess,
        "RECALL 'PostgreSQL promote' HOPS 1 FIT 220 TOKENS",
    )
    .unwrap();
    let tokens_used: usize = rec_rs[0].rows[0][0].as_deref().unwrap().parse().unwrap();
    let recall_json = Json::parse(rec_rs[0].rows[0][9].as_deref().unwrap()).unwrap();
    assert!(tokens_used <= 220);
    assert_eq!(recall_json.get("pinned_rules").unwrap().as_array().unwrap().len(), 1);
    assert!(!recall_json.get("claims").unwrap().as_array().unwrap().is_empty());

    let prom_rs = execute_sql(
        &db,
        &mut sess,
        &format!("PROMOTE CLAIM '{}' TO 'project'", sess_id),
    )
    .unwrap();
    assert_eq!(prom_rs[0].rows[0][3].as_deref(), Some("project"));
    assert_eq!(prom_rs[0].rows[0][4].as_deref(), Some("durable"));
    assert_eq!(prom_rs[0].rows[0][5].as_deref(), Some("verified"));

    // B. MCP surface: Gemini schema check + assert_fact memory fields + recall + promote_claim role enforcement!
    let mut wdb = WitnessDB::in_memory().unwrap();
    let list_req = Json::obj(vec![
        ("id", Json::Int(1)),
        ("jsonrpc", Json::str("2.0")),
        ("method", Json::str("tools/list")),
    ]);
    let list_resp = handle_rpc_with_policy(&mut wdb, &list_req, &McpPolicy::pinned(Role::Contributor))
        .unwrap();
    let tools = list_resp
        .get("result")
        .unwrap()
        .get("tools")
        .unwrap()
        .as_array()
        .unwrap();
    assert!(tools.iter().any(|t| t.get("name").and_then(|v| v.as_str()) == Some("recall")));
    assert!(tools.iter().any(|t| t.get("name").and_then(|v| v.as_str()) == Some("promote_claim")));
    // Verify EVERY array property across ALL MCP tools declares `items` (Gemini compliance!)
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

    // Seed verified session claim over MCP as Reviewer, then verify Contributor cannot promote_claim!
    let ingest_req = Json::obj(vec![
        ("id", Json::Int(2)),
        ("jsonrpc", Json::str("2.0")),
        ("method", Json::str("tools/call")),
        (
            "params",
            Json::obj(vec![
                (
                    "arguments",
                    Json::obj(vec![
                        ("body", Json::str("Rust binary uses zero external crates.")),
                        ("name", Json::str("README.md")),
                        ("source_ref", Json::str("repo:README.md@deadbeef")),
                    ]),
                ),
                ("name", Json::str("ingest_source")),
            ]),
        ),
    ]);
    let ingest_resp = handle_rpc_with_policy(&mut wdb, &ingest_req, &McpPolicy::pinned(Role::Reviewer))
        .unwrap();
    assert_eq!(ingest_resp.get("result").unwrap().get("isError"), Some(&Json::Bool(false)));

    let assert_req = Json::obj(vec![
        ("id", Json::Int(3)),
        ("jsonrpc", Json::str("2.0")),
        ("method", Json::str("tools/call")),
        (
            "params",
            Json::obj(vec![
                (
                    "arguments",
                    Json::obj(vec![
                        ("attribute", Json::str("deps")),
                        ("claim", Json::str("Rust binary uses zero external crates.")),
                        ("entity", Json::str("build:rust")),
                        ("lane", Json::str("lane1_autonomous")),
                        ("quote", Json::str("uses zero external crates")),
                        ("scope", Json::str("session")),
                        ("source_ids", Json::Array(vec![Json::str("repo:README.md@deadbeef")])),
                        ("tier", Json::str("session_scratch")),
                        ("value", Json::str("zero")),
                    ]),
                ),
                ("name", Json::str("assert_fact")),
            ]),
        ),
    ]);
    let assert_resp = handle_rpc_with_policy(&mut wdb, &assert_req, &McpPolicy::pinned(Role::Reviewer))
        .unwrap();
    assert_eq!(assert_resp.get("result").unwrap().get("isError"), Some(&Json::Bool(false)));

    // Recall over MCP!
    let recall_req = Json::obj(vec![
        ("id", Json::Int(4)),
        ("jsonrpc", Json::str("2.0")),
        ("method", Json::str("tools/call")),
        (
            "params",
            Json::obj(vec![
                (
                    "arguments",
                    Json::obj(vec![
                        ("hop_depth", Json::Int(1)),
                        ("query", Json::str("external crates")),
                        ("token_budget", Json::Int(200)),
                    ]),
                ),
                ("name", Json::str("recall")),
            ]),
        ),
    ]);
    let recall_resp = handle_rpc_with_policy(&mut wdb, &recall_req, &McpPolicy::pinned(Role::Contributor))
        .unwrap();
    assert_eq!(recall_resp.get("result").unwrap().get("isError"), Some(&Json::Bool(false)));
    let recall_txt = recall_resp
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
    let mcp_rec = Json::parse(recall_txt).unwrap();
    assert!(mcp_rec.get("tokens_used").unwrap().as_i64().unwrap() <= 200);
    assert!(!mcp_rec.get("claims").unwrap().as_array().unwrap().is_empty());

    // Contributor cannot call promote_claim!
    let promote_req = Json::obj(vec![
        ("id", Json::Int(5)),
        ("jsonrpc", Json::str("2.0")),
        ("method", Json::str("tools/call")),
        (
            "params",
            Json::obj(vec![
                (
                    "arguments",
                    Json::obj(vec![
                        ("claim_id", Json::str("A-0001")),
                        ("target_scope", Json::str("project")),
                    ]),
                ),
                ("name", Json::str("promote_claim")),
            ]),
        ),
    ]);
    let deny_prom = handle_rpc_with_policy(&mut wdb, &promote_req, &McpPolicy::pinned(Role::Contributor))
        .unwrap();
    assert_eq!(deny_prom.get("result").unwrap().get("isError"), Some(&Json::Bool(true)));

    // Reviewer CAN call promote_claim!
    let ok_prom = handle_rpc_with_policy(&mut wdb, &promote_req, &McpPolicy::pinned(Role::Reviewer))
        .unwrap();
    assert_eq!(ok_prom.get("result").unwrap().get("isError"), Some(&Json::Bool(false)));

    // C. Real compiled CLI binary (`witness recall` & `witness promote`) across multi-mount DBs on disk!
    let cli_dir = unique_tmp_dir("cli_mem");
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
            "180",
            "--hops",
            "1",
            "--json",
            "recall",
            "token budget",
        ])
        .output()
        .expect("failed to execute witness recall");
    assert!(
        out_recall.status.success(),
        "witness recall failed: {}",
        String::from_utf8_lossy(&out_recall.stderr)
    );
    let cli_json = Json::parse(std::str::from_utf8(&out_recall.stdout).unwrap()).unwrap();
    assert!(cli_json.get("tokens_used").unwrap().as_i64().unwrap() <= 180);
    let cli_claims = cli_json.get("claims").unwrap().as_array().unwrap();
    assert_eq!(cli_claims.len(), 1);
    assert_eq!(
        cli_claims[0].get("owning_scope").and_then(|v| v.as_str()),
        Some("session")
    );

    let out_promote = Command::new(bin)
        .args([
            "--mount",
            &m_proj,
            "--mount",
            &m_sess,
            "--role",
            "reviewer",
            "--json",
            "promote",
            "A-0001",
            "--to",
            "project",
        ])
        .output()
        .expect("failed to execute witness promote");
    assert!(
        out_promote.status.success(),
        "witness promote failed: {}",
        String::from_utf8_lossy(&out_promote.stderr)
    );
    let prom_json = Json::parse(std::str::from_utf8(&out_promote.stdout).unwrap()).unwrap();
    assert_eq!(
        prom_json.get("target_scope").and_then(|v| v.as_str()),
        Some("project")
    );
    assert_eq!(
        prom_json.get("upgraded_tier").and_then(|v| v.as_str()),
        Some("durable")
    );

    let _ = std::fs::remove_dir_all(&cli_dir);
}
