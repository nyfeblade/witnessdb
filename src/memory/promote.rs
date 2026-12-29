//! Explicit Upward Claim Promotion (`promote(claim_id, target_scope)`).
//!
//! Moves a verified/declared, current, uncontested, active claim cleanly upward to a broader
//! writable scope (e.g. `session -> project`, `agent -> project`, `project -> global`),
//! preserving `evidence_type`, `watch_globs`, `git_branch`, `env`, `clause_anchor`, and linked
//! `SourceArtifact`s while upgrading `session_scratch -> durable` and clearing ephemeral TTLs.

use std::collections::BTreeMap;

use crate::engine::commit::{load_source, CommitError};
use crate::memory::types::{MemoryClaimInput, MemoryError, PromoteReport};
use crate::model::{CommitLane, MemoryTier, Role, ScopeKind, SourceRef, SourceTrust, Value};
use crate::storage::repo::now_ms;
use crate::unified::WitnessHarness;

/// Promote a verified/declared current claim from `src_harness` upward into `dst_harness`!
pub fn promote_between_harnesses(
    src_harness: &WitnessHarness,
    src_mount_id: &str,
    src_scope: ScopeKind,
    src_store_id: &str,
    claim_id: &str,
    dst_harness: &WitnessHarness,
    dst_mount_id: &str,
    dst_scope: ScopeKind,
    role: Role,
    author: &str,
) -> Result<PromoteReport, MemoryError> {
    if !matches!(role, Role::Reviewer | Role::Maintainer | Role::Owner | Role::System) {
        return Err(MemoryError::Commit(CommitError::RoleViolation {
            role,
            action: "promote claim".to_string(),
            detail: "Contributor cannot promote claims upward (requires Reviewer/Maintainer/Owner)"
                .to_string(),
        }));
    }
    if dst_scope.priority() >= src_scope.priority() {
        return Err(MemoryError::InvalidPromotionDirection {
            from_scope: src_scope,
            to_scope: dst_scope,
        });
    }

    let ts = now_ms();
    let src_assertion = src_harness
        .get_assertion(claim_id)
        .map_err(MemoryError::Storage)?
        .ok_or_else(|| {
            MemoryError::NotFound(format!(
                "claim '{}' not found in mount '{}'",
                claim_id, src_mount_id
            ))
        })?;

    let state = src_assertion.effective_epistemic_state(ts);
    if !state.is_promotable() {
        return Err(MemoryError::NotPromotable {
            claim_id: claim_id.to_string(),
            state,
        });
    }
    let trust = src_assertion.effective_source_trust();
    if trust == SourceTrust::ExternalUntrusted
        && matches!(dst_scope, ScopeKind::Project | ScopeKind::Global)
    {
        return Err(MemoryError::UntrustedSourceBlocked {
            claim_id: claim_id.to_string(),
            reason: "external_untrusted source cannot auto-promote to project/global invariant"
                .to_string(),
        });
    }
    let ev_type = src_assertion.effective_evidence_type();

    // 1. Copy every linked SourceArtifact + raw CAS blob into the destination DB.
    let mut copied_sources = Vec::new();
    let mut mapped_source_ids = Vec::new();
    for sid in &src_assertion.source_ids {
        let already = dst_harness
            .get_source(sid)
            .map_err(MemoryError::Storage)?;
        if already.is_some() {
            mapped_source_ids.push(sid.clone());
            continue;
        }
        let Some(src_art) = src_harness
            .get_source(sid)
            .map_err(MemoryError::Storage)?
        else {
            continue;
        };
        let body = src_harness
            .get_source_body(sid)
            .map_err(MemoryError::Storage)?;
        let canonical = SourceRef::parse(&src_art.id)
            .unwrap_or_else(|_| SourceRef::Adr(src_art.id.clone()));
        dst_harness.register_source(
            &canonical,
            &src_art.name,
            Some(&src_art.url),
            Some(src_art.source_type),
            body.as_deref(),
            src_art.confidentiality.clone(),
            role,
            author,
        )?;
        let dest_sid = canonical.as_canonical_id();
        copied_sources.push(dest_sid.clone());
        mapped_source_ids.push(dest_sid);
    }

    // 2. Upgrade tier (`SessionScratch -> Durable`; preserve `Pinned`) & clear ephemeral TTL decay.
    let upgraded_tier = match src_assertion.effective_tier() {
        MemoryTier::Pinned => MemoryTier::Pinned,
        MemoryTier::Durable | MemoryTier::SessionScratch => MemoryTier::Durable,
    };

    let mut props: BTreeMap<String, Value> = src_assertion.properties.clone();
    props.insert(
        "promoted_from_mount".to_string(),
        Value::Str(src_mount_id.to_string()),
    );
    props.insert(
        "promoted_from_scope".to_string(),
        Value::Str(src_scope.as_str().to_string()),
    );
    props.insert(
        "promoted_from_claim".to_string(),
        Value::Str(src_assertion.id.clone()),
    );
    props.insert(
        "promoted_from_store".to_string(),
        Value::Str(src_store_id.to_string()),
    );

    let quote = src_assertion
        .grounding
        .quote_text()
        .map(|q| q.to_string());
    let has_quote = quote.as_deref().map(|q| !q.trim().is_empty()).unwrap_or(false);
    let lane = if has_quote && !mapped_source_ids.is_empty() {
        CommitLane::Lane1Autonomous
    } else {
        CommitLane::Lane0Axiomatic
    };
    let commit_role = if lane == CommitLane::Lane0Axiomatic {
        Role::Owner
    } else {
        role
    };

    let input = MemoryClaimInput {
        entity: src_assertion.entity.clone(),
        attribute: src_assertion.attribute.clone(),
        value: src_assertion.value.clone(),
        claim: src_assertion.claim.clone(),
        scope: Some(dst_mount_id.to_string()),
        tier: upgraded_tier,
        evidence: Some(state.evidence),
        evidence_type: ev_type,
        source_trust: Some(trust),
        watch_globs: src_assertion.watch_globs.clone(),
        git_branch: src_assertion.git_branch.clone(),
        env: src_assertion.env.clone(),
        source_ids: mapped_source_ids,
        quote,
        derived_from: Vec::new(),
        lane,
        ttl_ms: None,
        half_life_ms: None,
        topic: src_assertion.topic.clone(),
        confidentiality: src_assertion.confidentiality.clone(),
        properties: props,
    };

    let promoted = dst_harness.commit_memory_claim(input, commit_role, author)?;
    let clause_hash = promoted
        .clause_anchor
        .as_ref()
        .map(|ca| ca.clause_hash.to_hex());

    Ok(PromoteReport {
        source_mount: src_mount_id.to_string(),
        source_scope: src_scope,
        source_claim_id: src_assertion.id,
        target_mount: dst_mount_id.to_string(),
        target_scope: dst_scope,
        target_claim_id: promoted.id.clone(),
        copied_sources,
        upgraded_tier,
        epistemic_state: promoted.effective_epistemic_state(ts),
        evidence_type: ev_type,
        clause_hash,
        last_verified_ms: promoted.last_verified_ms.unwrap_or(ts),
    })
}

/// Promote a verified/declared current claim upward inside a single WitnessDB store.
pub fn promote_in_single_harness(
    harness: &WitnessHarness,
    claim_id: &str,
    target_scope: ScopeKind,
    role: Role,
    author: &str,
) -> Result<PromoteReport, MemoryError> {
    if !matches!(role, Role::Reviewer | Role::Maintainer | Role::Owner | Role::System) {
        return Err(MemoryError::Commit(CommitError::RoleViolation {
            role,
            action: "promote claim".to_string(),
            detail: "Contributor cannot promote claims upward (requires Reviewer/Maintainer/Owner)"
                .to_string(),
        }));
    }

    let ts = now_ms();
    let src_assertion = harness
        .get_assertion(claim_id)
        .map_err(MemoryError::Storage)?
        .ok_or_else(|| MemoryError::NotFound(format!("claim '{}' not found", claim_id)))?;

    let src_scope_str = src_assertion
        .memory_scope
        .clone()
        .unwrap_or_else(|| "session".to_string());
    let src_scope = ScopeKind::parse(&src_scope_str).unwrap_or(ScopeKind::Session);

    if target_scope.priority() >= src_scope.priority() {
        return Err(MemoryError::InvalidPromotionDirection {
            from_scope: src_scope,
            to_scope: target_scope,
        });
    }

    let state = src_assertion.effective_epistemic_state(ts);
    if !state.is_promotable() {
        return Err(MemoryError::NotPromotable {
            claim_id: claim_id.to_string(),
            state,
        });
    }
    let trust = src_assertion.effective_source_trust();
    if trust == SourceTrust::ExternalUntrusted
        && matches!(target_scope, ScopeKind::Project | ScopeKind::Global)
    {
        return Err(MemoryError::UntrustedSourceBlocked {
            claim_id: claim_id.to_string(),
            reason: "external_untrusted source cannot auto-promote to project/global invariant"
                .to_string(),
        });
    }
    let ev_type = src_assertion.effective_evidence_type();

    {
        let mut guard = harness.db().write().map_err(MemoryError::Storage)?;
        let tree = guard
            .store_mut()
            .branch_tree_checkpointed(harness.current_branch())
            .map_err(MemoryError::Storage)?;
        for sid in &src_assertion.source_ids {
            if load_source(&tree, sid)
                .map_err(MemoryError::Storage)?
                .is_none()
            {
                return Err(MemoryError::NotFound(format!(
                    "linked source '{}' missing during promotion",
                    sid
                )));
            }
        }
    }

    let upgraded_tier = match src_assertion.effective_tier() {
        MemoryTier::Pinned => MemoryTier::Pinned,
        MemoryTier::Durable | MemoryTier::SessionScratch => MemoryTier::Durable,
    };

    let mut props = src_assertion.properties.clone();
    props.insert(
        "promoted_from_scope".to_string(),
        Value::Str(src_scope.as_str().to_string()),
    );
    props.insert(
        "promoted_from_claim".to_string(),
        Value::Str(src_assertion.id.clone()),
    );

    let quote = src_assertion
        .grounding
        .quote_text()
        .map(|q| q.to_string());
    let has_quote = quote.as_deref().map(|q| !q.trim().is_empty()).unwrap_or(false);
    let lane = if has_quote && !src_assertion.source_ids.is_empty() {
        CommitLane::Lane1Autonomous
    } else {
        CommitLane::Lane0Axiomatic
    };
    let commit_role = if lane == CommitLane::Lane0Axiomatic {
        Role::Owner
    } else {
        role
    };

    let input = MemoryClaimInput {
        entity: src_assertion.entity.clone(),
        attribute: src_assertion.attribute.clone(),
        value: src_assertion.value.clone(),
        claim: src_assertion.claim.clone(),
        scope: Some(target_scope.as_str().to_string()),
        tier: upgraded_tier,
        evidence: Some(state.evidence),
        evidence_type: ev_type,
        source_trust: Some(trust),
        watch_globs: src_assertion.watch_globs.clone(),
        git_branch: src_assertion.git_branch.clone(),
        env: src_assertion.env.clone(),
        source_ids: src_assertion.source_ids.clone(),
        quote,
        derived_from: src_assertion.derived_from.clone(),
        lane,
        ttl_ms: None,
        half_life_ms: None,
        topic: src_assertion.topic.clone(),
        confidentiality: src_assertion.confidentiality.clone(),
        properties: props,
    };

    let promoted = harness.commit_memory_claim(input, commit_role, author)?;
    let _ = harness.record_replacement(&src_assertion.id, &promoted.id, Role::Owner, author)?;

    let clause_hash = promoted
        .clause_anchor
        .as_ref()
        .map(|ca| ca.clause_hash.to_hex());

    Ok(PromoteReport {
        source_mount: src_scope_str,
        source_scope: src_scope,
        source_claim_id: src_assertion.id,
        target_mount: target_scope.as_str().to_string(),
        target_scope,
        target_claim_id: promoted.id.clone(),
        copied_sources: Vec::new(),
        upgraded_tier,
        epistemic_state: promoted.effective_epistemic_state(ts),
        evidence_type: ev_type,
        clause_hash,
        last_verified_ms: promoted.last_verified_ms.unwrap_or(ts),
    })
}
