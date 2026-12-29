//! 5-Stage Deterministic Epistemic Read Resolver.
//!
//! Pipeline order (generalized from Canonbase kb-spec.md):
//!   0. Confidentiality & Projection Safety Gate
//!   1. Lifecycle, Evidence Grounding, Replacement DAG (cycle guard + valid-time splicing) & Time
//!   2. Explicit Scoped Non-Transitive Precedence
//!   3. Symmetric Conflict Graph & Functional Key Collision Dispute Detection
//!   4. Functional Key Exclusion & Stated Negatives
//!   5. Scoped Completeness Witness Closure

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::engine::commit::load_source;
use crate::json::Json;
use crate::model::{
    add_days_ymd, Assertion, Clearance, CompletenessWitness, Confidentiality, EvidenceGrounding,
    GapKind, KeySpec, NoReason, Polarity, PrecedenceRule, ResolvedSourceRef, SourceRef, Status,
    Value, Verdict, Warning,
};
use crate::storage::ProllyTree;

#[derive(Clone, Debug)]
pub struct QueryContext {
    /// Valid-time evaluation date (`YYYY-MM-DD`).
    pub as_of_date: String,
    /// Current clock date (`YYYY-MM-DD`) for re-check freshness warnings.
    pub today: String,
    /// Caller confidentiality clearance.
    pub clearance: Clearance,
    /// Whether caller has evidence/page-body visibility (false propagates UNVERIFIED_PROJECTION).
    pub include_evidence: bool,
    /// Optional proposed assertion IDs evaluated hypothetically without committing.
    pub counterfactual_proposals: Vec<String>,
    /// Optional current product version integer for version-age staleness checks.
    pub current_version: Option<u32>,
    pub max_version_age: Option<u32>,
}

impl Default for QueryContext {
    fn default() -> Self {
        Self {
            as_of_date: "2026-12-21".to_string(),
            today: "2026-12-21".to_string(),
            clearance: Clearance::admin(),
            include_evidence: true,
            counterfactual_proposals: Vec::new(),
            current_version: None,
            max_version_age: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct CitedAssertion {
    pub id: String,
    pub value: Value,
    pub polarity: Polarity,
    pub claim: String,
    pub source_ids: Vec<String>,
    pub quote: Option<String>,
    pub provenance: String,
    pub status: Status,
    pub source_date: Option<String>,
    pub verified_date: Option<String>,
    pub premise_tainted: Option<String>,
    pub needs_recheck: Option<crate::model::RecheckPending>,
    pub hypothetical: bool,
}

impl CitedAssertion {
    pub fn from_assertion(a: &Assertion, include_evidence: bool, hypothetical: bool) -> Self {
        Self {
            id: a.id.clone(),
            value: a.value.clone(),
            polarity: a.polarity,
            claim: a.claim.clone(),
            source_ids: a.source_ids.clone(),
            quote: if include_evidence {
                a.grounding.quote_text().map(|s| s.to_string())
            } else {
                None
            },
            provenance: a.provenance.as_str().to_string(),
            status: a.status,
            source_date: a.clocks.source_date.clone(),
            verified_date: a.clocks.verified_date.clone(),
            premise_tainted: a.premise_tainted.clone(),
            needs_recheck: a.needs_recheck.clone(),
            hypothetical,
        }
    }

    pub fn to_json(&self) -> Json {
        let mut fields = vec![
            ("claim", Json::str(&self.claim)),
            ("hypothetical", Json::Bool(self.hypothetical)),
            ("id", Json::str(&self.id)),
            ("polarity", Json::str(self.polarity.as_str())),
            (
                "premise_tainted",
                self.premise_tainted
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
            ("provenance", Json::str(&self.provenance)),
            (
                "quote",
                self.quote.as_deref().map(Json::str).unwrap_or(Json::Null),
            ),
            (
                "source_date",
                self.source_date
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
            (
                "source_ids",
                Json::Array(self.source_ids.iter().map(Json::str).collect()),
            ),
            ("status", Json::str(self.status.as_str())),
            ("value", self.value.to_json()),
            (
                "verified_date",
                self.verified_date
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
        ];
        if let Some(ref nr) = self.needs_recheck {
            fields.push(("needs_recheck", nr.to_json()));
        }
        Json::obj(fields)
    }
}

#[derive(Clone, Debug)]
pub struct PendingGap {
    pub kind: GapKind,
    pub summary: String,
    pub rows_found: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct ResolutionResult {
    pub entity: String,
    pub attribute: String,
    pub verdict: Verdict,
    pub is_hypothetical: bool,
    pub values: Vec<Value>,
    pub cited: Vec<CitedAssertion>,
    pub disputed_sides: Vec<CitedAssertion>,
    pub hedged_rows: Vec<CitedAssertion>,
    pub overridden_rows: Vec<(CitedAssertion, String)>,
    pub superseded_rows: Vec<CitedAssertion>,
    pub proposed_seen: Vec<CitedAssertion>,
    pub no_reason: Option<NoReason>,
    pub list_complete: Option<String>,
    pub confidentiality: Confidentiality,
    pub warnings: Vec<Warning>,
    pub suggested_gaps: Vec<PendingGap>,
    pub resolution_trace: Vec<String>,
}

impl ResolutionResult {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("attribute", Json::str(&self.attribute)),
            (
                "cited",
                Json::Array(self.cited.iter().map(|c| c.to_json()).collect()),
            ),
            ("confidentiality", self.confidentiality.to_json()),
            (
                "disputed_sides",
                Json::Array(self.disputed_sides.iter().map(|c| c.to_json()).collect()),
            ),
            ("entity", Json::str(&self.entity)),
            (
                "hedged_rows",
                Json::Array(self.hedged_rows.iter().map(|c| c.to_json()).collect()),
            ),
            ("hypothetical", Json::Bool(self.is_hypothetical)),
            (
                "list_complete_witness",
                self.list_complete
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
            (
                "no_reason",
                self.no_reason
                    .as_ref()
                    .map(|r| r.to_json())
                    .unwrap_or(Json::Null),
            ),
            (
                "overridden_rows",
                Json::Array(
                    self.overridden_rows
                        .iter()
                        .map(|(c, rule)| {
                            Json::obj(vec![
                                ("assertion", c.to_json()),
                                ("precedence_rule", Json::str(rule)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "proposed_seen",
                Json::Array(self.proposed_seen.iter().map(|c| c.to_json()).collect()),
            ),
            (
                "resolution_trace",
                Json::Array(self.resolution_trace.iter().map(Json::str).collect()),
            ),
            (
                "superseded_rows",
                Json::Array(self.superseded_rows.iter().map(|c| c.to_json()).collect()),
            ),
            ("values", Json::Array(self.values.iter().map(|v| v.to_json()).collect())),
            ("verdict", Json::str(self.verdict.as_str())),
            (
                "warnings",
                Json::Array(self.warnings.iter().map(|w| w.to_json()).collect()),
            ),
        ])
    }

    /// Resolve every `source_id` cited in this proof witness back to its `SourceArtifact`
    /// metadata (canonical `SourceRef` such as `repo:path@commit`, `adr:id`, `run:id`, `eval:id`,
    /// plus cryptographic CAS `content_hash`).
    pub fn resolved_sources(&self, tree: &ProllyTree) -> Result<Vec<ResolvedSourceRef>, String> {
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for c in self
            .cited
            .iter()
            .chain(self.disputed_sides.iter())
            .chain(self.hedged_rows.iter())
            .chain(self.proposed_seen.iter())
        {
            for sid in &c.source_ids {
                seen.insert(sid.clone());
            }
        }
        let mut out = Vec::with_capacity(seen.len());
        for sid in seen {
            if let Some(src) = load_source(tree, &sid)? {
                let parsed = SourceRef::parse(&src.id).ok();
                let scheme = parsed
                    .as_ref()
                    .map(|r| r.scheme().to_string())
                    .unwrap_or_else(|| "legacy".to_string());
                out.push(ResolvedSourceRef {
                    id: src.id,
                    scheme,
                    canonical: parsed,
                    name: src.name,
                    url: src.url,
                    content_hash: src.content_hash,
                });
            }
        }
        Ok(out)
    }
}

/// Read-only helper to load assertions & metadata from a ProllyTree snapshot.
pub fn load_assertion(tree: &ProllyTree, id: &str) -> Result<Option<Assertion>, String> {
    let key = format!("a/{}", id);
    match tree.get(key.as_bytes())? {
        None => Ok(None),
        Some(bytes) => {
            let s = std::str::from_utf8(&bytes).map_err(|e| e.to_string())?;
            Ok(Some(Assertion::from_json(&Json::parse(s)?)?))
        }
    }
}

pub fn load_all_assertions(tree: &ProllyTree) -> Result<Vec<Assertion>, String> {
    let mut out = Vec::new();
    for (_, val) in tree.scan_prefix(b"a/")? {
        let s = std::str::from_utf8(&val).map_err(|e| e.to_string())?;
        out.push(Assertion::from_json(&Json::parse(s)?)?);
    }
    Ok(out)
}

pub fn load_assertions_for_ea(
    tree: &ProllyTree,
    entity: &str,
    attribute: &str,
) -> Result<Vec<Assertion>, String> {
    let prefix = format!("idx/ea/{}\0{}\0", entity, attribute);
    let mut out = Vec::new();
    for (k, _) in tree.scan_prefix(prefix.as_bytes())? {
        if let Some(id_bytes) = k.strip_prefix(prefix.as_bytes()) {
            let id = String::from_utf8_lossy(id_bytes);
            if let Some(a) = load_assertion(tree, &id)? {
                out.push(a);
            }
        }
    }
    Ok(out)
}

pub fn load_precedence_rules(tree: &ProllyTree) -> Result<Vec<PrecedenceRule>, String> {
    let mut out = Vec::new();
    for (_, val) in tree.scan_prefix(b"prec/")? {
        let s = std::str::from_utf8(&val).map_err(|e| e.to_string())?;
        out.push(PrecedenceRule::from_json(&Json::parse(s)?)?);
    }
    Ok(out)
}

pub fn load_completeness_witnesses(tree: &ProllyTree) -> Result<Vec<CompletenessWitness>, String> {
    let mut out = Vec::new();
    for (_, val) in tree.scan_prefix(b"comp/")? {
        let s = std::str::from_utf8(&val).map_err(|e| e.to_string())?;
        out.push(CompletenessWitness::from_json(&Json::parse(s)?)?);
    }
    Ok(out)
}

pub fn load_key_specs(tree: &ProllyTree) -> Result<HashMap<String, KeySpec>, String> {
    let mut out = HashMap::new();
    for (_, val) in tree.scan_prefix(b"keyspec/")? {
        let s = std::str::from_utf8(&val).map_err(|e| e.to_string())?;
        let ks = KeySpec::from_json(&Json::parse(s)?)?;
        out.insert(ks.name.clone(), ks);
    }
    Ok(out)
}

pub fn symmetric_conflicts_for(tree: &ProllyTree, id: &str) -> Result<BTreeSet<String>, String> {
    let prefix = format!("idx/conf/{}\0", id);
    let mut set = BTreeSet::new();
    for (k, _) in tree.scan_prefix(prefix.as_bytes())? {
        if let Some(other) = k.strip_prefix(prefix.as_bytes()) {
            set.insert(String::from_utf8_lossy(other).to_string());
        }
    }
    Ok(set)
}

pub fn forward_replacements_for(tree: &ProllyTree, id: &str) -> Result<Vec<String>, String> {
    let prefix = format!("idx/repl_by/{}\0", id);
    let mut out = Vec::new();
    for (k, _) in tree.scan_prefix(prefix.as_bytes())? {
        if let Some(other) = k.strip_prefix(prefix.as_bytes()) {
            out.push(String::from_utf8_lossy(other).to_string());
        }
    }
    Ok(out)
}

/// Resolve either a value lookup (`expected == None`) or a boolean question
/// `ASK entity.attribute == expected` (`expected == Some(val)`).
pub fn resolve(
    tree: &ProllyTree,
    entity: &str,
    attribute: &str,
    expected: Option<&Value>,
    scope_props: &BTreeMap<String, Value>,
    ctx: &QueryContext,
) -> Result<ResolutionResult, String> {
    let mut trace = Vec::new();
    let mut warnings = Vec::new();
    let mut suggested_gaps = Vec::new();
    let mut conf_join = Confidentiality::public();

    let raw_candidates = load_assertions_for_ea(tree, entity, attribute)?;
    let key_specs = load_key_specs(tree)?;
    let prec_rules = load_precedence_rules(tree)?;
    let comp_witnesses = load_completeness_witnesses(tree)?;
    let cf_set: HashSet<&str> = ctx
        .counterfactual_proposals
        .iter()
        .map(|s| s.as_str())
        .collect();

    // Stage 0: Confidentiality clearance gate
    let mut visible = Vec::new();
    let mut redacted = 0usize;
    for a in raw_candidates {
        if ctx.clearance.can_read(&a.confidentiality) {
            visible.push(a);
        } else {
            redacted += 1;
        }
    }
    if redacted > 0 && ctx.clearance.report_redaction_count {
        warnings.push(Warning::RedactedRows { count: redacted });
    }
    trace.push(format!(
        "stage0: loaded {} visible assertions for {}.{}",
        visible.len(),
        entity,
        attribute
    ));

    // Stage 1: Lifecycle, Replacement DAG traversal (cycle guard + valid-time splicing), Grounding, Time
    let mut active_unhedged: Vec<(Assertion, bool)> = Vec::new();
    let mut active_hedged: Vec<(Assertion, bool)> = Vec::new();
    let mut superseded_rows: Vec<CitedAssertion> = Vec::new();
    let mut proposed_seen: Vec<CitedAssertion> = Vec::new();
    let mut any_hypothetical = false;
    let mut cycle_detected: Option<Vec<String>> = None;
    let mut seen_active_ids: HashSet<String> = HashSet::new();

    for a in &visible {
        match a.status {
            Status::Rejected => continue,
            Status::Proposed => {
                if cf_set.contains(a.id.as_str()) {
                    any_hypothetical = true;
                    trace.push(format!("stage1: promoting counterfactual proposal {}", a.id));
                    consider_active(
                        a,
                        true,
                        ctx,
                        &key_specs,
                        &mut active_unhedged,
                        &mut active_hedged,
                        &mut seen_active_ids,
                        &mut conf_join,
                        &mut warnings,
                        &mut suggested_gaps,
                    );
                } else {
                    proposed_seen.push(CitedAssertion::from_assertion(
                        a,
                        ctx.include_evidence,
                        false,
                    ));
                }
            }
            Status::Replaced => {
                // Follow replacement chain iteratively with cycle guard & valid-time splicing!
                match follow_replacement_chain(tree, a, &ctx.as_of_date) {
                    Ok(ReplacementOutcome::GovernsBeforeStart) => {
                        trace.push(format!(
                            "stage1: replaced row {} still governs at valid-time {} (before successor start)",
                            a.id, ctx.as_of_date
                        ));
                        consider_active(
                            a,
                            false,
                            ctx,
                            &key_specs,
                            &mut active_unhedged,
                            &mut active_hedged,
                            &mut seen_active_ids,
                            &mut conf_join,
                            &mut warnings,
                            &mut suggested_gaps,
                        );
                    }
                    Ok(ReplacementOutcome::SupersededBy(targets)) => {
                        superseded_rows.push(CitedAssertion::from_assertion(
                            a,
                            ctx.include_evidence,
                            false,
                        ));
                        for t in targets {
                            if ctx.clearance.can_read(&t.confidentiality)
                                && t.status == Status::InEffect
                            {
                                consider_active(
                                    &t,
                                    false,
                                    ctx,
                                    &key_specs,
                                    &mut active_unhedged,
                                    &mut active_hedged,
                                    &mut seen_active_ids,
                                    &mut conf_join,
                                    &mut warnings,
                                    &mut suggested_gaps,
                                );
                            }
                        }
                    }
                    Ok(ReplacementOutcome::Cycle(chain)) => {
                        warnings.push(Warning::ReplacementCycle {
                            rows: chain.clone(),
                        });
                        cycle_detected = Some(chain);
                    }
                    Err(e) => return Err(e),
                }
            }
            Status::InEffect => {
                consider_active(
                    a,
                    false,
                    ctx,
                    &key_specs,
                    &mut active_unhedged,
                    &mut active_hedged,
                    &mut seen_active_ids,
                    &mut conf_join,
                    &mut warnings,
                    &mut suggested_gaps,
                );
            }
        }
    }

    if let Some(cycle) = cycle_detected {
        trace.push(format!("stage1: replacement cycle {:?} -> DISPUTED", cycle));
        suggested_gaps.push(PendingGap {
            kind: GapKind::Conflict,
            summary: format!("Replacement link cycle on {}.{}", entity, attribute),
            rows_found: cycle,
        });
        return Ok(ResolutionResult {
            entity: entity.to_string(),
            attribute: attribute.to_string(),
            verdict: Verdict::Disputed,
            is_hypothetical: any_hypothetical,
            values: Vec::new(),
            cited: Vec::new(),
            disputed_sides: superseded_rows.clone(),
            hedged_rows: Vec::new(),
            overridden_rows: Vec::new(),
            superseded_rows,
            proposed_seen,
            no_reason: None,
            list_complete: None,
            confidentiality: conf_join,
            warnings,
            suggested_gaps,
            resolution_trace: trace,
        });
    }

    // Check scoped completeness witness for list completeness / closed-world NO.
    let mut merged_scope = scope_props.clone();
    for (a, _) in &active_unhedged {
        for (k, v) in &a.properties {
            merged_scope.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }
    let covering_witness = comp_witnesses
        .iter()
        .find(|w| w.covers(Some(entity), Some(attribute), &merged_scope));
    let list_complete = covering_witness.map(|w| w.id.clone());

    // Build symmetric conflict adjacency + functional key collision pairs among active_unhedged.
    let mut clash_pairs: Vec<(usize, usize, String)> = Vec::new();
    for i in 0..active_unhedged.len() {
        let ai = &active_unhedged[i].0;
        let sym_i = symmetric_conflicts_for(tree, &ai.id)?;
        for j in (i + 1)..active_unhedged.len() {
            let aj = &active_unhedged[j].0;
            let explicit_conflict = sym_i.contains(&aj.id)
                || ai.conflicts_with.contains(&aj.id)
                || aj.conflicts_with.contains(&ai.id);
            let polarity_clash = ai.value.equals_loose(&aj.value) && ai.polarity != aj.polarity;
            let key_collision = same_functional_key(ai, aj, &key_specs)
                && (!ai.value.equals_loose(&aj.value) || ai.polarity != aj.polarity);
            if explicit_conflict {
                clash_pairs.push((i, j, "explicit_conflict_link".to_string()));
            } else if polarity_clash || key_collision {
                let cclass = crate::model::classify_conflict(ai, aj);
                if cclass == crate::model::ConflictClass::Contradiction {
                    let kind = if polarity_clash {
                        "polarity_contradiction"
                    } else {
                        "functional_key_collision"
                    };
                    clash_pairs.push((i, j, kind.to_string()));
                } else {
                    trace.push(format!(
                        "stage2: non-contradictory {} between {} and {} (no false dispute)",
                        cclass.as_str(),
                        ai.id,
                        aj.id
                    ));
                }
            }
        }
    }

    // Stage 2: Explicit Scoped Non-Transitive Precedence
    let applicable_prec: Vec<&PrecedenceRule> = prec_rules
        .iter()
        .filter(|r| r.applies_to(entity, attribute))
        .collect();
    let mut overridden_indices: HashMap<usize, String> = HashMap::new();
    let mut unresolved_dispute_indices: BTreeSet<usize> = BTreeSet::new();

    for (i, j, reason) in &clash_pairs {
        let ai = &active_unhedged[*i].0;
        let aj = &active_unhedged[*j].0;
        if let Some((loser_idx, rule_id)) = find_direct_precedence(*i, ai, *j, aj, &applicable_prec)
        {
            trace.push(format!(
                "stage2: precedence rule {} resolved {} clash ({} vs {})",
                rule_id, reason, ai.id, aj.id
            ));
            overridden_indices.insert(loser_idx, rule_id);
        } else {
            trace.push(format!(
                "stage3: unresolved dispute ({}) between {} and {}",
                reason, ai.id, aj.id
            ));
            unresolved_dispute_indices.insert(*i);
            unresolved_dispute_indices.insert(*j);
        }
    }

    let mut overridden_rows = Vec::new();
    for (&idx, rule_id) in &overridden_indices {
        let (ref a, hyp) = active_unhedged[idx];
        overridden_rows.push((
            CitedAssertion::from_assertion(a, ctx.include_evidence, hyp),
            rule_id.clone(),
        ));
    }

    // Remove overridden rows from unresolved disputes if another rule settled them cleanly.
    let active_disputed: Vec<usize> = unresolved_dispute_indices
        .into_iter()
        .filter(|idx| !overridden_indices.contains_key(idx))
        .collect();

    let hedged_cited: Vec<CitedAssertion> = active_hedged
        .iter()
        .map(|(a, hyp)| CitedAssertion::from_assertion(a, ctx.include_evidence, *hyp))
        .collect();

    // Stage 3: Dispute Verdict
    if !active_disputed.is_empty() {
        let disputed_sides: Vec<CitedAssertion> = active_disputed
            .iter()
            .map(|&idx| {
                let (ref a, hyp) = active_unhedged[idx];
                CitedAssertion::from_assertion(a, ctx.include_evidence, hyp)
            })
            .collect();
        let ids: Vec<String> = disputed_sides.iter().map(|c| c.id.clone()).collect();
        suggested_gaps.push(PendingGap {
            kind: GapKind::Conflict,
            summary: format!("Unresolved dispute on {}.{}", entity, attribute),
            rows_found: ids,
        });
        return Ok(ResolutionResult {
            entity: entity.to_string(),
            attribute: attribute.to_string(),
            verdict: if any_hypothetical {
                Verdict::Hypothetical
            } else {
                Verdict::Disputed
            },
            is_hypothetical: any_hypothetical,
            values: Vec::new(),
            cited: disputed_sides.clone(),
            disputed_sides,
            hedged_rows: hedged_cited,
            overridden_rows,
            superseded_rows,
            proposed_seen,
            no_reason: None,
            list_complete,
            confidentiality: conf_join,
            warnings,
            suggested_gaps,
            resolution_trace: trace,
        });
    }

    // Surviving clean, unhedged, non-overridden active rows
    let surviving: Vec<&(Assertion, bool)> = active_unhedged
        .iter()
        .enumerate()
        .filter(|(idx, _)| !overridden_indices.contains_key(idx))
        .map(|(_, pair)| pair)
        .collect();

    // Detect unlinked duplicates among surviving rows (same value & polarity -> cite both + emit Duplicate gap)
    let mut by_prop: HashMap<String, Vec<String>> = HashMap::new();
    for (a, _) in &surviving {
        by_prop
            .entry(a.proposition_tuple_key())
            .or_default()
            .push(a.id.clone());
    }
    for ids in by_prop.values() {
        if ids.len() > 1 {
            warnings.push(Warning::DuplicateUnlinked { rows: ids.clone() });
            suggested_gaps.push(PendingGap {
                kind: GapKind::Duplicate,
                summary: format!("Unlinked duplicate assertions on {}.{}", entity, attribute),
                rows_found: ids.clone(),
            });
        }
    }

    // If no unhedged surviving rows exist: check hedges, then completeness, else NOT_STATED.
    if surviving.is_empty() {
        if !hedged_cited.is_empty() {
            trace.push("stage4: only hedged rows match -> HEDGED".to_string());
            return Ok(ResolutionResult {
                entity: entity.to_string(),
                attribute: attribute.to_string(),
                verdict: if any_hypothetical {
                    Verdict::Hypothetical
                } else {
                    Verdict::Hedged
                },
                is_hypothetical: any_hypothetical,
                values: Vec::new(),
                cited: hedged_cited.clone(),
                disputed_sides: Vec::new(),
                hedged_rows: hedged_cited,
                overridden_rows,
                superseded_rows,
                proposed_seen,
                no_reason: None,
                list_complete,
                confidentiality: conf_join,
                warnings,
                suggested_gaps,
                resolution_trace: trace,
            });
        }
        // Check Stage 5: Scoped Completeness Witness on an ASK query!
        if expected.is_some() {
            if let Some(w) = covering_witness {
                trace.push(format!(
                    "stage5: completeness witness {} closes scope -> NO",
                    w.id
                ));
                return Ok(ResolutionResult {
                    entity: entity.to_string(),
                    attribute: attribute.to_string(),
                    verdict: if any_hypothetical {
                        Verdict::Hypothetical
                    } else {
                        Verdict::No
                    },
                    is_hypothetical: any_hypothetical,
                    values: Vec::new(),
                    cited: Vec::new(),
                    disputed_sides: Vec::new(),
                    hedged_rows: Vec::new(),
                    overridden_rows,
                    superseded_rows,
                    proposed_seen,
                    no_reason: Some(NoReason::CompletenessWitness {
                        witness_id: w.id.clone(),
                        scope: w.scope_display(),
                    }),
                    list_complete,
                    confidentiality: conf_join,
                    warnings,
                    suggested_gaps,
                    resolution_trace: trace,
                });
            }
        }
        trace.push("stage5: no active assertion and no closing witness -> NOT_STATED".to_string());
        suggested_gaps.push(PendingGap {
            kind: GapKind::Miss,
            summary: format!("No in-effect assertion for {}.{}", entity, attribute),
            rows_found: Vec::new(),
        });
        return Ok(ResolutionResult {
            entity: entity.to_string(),
            attribute: attribute.to_string(),
            verdict: Verdict::NotStated,
            is_hypothetical: any_hypothetical,
            values: Vec::new(),
            cited: Vec::new(),
            disputed_sides: Vec::new(),
            hedged_rows: Vec::new(),
            overridden_rows,
            superseded_rows,
            proposed_seen,
            no_reason: None,
            list_complete,
            confidentiality: conf_join,
            warnings,
            suggested_gaps,
            resolution_trace: trace,
        });
    }

    // Stage 4 & 5: Evaluate against `expected` (ASK) or return all surviving values (GET)
    let cited_all: Vec<CitedAssertion> = surviving
        .iter()
        .map(|(a, hyp)| CitedAssertion::from_assertion(a, ctx.include_evidence, *hyp))
        .collect();

    if let Some(target) = expected {
        // 4a. Positive match?
        let pos_matches: Vec<&(Assertion, bool)> = surviving
            .iter()
            .copied()
            .filter(|(a, _)| a.polarity == Polarity::Positive && a.value.equals_loose(target))
            .collect();
        if !pos_matches.is_empty() {
            let all_recheck_or_tainted = pos_matches
                .iter()
                .all(|(a, _)| a.needs_recheck.is_some() || a.premise_tainted.is_some());
            let verdict = if any_hypothetical {
                Verdict::Hypothetical
            } else if all_recheck_or_tainted {
                Verdict::NeedsRecheck
            } else {
                Verdict::Yes
            };
            trace.push(format!(
                "stage4: positive match ({} rows) -> {}",
                pos_matches.len(),
                verdict.as_str()
            ));
            let cited: Vec<CitedAssertion> = pos_matches
                .iter()
                .map(|(a, hyp)| CitedAssertion::from_assertion(a, ctx.include_evidence, *hyp))
                .collect();
            return Ok(ResolutionResult {
                entity: entity.to_string(),
                attribute: attribute.to_string(),
                verdict,
                is_hypothetical: any_hypothetical,
                values: vec![target.clone()],
                cited,
                disputed_sides: Vec::new(),
                hedged_rows: hedged_cited,
                overridden_rows,
                superseded_rows,
                proposed_seen,
                no_reason: None,
                list_complete,
                confidentiality: conf_join,
                warnings,
                suggested_gaps,
                resolution_trace: trace,
            });
        }

        // 4b. Explicit stated negative?
        if let Some((neg_a, hyp)) = surviving
            .iter()
            .find(|(a, _)| a.polarity == Polarity::Negative && a.value.equals_loose(target))
        {
            trace.push(format!("stage4: stated negative {} -> NO", neg_a.id));
            return Ok(ResolutionResult {
                entity: entity.to_string(),
                attribute: attribute.to_string(),
                verdict: if any_hypothetical {
                    Verdict::Hypothetical
                } else {
                    Verdict::No
                },
                is_hypothetical: any_hypothetical,
                values: Vec::new(),
                cited: vec![CitedAssertion::from_assertion(
                    neg_a,
                    ctx.include_evidence,
                    *hyp,
                )],
                disputed_sides: Vec::new(),
                hedged_rows: hedged_cited,
                overridden_rows,
                superseded_rows,
                proposed_seen,
                no_reason: Some(NoReason::StatedNegative(neg_a.id.clone())),
                list_complete,
                confidentiality: conf_join,
                warnings,
                suggested_gaps,
                resolution_trace: trace,
            });
        }

        // 4c. Functional Key exclusion: single active positive claim under a valid KeySpec forces every other value to NO!
        let positive_rows: Vec<&(Assertion, bool)> = surviving
            .iter()
            .copied()
            .filter(|(a, _)| a.polarity == Polarity::Positive)
            .collect();
        if let Some((first_pos, _)) = positive_rows.first() {
            if let Some(ref ks_name) = first_pos.key_spec {
                if let Some(ks) = key_specs.get(ks_name) {
                    if ks.compute_tuple(first_pos).is_some() {
                        // All positive rows agree on one value (otherwise Stage 3 already caught Dispute)
                        trace.push(format!(
                            "stage4: functional key '{}' with witness {} excludes {} -> NO",
                            ks.name, first_pos.id, target
                        ));
                        return Ok(ResolutionResult {
                            entity: entity.to_string(),
                            attribute: attribute.to_string(),
                            verdict: if any_hypothetical {
                                Verdict::Hypothetical
                            } else {
                                Verdict::No
                            },
                            is_hypothetical: any_hypothetical,
                            values: vec![first_pos.value.clone()],
                            cited: cited_all,
                            disputed_sides: Vec::new(),
                            hedged_rows: hedged_cited,
                            overridden_rows,
                            superseded_rows,
                            proposed_seen,
                            no_reason: Some(NoReason::FunctionalKey {
                                key_name: ks.name.clone(),
                                witness_row: first_pos.id.clone(),
                            }),
                            list_complete,
                            confidentiality: conf_join,
                            warnings,
                            suggested_gaps,
                            resolution_trace: trace,
                        });
                    }
                }
            }
        }

        // 5. Scoped completeness witness closes the list -> unlisted value is NO!
        if let Some(w) = covering_witness {
            trace.push(format!(
                "stage5: completeness witness {} excludes unlisted {} -> NO",
                w.id, target
            ));
            return Ok(ResolutionResult {
                entity: entity.to_string(),
                attribute: attribute.to_string(),
                verdict: if any_hypothetical {
                    Verdict::Hypothetical
                } else {
                    Verdict::No
                },
                is_hypothetical: any_hypothetical,
                values: positive_rows.iter().map(|(a, _)| a.value.clone()).collect(),
                cited: cited_all,
                disputed_sides: Vec::new(),
                hedged_rows: hedged_cited,
                overridden_rows,
                superseded_rows,
                proposed_seen,
                no_reason: Some(NoReason::CompletenessWitness {
                    witness_id: w.id.clone(),
                    scope: w.scope_display(),
                }),
                list_complete,
                confidentiality: conf_join,
                warnings,
                suggested_gaps,
                resolution_trace: trace,
            });
        }

        // Open world: other values exist without a functional key or completeness witness -> NOT_STATED!
        trace.push(
            "stage5: no functional key or completeness witness covers target -> NOT_STATED"
                .to_string(),
        );
        suggested_gaps.push(PendingGap {
            kind: GapKind::Miss,
            summary: format!(
                "Open-world miss: {}.{} == {} not proven yes or no",
                entity, attribute, target
            ),
            rows_found: cited_all.iter().map(|c| c.id.clone()).collect(),
        });
        return Ok(ResolutionResult {
            entity: entity.to_string(),
            attribute: attribute.to_string(),
            verdict: Verdict::NotStated,
            is_hypothetical: any_hypothetical,
            values: positive_rows.iter().map(|(a, _)| a.value.clone()).collect(),
            cited: cited_all,
            disputed_sides: Vec::new(),
            hedged_rows: hedged_cited,
            overridden_rows,
            superseded_rows,
            proposed_seen,
            no_reason: None,
            list_complete,
            confidentiality: conf_join,
            warnings,
            suggested_gaps,
            resolution_trace: trace,
        });
    }

    // GET query (expected == None): return all surviving positive values (or explicit negative info).
    let mut values = Vec::new();
    let mut positive_surviving = Vec::new();
    for (a, _) in &surviving {
        if a.polarity == Polarity::Positive {
            positive_surviving.push(a);
            if !values.iter().any(|v: &Value| v.equals_loose(&a.value)) {
                values.push(a.value.clone());
            }
        }
    }
    let all_pos_recheck_or_tainted = !positive_surviving.is_empty()
        && positive_surviving
            .iter()
            .all(|a| a.needs_recheck.is_some() || a.premise_tainted.is_some());
    let verdict = if any_hypothetical {
        Verdict::Hypothetical
    } else if !values.is_empty() {
        if all_pos_recheck_or_tainted {
            Verdict::NeedsRecheck
        } else {
            Verdict::Yes
        }
    } else {
        // Only explicit negative rows exist for GET
        Verdict::No
    };
    let no_reason = if verdict == Verdict::No {
        surviving
            .first()
            .map(|(a, _)| NoReason::StatedNegative(a.id.clone()))
    } else {
        None
    };

    Ok(ResolutionResult {
        entity: entity.to_string(),
        attribute: attribute.to_string(),
        verdict,
        is_hypothetical: any_hypothetical,
        values,
        cited: cited_all,
        disputed_sides: Vec::new(),
        hedged_rows: hedged_cited,
        overridden_rows,
        superseded_rows,
        proposed_seen,
        no_reason,
        list_complete,
        confidentiality: conf_join,
        warnings,
        suggested_gaps,
        resolution_trace: trace,
    })
}

#[allow(clippy::too_many_arguments)]
fn consider_active(
    a: &Assertion,
    hypothetical: bool,
    ctx: &QueryContext,
    key_specs: &HashMap<String, KeySpec>,
    active_unhedged: &mut Vec<(Assertion, bool)>,
    active_hedged: &mut Vec<(Assertion, bool)>,
    seen_ids: &mut HashSet<String>,
    conf_join: &mut Confidentiality,
    warnings: &mut Vec<Warning>,
    suggested_gaps: &mut Vec<PendingGap>,
) {
    if !seen_ids.insert(a.id.clone()) {
        return;
    }
    // Valid-time check: outside stated period is NOT active (not NO!).
    if !a.clocks.valid_window.contains(&ctx.as_of_date) {
        return;
    }
    // Evidence grounding check: marked page-body with no blockquote -> NOT_STATED!
    if matches!(a.grounding, EvidenceGrounding::MarkedMissingQuote) {
        return;
    }
    // Source-link rule: non-axiomatic rows without any linked source OR causal parent do not count as stated.
    if !matches!(a.grounding, EvidenceGrounding::Axiomatic { .. })
        && a.source_ids.is_empty()
        && a.derived_from.is_empty()
    {
        return;
    }

    *conf_join = conf_join.join(&a.confidentiality);

    // Projection safety: table-only read flags UNVERIFIED_PROJECTION on evidence-backed rows.
    if !ctx.include_evidence && !matches!(a.grounding, EvidenceGrounding::Axiomatic { .. }) {
        warnings.push(Warning::UnverifiedProjection {
            row_id: a.id.clone(),
        });
    }
    match &a.grounding {
        EvidenceGrounding::NoQuoteYet => {
            warnings.push(Warning::NoQuoteOnRow {
                row_id: a.id.clone(),
            });
        }
        EvidenceGrounding::PartialQuote { unbacked, .. } => {
            warnings.push(Warning::PartialBacking {
                row_id: a.id.clone(),
                unbacked: unbacked.clone(),
            });
        }
        _ => {}
    }

    if a.hedged.is_unattested() && !matches!(a.grounding, EvidenceGrounding::Axiomatic { .. }) {
        warnings.push(Warning::UnreviewedHedge {
            row_id: a.id.clone(),
        });
    }

    // Causal Truth Maintenance warning if upstream premise was invalidated/disputed!
    if let Some(ref cause) = a.premise_tainted {
        warnings.push(Warning::StalePremise {
            row_id: a.id.clone(),
            root_cause: cause.clone(),
        });
    }

    // Governing clause changed on superseded source (quote still present, qualifier flipped)!
    if let Some(ref nr) = a.needs_recheck {
        warnings.push(Warning::NeedsRecheck {
            row_id: a.id.clone(),
            old_clause: nr.old_clause.clone(),
            new_clause: nr.new_clause.clone(),
            minimal_diff: nr.minimal_diff.clone(),
            reason: nr.reason.clone(),
        });
        suggested_gaps.push(PendingGap {
            kind: GapKind::Stale,
            summary: format!("Row {} needs recheck ({})", a.id, nr.minimal_diff),
            rows_found: vec![a.id.clone()],
        });
    }

    // Freshness check: computed recheck_due = verified_date + recheck_days (never hand-written!)
    if let Some(ref vdate) = a.clocks.verified_date {
        let period = a
            .key_spec
            .as_ref()
            .and_then(|k| key_specs.get(k))
            .and_then(|ks| ks.recheck_days)
            .unwrap_or(match a.kind.as_str() {
                "product_fact" | "release_note" => 30,
                _ => 90,
            });
        if let Some(due) = add_days_ymd(vdate, period) {
            if ctx.today > due {
                warnings.push(Warning::StaleRecheck {
                    row_id: a.id.clone(),
                    due: due.clone(),
                });
                suggested_gaps.push(PendingGap {
                    kind: GapKind::Stale,
                    summary: format!("Row {} past re-check due {}", a.id, due),
                    rows_found: vec![a.id.clone()],
                });
            }
        }
    }

    // Version-age staleness check
    if let (Some(cur_v), Some(max_age), Some(ref fv)) = (
        ctx.current_version,
        ctx.max_version_age,
        &a.feature_version,
    ) {
        if let Some(row_v) = parse_minor_version(fv) {
            if cur_v > row_v && (cur_v - row_v) > max_age {
                warnings.push(Warning::VersionAged {
                    row_id: a.id.clone(),
                    version: fv.clone(),
                });
                suggested_gaps.push(PendingGap {
                    kind: GapKind::Stale,
                    summary: format!("Row {} version {} exceeds age limit", a.id, fv),
                    rows_found: vec![a.id.clone()],
                });
            }
        }
    }

    if a.hedged.is_true() {
        active_hedged.push((a.clone(), hypothetical));
    } else {
        active_unhedged.push((a.clone(), hypothetical));
    }
}

enum ReplacementOutcome {
    GovernsBeforeStart,
    SupersededBy(Vec<Assertion>),
    Cycle(Vec<String>),
}

/// Follow replacement links iteratively with cycle detection and valid-time splicing.
fn follow_replacement_chain(
    tree: &ProllyTree,
    start_row: &Assertion,
    as_of_date: &str,
) -> Result<ReplacementOutcome, String> {
    let mut direct_next = forward_replacements_for(tree, &start_row.id)?;
    for r in &start_row.replaced_by {
        if !direct_next.contains(r) {
            direct_next.push(r.clone());
        }
    }
    if direct_next.is_empty() {
        return Ok(ReplacementOutcome::SupersededBy(Vec::new()));
    }

    // Valid-time splicing: if ALL immediate successors state a `valid_window.start` strictly
    // after `as_of_date`, then `start_row` still governs prior to that start date!
    let mut all_start_after = true;
    for next_id in &direct_next {
        if let Some(next_a) = load_assertion(tree, next_id)? {
            match next_a.clocks.valid_window.start {
                Some(ref s) if as_of_date < s.as_str() => {}
                _ => {
                    all_start_after = false;
                    break;
                }
            }
        } else {
            all_start_after = false;
            break;
        }
    }
    if all_start_after {
        return Ok(ReplacementOutcome::GovernsBeforeStart);
    }

    // Iterative DFS with path cycle detection
    let mut terminals = Vec::new();
    let mut stack: Vec<(String, Vec<String>)> = direct_next
        .into_iter()
        .map(|id| (id, vec![start_row.id.clone()]))
        .collect();

    while let Some((cur_id, mut path)) = stack.pop() {
        if path.contains(&cur_id) {
            path.push(cur_id);
            return Ok(ReplacementOutcome::Cycle(path));
        }
        path.push(cur_id.clone());
        let Some(cur_a) = load_assertion(tree, &cur_id)? else {
            continue;
        };
        if cur_a.status == Status::Replaced {
            let mut nexts = forward_replacements_for(tree, &cur_a.id)?;
            for r in &cur_a.replaced_by {
                if !nexts.contains(r) {
                    nexts.push(r.clone());
                }
            }
            for nid in nexts {
                stack.push((nid, path.clone()));
            }
        } else if cur_a.status == Status::InEffect {
            terminals.push(cur_a);
        }
    }
    Ok(ReplacementOutcome::SupersededBy(terminals))
}

fn same_functional_key(a: &Assertion, b: &Assertion, specs: &HashMap<String, KeySpec>) -> bool {
    let (Some(ka), Some(kb)) = (&a.key_spec, &b.key_spec) else {
        return false;
    };
    if ka != kb {
        return false;
    }
    let Some(spec) = specs.get(ka) else {
        return false;
    };
    match (spec.compute_tuple(a), spec.compute_tuple(b)) {
        (Some(ta), Some(tb)) => ta == tb,
        _ => false,
    }
}

/// Non-transitive direct precedence lookup: a rule settles a pair ONLY when it directly names
/// winner_source vs loser_source (NEVER chains A > B and B > C into A > C).
fn find_direct_precedence(
    idx_a: usize,
    a: &Assertion,
    idx_b: usize,
    b: &Assertion,
    rules: &[&PrecedenceRule],
) -> Option<(usize, String)> {
    for rule in rules {
        let a_has_win = a.source_ids.contains(&rule.winner_source_id);
        let b_has_lose = b.source_ids.contains(&rule.loser_source_id);
        if a_has_win && b_has_lose && !b.source_ids.contains(&rule.winner_source_id) {
            return Some((idx_b, rule.id.clone()));
        }
        let b_has_win = b.source_ids.contains(&rule.winner_source_id);
        let a_has_lose = a.source_ids.contains(&rule.loser_source_id);
        if b_has_win && a_has_lose && !a.source_ids.contains(&rule.winner_source_id) {
            return Some((idx_a, rule.id.clone()));
        }
    }
    None
}

fn parse_minor_version(v: &str) -> Option<u32> {
    let cleaned = v.trim().trim_start_matches('v');
    let parts: Vec<&str> = cleaned.split('.').collect();
    if parts.len() >= 2 {
        parts[1].parse::<u32>().ok()
    } else {
        cleaned.parse::<u32>().ok()
    }
}
