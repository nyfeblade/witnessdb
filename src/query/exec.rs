//! WQL Executor producing both human-readable output and canonical proof-carrying JSON envelopes.

use std::collections::BTreeMap;

use crate::engine::{ProposalInput, QueryContext, WitnessDB};
use crate::json::Json;
use crate::model::{
    CommitLane, CompletenessWitness, Confidentiality, EvidenceGrounding, KeySpec, Label,
    PrecedenceRule, Provenance, Role, Status, TriState, ValidWindow,
};
use crate::query::ast::Statement;
use crate::query::parser::parse_wql;
use crate::storage::DiffEntry;

#[derive(Clone, Debug)]
pub struct QueryOutput {
    pub summary: String,
    pub json: Json,
}

pub fn execute_wql(db: &mut WitnessDB, input: &str) -> Result<QueryOutput, String> {
    execute_wql_with_role(db, input, None)
}

/// Execute WQL with an optional server-pinned `Role` (used by `witness mcp --role ...`)
/// so untrusted agents cannot self-declare higher privileges via `ROLE Owner` in WQL text!
pub fn execute_wql_with_role(
    db: &mut WitnessDB,
    input: &str,
    pinned_role: Option<Role>,
) -> Result<QueryOutput, String> {
    let stmt = parse_wql(input)?;
    exec_stmt_with_role(db, stmt, pinned_role)
}

pub fn exec_stmt(db: &mut WitnessDB, stmt: Statement) -> Result<QueryOutput, String> {
    exec_stmt_with_role(db, stmt, None)
}

pub fn exec_stmt_with_role(
    db: &mut WitnessDB,
    stmt: Statement,
    pinned_role: Option<Role>,
) -> Result<QueryOutput, String> {
    match stmt {
        Statement::Ask {
            entity,
            attribute,
            expected,
            as_of,
            branch,
            proposals,
            include_evidence,
        } => {
            let mut ctx = QueryContext::default();
            if let Some(d) = as_of {
                ctx.as_of_date = d;
            }
            ctx.counterfactual_proposals = proposals;
            ctx.include_evidence = include_evidence;
            let res = db.ask(
                &entity,
                &attribute,
                &expected,
                &BTreeMap::new(),
                &ctx,
                branch.as_deref(),
            )?;
            let summary = format_resolution(&res);
            Ok(QueryOutput {
                summary,
                json: res.to_json(),
            })
        }
        Statement::Get {
            entity,
            attribute,
            as_of,
            branch,
            proposals,
            include_evidence,
        } => {
            let mut ctx = QueryContext::default();
            if let Some(d) = as_of {
                ctx.as_of_date = d;
            }
            ctx.counterfactual_proposals = proposals;
            ctx.include_evidence = include_evidence;
            let res = db.get(&entity, &attribute, &BTreeMap::new(), &ctx, branch.as_deref())?;
            let summary = format_resolution(&res);
            Ok(QueryOutput {
                summary,
                json: res.to_json(),
            })
        }
        Statement::Agg {
            op,
            attribute,
            where_eq,
            as_of,
            branch,
        } => {
            let mut ctx = QueryContext::default();
            if let Some(d) = as_of {
                ctx.as_of_date = d;
            }
            let agg = db.aggregate(
                op,
                &attribute,
                &where_eq,
                &BTreeMap::new(),
                &ctx,
                branch.as_deref(),
            )?;
            let summary = format!(
                "{}({}) => confirmed={:?} (n={}), disputed_interval=[{:?}, {:?}] ({} groups), hedged_delta={} (n={}), bound={:?}, conf=[{}]",
                agg.op.as_str(),
                agg.target_attr,
                agg.confirmed_value,
                agg.confirmed_count,
                agg.interval_min,
                agg.interval_max,
                agg.disputed_groups,
                agg.hedged_delta,
                agg.hedged_count,
                agg.bound,
                agg.confidentiality
            );
            Ok(QueryOutput {
                summary,
                json: agg.to_json(),
            })
        }
        Statement::Search {
            query,
            limit,
            branch,
        } => {
            let hits = db.search(&query, limit, &QueryContext::default(), branch.as_deref())?;
            let mut lines = vec![format!("SEARCH {:?} -> {} hit(s)", query, hits.len())];
            for h in &hits {
                lines.push(format!(
                    "  [{}] {} (bm25={:.2}): {}",
                    h.doc_kind, h.doc_id, h.score, h.snippet
                ));
            }
            Ok(QueryOutput {
                summary: lines.join("\n"),
                json: Json::Array(hits.iter().map(|h| h.to_json()).collect()),
            })
        }
        Statement::Crystallize {
            query,
            budget,
            stage,
        } => {
            let report = db.crystallize(&query, budget, stage, &QueryContext::default(), "wql")?;
            let summary = format!(
                "CRYSTALLIZE {:?} -> scanned={} cache_hits={} extracted={}",
                report.query,
                report.docs_scanned,
                report.cache_hits,
                report.hits.len()
            );
            Ok(QueryOutput {
                summary,
                json: report.to_json(),
            })
        }
        Statement::Trace { id } => {
            let t = db.trace(&id)?;
            let summary = format!(
                "TRACE {} | upstream={:?} | downstream={:?} | tainted={:?}",
                t.target_id, t.upstream_ancestors, t.downstream_dependents, t.premise_tainted
            );
            Ok(QueryOutput {
                summary,
                json: t.to_json(),
            })
        }
        Statement::EvalProcedure { proc_id, as_of } => {
            let mut ctx = QueryContext::default();
            if let Some(d) = as_of {
                ctx.as_of_date = d;
            }
            let trace = db.eval_procedure_by_id(&proc_id, &ctx)?;
            let summary = format!(
                "PROCEDURE {} -> {:?} ({} steps)",
                trace.procedure_id,
                trace.status,
                trace.steps_taken.len()
            );
            Ok(QueryOutput {
                summary,
                json: trace.to_json(),
            })
        }
        Statement::Source {
            name,
            url,
            source_type,
            source_date,
            label,
            body,
            role,
            author,
        } => {
            let conf = match label {
                Some(l) => Confidentiality::single(Label::parse(&l)?),
                None => Confidentiality::public(),
            };
            let eff_role = pinned_role.unwrap_or(role);
            let src = db
                .register_source(
                    &name,
                    &url,
                    source_type,
                    None,
                    source_date,
                    body.as_deref().map(|s| s.as_bytes()),
                    conf,
                    eff_role,
                    &author,
                )
                .map_err(|e| e.to_string())?;
            Ok(QueryOutput {
                summary: format!(
                    "SOURCE {} registered ({}, blob={})",
                    src.id,
                    src.name,
                    src.content_hash.short()
                ),
                json: src.to_json(),
            })
        }
        Statement::KeySpec {
            name,
            fields,
            merge_policy,
            min_provenance,
            recheck_days,
            requires_approval,
            role,
            author,
        } => {
            let ks = KeySpec {
                name: name.clone(),
                key_fields: fields,
                merge_policy,
                min_provenance,
                recheck_days,
                requires_owner_approval: requires_approval,
            };
            let eff_role = pinned_role.unwrap_or(role);
            db.register_key_spec(ks.clone(), eff_role, &author)
                .map_err(|e| e.to_string())?;
            Ok(QueryOutput {
                summary: format!(
                    "KEYSPEC {} registered (merge={}, min_prov={})",
                    name,
                    merge_policy.as_str(),
                    min_provenance.as_str()
                ),
                json: ks.to_json(),
            })
        }
        Statement::Assert {
            entity,
            attribute,
            value,
            polarity,
            lane,
            claim,
            source_ids,
            quote,
            key_spec,
            provenance,
            start_date,
            end_date,
            source_date,
            derived_from,
            label,
            role,
            author,
        } => {
            let conf = match label {
                Some(l) => Confidentiality::single(Label::parse(&l)?),
                None => Confidentiality::public(),
            };
            let grounding = match (&lane, quote) {
                (CommitLane::Lane0Axiomatic, None) => EvidenceGrounding::Axiomatic {
                    event_ref: format!("wql:{}", author),
                },
                (_, Some(q)) => EvidenceGrounding::FullQuote {
                    quote: q,
                    source_line: format!("Source: {:?}", source_ids),
                },
                _ => EvidenceGrounding::NoQuoteYet,
            };
            let prov = provenance.unwrap_or(match lane {
                CommitLane::Lane0Axiomatic => Provenance::Axiomatic,
                _ => Provenance::Recorded,
            });
            let claim_text = claim.unwrap_or_else(|| format!("{} {} is {}.", entity, attribute, value));
            let hedged = match lane {
                CommitLane::Lane0Axiomatic => TriState::AttestedFalse {
                    by: "system".to_string(),
                    at: "axiomatic".to_string(),
                },
                _ => TriState::Unattested,
            };
            let input = ProposalInput {
                entity,
                attribute,
                value,
                polarity,
                claim: claim_text,
                particulars: None,
                kind: if lane == CommitLane::Lane0Axiomatic {
                    "operational".to_string()
                } else {
                    "fact".to_string()
                },
                provenance: prov,
                grounding,
                source_ids,
                source_date,
                source_timestamp: None,
                feature_version: None,
                valid_window: ValidWindow {
                    start: start_date,
                    end: end_date,
                    condition: None,
                },
                properties: BTreeMap::new(),
                key_spec,
                derived_from,
                confidentiality: conf,
                lane,
                hedged,
                approval_id: None,
            };
            let eff_role = pinned_role.unwrap_or(role);
            let a = db
                .commit_assertion(input, eff_role, &author)
                .map_err(|e| e.to_string())?;
            Ok(QueryOutput {
                summary: format!(
                    "COMMITTED {} ({}.{} = {}, status={}, lane={})",
                    a.id,
                    a.entity,
                    a.attribute,
                    a.value,
                    a.status.as_str(),
                    a.lane.as_str()
                ),
                json: a.to_json(),
            })
        }
        Statement::Accept {
            id,
            hedged,
            approval_id,
            role,
            author,
        } => {
            let h = hedged.map(|b| {
                if b {
                    TriState::AttestedTrue {
                        by: author.clone(),
                        at: "review".to_string(),
                    }
                } else {
                    TriState::AttestedFalse {
                        by: author.clone(),
                        at: "review".to_string(),
                    }
                }
            });
            let eff_role = pinned_role.unwrap_or(role);
            let a = db
                .review_accept(&id, h, approval_id.as_deref(), eff_role, &author)
                .map_err(|e| e.to_string())?;
            Ok(QueryOutput {
                summary: format!("ACCEPTED {} -> status={}", a.id, a.status.as_str()),
                json: a.to_json(),
            })
        }
        Statement::Reject {
            id,
            reason,
            merged_into,
            role,
            author,
        } => {
            let eff_role = pinned_role.unwrap_or(role);
            let a = db
                .review_reject(&id, &reason, merged_into.as_deref(), eff_role, &author)
                .map_err(|e| e.to_string())?;
            Ok(QueryOutput {
                summary: format!("REJECTED {} ({})", a.id, reason),
                json: a.to_json(),
            })
        }
        Statement::Verify {
            id,
            date,
            role,
            author,
        } => {
            let eff_role = pinned_role.unwrap_or(role);
            let a = db
                .maintain_verify(&id, &date, eff_role, &author)
                .map_err(|e| e.to_string())?;
            Ok(QueryOutput {
                summary: format!("VERIFIED {} on {}", a.id, date),
                json: a.to_json(),
            })
        }
        Statement::Replace {
            old_id,
            new_id,
            role,
            author,
        } => {
            let eff_role = pinned_role.unwrap_or(role);
            let taint = db
                .maintain_replace(&old_id, &new_id, eff_role, &author)
                .map_err(|e| e.to_string())?;
            Ok(QueryOutput {
                summary: format!(
                    "REPLACED {} -> {} (tainted downstream: {:?})",
                    old_id, new_id, taint.tainted_downstream
                ),
                json: taint.to_json(),
            })
        }
        Statement::Conflict {
            id_a,
            id_b,
            role,
            author,
        } => {
            let eff_role = pinned_role.unwrap_or(role);
            let taints = db
                .maintain_conflict(&id_a, &id_b, eff_role, &author)
                .map_err(|e| e.to_string())?;
            Ok(QueryOutput {
                summary: format!("CONFLICT LINKED {} <-> {}", id_a, id_b),
                json: Json::Array(taints.iter().map(|t| t.to_json()).collect()),
            })
        }
        Statement::Precedence {
            winner_source,
            loser_source,
            scope_entity,
            scope_attr,
            whole_db,
            note,
            role,
            author,
        } => {
            let r = db
                .register_precedence(
                    PrecedenceRule {
                        id: String::new(),
                        winner_source_id: winner_source,
                        loser_source_id: loser_source,
                        scope_entity,
                        scope_attr,
                        whole_database: whole_db,
                        status: Status::InEffect,
                        hedged: TriState::AttestedFalse {
                            by: author.clone(),
                            at: "register".to_string(),
                        },
                        source_ids: Vec::new(),
                        rationale: note,
                    },
                    pinned_role.unwrap_or(role),
                    &author,
                )
                .map_err(|e| e.to_string())?;
            Ok(QueryOutput {
                summary: format!(
                    "PRECEDENCE {} ({} > {})",
                    r.id, r.winner_source_id, r.loser_source_id
                ),
                json: r.to_json(),
            })
        }
        Statement::Close {
            key_spec,
            scope_entity,
            scope_attr,
            note,
            role,
            author,
        } => {
            let w = db
                .register_completeness(
                    CompletenessWitness {
                        id: String::new(),
                        key_spec,
                        scope_entity,
                        scope_attr,
                        scope_props: BTreeMap::new(),
                        status: Status::InEffect,
                        hedged: TriState::AttestedFalse {
                            by: author.clone(),
                            at: "register".to_string(),
                        },
                        source_ids: Vec::new(),
                        note,
                    },
                    pinned_role.unwrap_or(role),
                    &author,
                )
                .map_err(|e| e.to_string())?;
            Ok(QueryOutput {
                summary: format!("COMPLETENESS WITNESS {} ({})", w.id, w.scope_display()),
                json: w.to_json(),
            })
        }
        Statement::Watch { entity, attribute } => {
            let w = db.add_watch(&entity, &attribute, "user")?;
            Ok(QueryOutput {
                summary: format!("WATCH {} active on {}.{}", w.id, w.entity, w.attribute),
                json: w.to_json(),
            })
        }
        Statement::BranchFork {
            new_branch,
            from_branch,
        } => {
            let h = db.fork_branch(from_branch.as_deref(), &new_branch)?;
            Ok(QueryOutput {
                summary: format!("FORKED branch '{}' at commit {} (O(1))", new_branch, h.short()),
                json: Json::obj(vec![
                    ("branch", Json::str(&new_branch)),
                    ("commit", Json::str(h.to_hex())),
                ]),
            })
        }
        Statement::BranchCheckout { branch } => {
            db.checkout(&branch)?;
            Ok(QueryOutput {
                summary: format!("CHECKED OUT branch '{}'", branch),
                json: Json::obj(vec![("branch", Json::str(&branch))]),
            })
        }
        Statement::Diff { base, head } => {
            let diff = db.diff_branches(&base, &head)?;
            let mut lines = vec![format!(
                "DIFF {}..{} -> {} changed key(s)",
                base,
                head,
                diff.len()
            )];
            let mut items = Vec::new();
            for d in &diff {
                match d {
                    DiffEntry::Added { key, .. } => {
                        let ks = String::from_utf8_lossy(key).to_string();
                        if ks.starts_with("a/") || ks.starts_with("src/") {
                            lines.push(format!("  + {}", ks));
                        }
                        items.push(Json::obj(vec![
                            ("key", Json::str(ks)),
                            ("op", Json::str("added")),
                        ]));
                    }
                    DiffEntry::Removed { key, .. } => {
                        let ks = String::from_utf8_lossy(key).to_string();
                        if ks.starts_with("a/") || ks.starts_with("src/") {
                            lines.push(format!("  - {}", ks));
                        }
                        items.push(Json::obj(vec![
                            ("key", Json::str(ks)),
                            ("op", Json::str("removed")),
                        ]));
                    }
                    DiffEntry::Modified { key, .. } => {
                        let ks = String::from_utf8_lossy(key).to_string();
                        if ks.starts_with("a/") || ks.starts_with("src/") {
                            lines.push(format!("  ~ {}", ks));
                        }
                        items.push(Json::obj(vec![
                            ("key", Json::str(ks)),
                            ("op", Json::str("modified")),
                        ]));
                    }
                }
            }
            Ok(QueryOutput {
                summary: lines.join("\n"),
                json: Json::Array(items),
            })
        }
        Statement::Merge { source, target } => {
            let eff_role = pinned_role.unwrap_or(Role::Owner);
            if !matches!(eff_role, Role::Reviewer | Role::Owner | Role::System) {
                return Err(format!(
                    "role violation: role '{}' cannot merge branches (requires Reviewer or Owner)",
                    eff_role.as_str()
                ));
            }
            let rep = db.merge_branch(&source, target.as_deref(), "user", eff_role)?;
            let summary = format!(
                "MERGED '{}' into '{}' -> commit {} (applied {} keys, {} conflict resolution(s))",
                rep.source_branch,
                rep.target_branch,
                rep.merge_commit.short(),
                rep.applied_keys,
                rep.conflicts.len()
            );
            Ok(QueryOutput {
                summary,
                json: rep.to_json(),
            })
        }
        Statement::Gaps => {
            let gaps = db.list_gaps()?;
            let mut lines = vec![format!("GAPS ({} recorded)", gaps.len())];
            for g in &gaps {
                lines.push(format!(
                    "  {} [{}] {} (rows: {:?})",
                    g.id,
                    g.kind.as_str(),
                    g.summary,
                    g.rows_found
                ));
            }
            Ok(QueryOutput {
                summary: lines.join("\n"),
                json: Json::Array(gaps.iter().map(|g| g.to_json()).collect()),
            })
        }
        Statement::Branches => {
            let branches = db.list_branches();
            let cur = db.current_branch().to_string();
            let mut lines = Vec::new();
            let mut arr = Vec::new();
            for (name, h) in branches {
                let mark = if name == cur { "*" } else { " " };
                lines.push(format!("{} {} ({})", mark, name, h.short()));
                arr.push(Json::obj(vec![
                    ("active", Json::Bool(name == cur)),
                    ("commit", Json::str(h.to_hex())),
                    ("name", Json::str(name)),
                ]));
            }
            Ok(QueryOutput {
                summary: lines.join("\n"),
                json: Json::Array(arr),
            })
        }
        Statement::Log { limit } => {
            let entries = db.log(None, limit)?;
            let mut lines = Vec::new();
            let mut arr = Vec::new();
            for (h, c) in entries {
                lines.push(format!(
                    "{} [{}] {} ({}): {}",
                    h.short(),
                    c.branch,
                    c.author,
                    c.role,
                    c.message
                ));
                arr.push(Json::obj(vec![
                    ("commit", Json::str(h.to_hex())),
                    ("message", Json::str(c.message)),
                    ("role", Json::str(c.role)),
                    ("tree_root", Json::str(c.tree_root.to_hex())),
                ]));
            }
            Ok(QueryOutput {
                summary: lines.join("\n"),
                json: Json::Array(arr),
            })
        }
        Statement::Status => {
            let branch = db.current_branch().to_string();
            let head = db.head_commit()?;
            let tree = db.current_tree()?;
            let assertions = db.list_assertions(None)?;
            let gaps = db.list_gaps()?;
            let stats = db.repo().cas().stats();
            let summary = format!(
                "WitnessDB | branch={} | commit={} | merkle_root={} | assertions={} | gaps={} | cas_objects={}",
                branch,
                head.short(),
                tree.root_hash().short(),
                assertions.len(),
                gaps.len(),
                stats.cached_objects
            );
            Ok(QueryOutput {
                summary,
                json: Json::obj(vec![
                    ("assertions", Json::Int(assertions.len() as i64)),
                    ("branch", Json::str(branch)),
                    ("cas_objects", Json::Int(stats.cached_objects as i64)),
                    ("commit", Json::str(head.to_hex())),
                    ("gaps", Json::Int(gaps.len() as i64)),
                    ("merkle_root", Json::str(tree.root_hash().to_hex())),
                ]),
            })
        }
    }
}

fn format_resolution(res: &crate::engine::ResolutionResult) -> String {
    let mut parts = vec![format!(
        "{}.{} => {} (values={:?}, conf=[{}])",
        res.entity, res.attribute, res.verdict, res.values, res.confidentiality
    )];
    if let Some(ref nr) = res.no_reason {
        parts.push(format!("  no_reason: {:?}", nr));
    }
    if !res.cited.is_empty() {
        let ids: Vec<&str> = res.cited.iter().map(|c| c.id.as_str()).collect();
        parts.push(format!("  proof_rows: {:?}", ids));
    }
    if !res.disputed_sides.is_empty() {
        for s in &res.disputed_sides {
            parts.push(format!(
                "  disputed_side {}: {} (sources={:?})",
                s.id, s.value, s.source_ids
            ));
        }
    }
    if !res.overridden_rows.is_empty() {
        for (o, rule) in &res.overridden_rows {
            parts.push(format!("  overridden {} by precedence {}", o.id, rule));
        }
    }
    if !res.warnings.is_empty() {
        parts.push(format!("  warnings: {:?}", res.warnings));
    }
    parts.join("\n")
}
