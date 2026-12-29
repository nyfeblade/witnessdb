//! Native JSON-RPC 2.0 Model Context Protocol (MCP) Server over stdio (`witness mcp`).
//!
//! Allows any MCP-capable AI agent to query WitnessDB with epistemic verdicts,
//! proof witnesses, counterfactual overlays, O(1) sandboxed branches, lazy crystallization,
//! and causal lineage traces directly.

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};

use crate::engine::{AggOp, ProposalInput, QueryContext, WitnessDB};
use crate::json::Json;
use crate::memory::{MemoryMeta, RecallRequest, ScopeMountSpec, ScopeMountStack};
use crate::model::{
    CommitLane, Confidentiality, EvidenceGrounding, EvidenceLevel, EvidenceType, Label, MemoryTier,
    Polarity, Provenance, Role, ScopeKind, SourceRef, SourceType, TriState, ValidWindow, Value,
};
use crate::query::execute_wql_with_role;

/// Server-enforced MCP security policy (configured by the host process via `--role` / `WITNESS_ROLE`,
/// never controllable by the untrusted LLM agent!).
#[derive(Clone, Debug, Default)]
pub struct McpPolicy {
    pub pinned_role: Option<Role>,
}

impl McpPolicy {
    pub fn unrestricted() -> Self {
        Self { pinned_role: None }
    }

    pub fn pinned(role: Role) -> Self {
        Self {
            pinned_role: Some(role),
        }
    }
}

pub fn run_mcp_stdio(db: &mut WitnessDB) -> Result<(), String> {
    run_mcp_stdio_with_policy(db, McpPolicy::unrestricted())
}

pub fn run_mcp_stdio_with_policy(db: &mut WitnessDB, policy: McpPolicy) -> Result<(), String> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req = match Json::parse(trimmed) {
            Ok(j) => j,
            Err(e) => {
                let err = jsonrpc_error(Json::Null, -32700, &format!("parse error: {}", e));
                writeln!(stdout, "{}", err.to_compact_string()).map_err(|e| e.to_string())?;
                stdout.flush().map_err(|e| e.to_string())?;
                continue;
            }
        };
        if let Some(resp) = handle_rpc_with_policy(db, &req, &policy) {
            writeln!(stdout, "{}", resp.to_compact_string()).map_err(|e| e.to_string())?;
            stdout.flush().map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

pub fn handle_rpc(db: &mut WitnessDB, req: &Json) -> Option<Json> {
    handle_rpc_with_policy(db, req, &McpPolicy::unrestricted())
}

pub fn handle_rpc_with_policy(db: &mut WitnessDB, req: &Json, policy: &McpPolicy) -> Option<Json> {
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let params = req.get("params");

    // Notifications (no id) get no response
    if method.starts_with("notifications/") && id.is_none() {
        return None;
    }
    let id = id.unwrap_or(Json::Null);

    match method {
        "initialize" => Some(jsonrpc_ok(
            id,
            Json::obj(vec![
                (
                    "capabilities",
                    Json::obj(vec![("tools", Json::obj(vec![]))]),
                ),
                ("protocolVersion", Json::str("2024-11-05")),
                (
                    "serverInfo",
                    Json::obj(vec![
                        ("name", Json::str("witnessdb")),
                        ("version", Json::str("0.1.0")),
                    ]),
                ),
            ]),
        )),
        "ping" => Some(jsonrpc_ok(id, Json::obj(vec![]))),
        "tools/list" => Some(jsonrpc_ok(id, Json::obj(vec![("tools", tool_catalog())]))),
        "tools/call" => {
            let tool_name = params
                .and_then(|p| p.get("name"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let args = params
                .and_then(|p| p.get("arguments"))
                .cloned()
                .unwrap_or_else(|| Json::obj(vec![]));
            match dispatch_tool(db, tool_name, &args, policy) {
                Ok(payload) => Some(jsonrpc_ok(
                    id,
                    Json::obj(vec![
                        (
                            "content",
                            Json::Array(vec![Json::obj(vec![
                                ("text", Json::str(payload.to_pretty_string())),
                                ("type", Json::str("text")),
                            ])]),
                        ),
                        ("isError", Json::Bool(false)),
                    ]),
                )),
                Err(e) => Some(jsonrpc_ok(
                    id,
                    Json::obj(vec![
                        (
                            "content",
                            Json::Array(vec![Json::obj(vec![
                                ("text", Json::str(e)),
                                ("type", Json::str("text")),
                            ])]),
                        ),
                        ("isError", Json::Bool(true)),
                    ]),
                )),
            }
        }
        other => Some(jsonrpc_error(
            id,
            -32601,
            &format!("method not found: {}", other),
        )),
    }
}

fn dispatch_tool(
    db: &mut WitnessDB,
    name: &str,
    args: &Json,
    policy: &McpPolicy,
) -> Result<Json, String> {
    match name {
        "wql" => {
            let query = req_arg_str(args, "query")?;
            db.refresh_from_disk()?;
            let out = execute_wql_with_role(db, &query, policy.pinned_role)?;
            Ok(Json::obj(vec![
                ("result", out.json),
                ("summary", Json::str(out.summary)),
            ]))
        }
        "ask" => {
            let entity = req_arg_str(args, "entity")?;
            let attribute = req_arg_str(args, "attribute")?;
            let expected = Value::from_json(args.get("expected").unwrap_or(&Json::Null))?;
            let mut ctx = QueryContext::default();
            if let Some(d) = args.get("as_of_date").and_then(|v| v.as_str()) {
                ctx.as_of_date = d.to_string();
            }
            if let Some(arr) = args.get("proposals").and_then(|v| v.as_array()) {
                ctx.counterfactual_proposals = arr
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect();
            }
            let branch = args.get("branch").and_then(|v| v.as_str());
            let res = db.ask(&entity, &attribute, &expected, &BTreeMap::new(), &ctx, branch)?;
            Ok(res.to_json())
        }
        "get" => {
            let entity = req_arg_str(args, "entity")?;
            let attribute = req_arg_str(args, "attribute")?;
            let mut ctx = QueryContext::default();
            if let Some(d) = args.get("as_of_date").and_then(|v| v.as_str()) {
                ctx.as_of_date = d.to_string();
            }
            if let Some(arr) = args.get("proposals").and_then(|v| v.as_array()) {
                ctx.counterfactual_proposals = arr
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect();
            }
            let branch = args.get("branch").and_then(|v| v.as_str());
            let res = db.get(&entity, &attribute, &BTreeMap::new(), &ctx, branch)?;
            Ok(res.to_json())
        }
        "aggregate" => {
            let op_s = req_arg_str(args, "op")?.to_ascii_uppercase();
            let op = match op_s.as_str() {
                "COUNT" => AggOp::Count,
                "SUM" => AggOp::Sum,
                "MIN" => AggOp::Min,
                "MAX" => AggOp::Max,
                "AVG" => AggOp::Avg,
                _ => return Err(format!("unknown aggregate op '{}'", op_s)),
            };
            let attribute = req_arg_str(args, "attribute")?;
            let branch = args.get("branch").and_then(|v| v.as_str());
            db.refresh_from_disk()?;
            let agg = db.aggregate(
                op,
                &attribute,
                &[],
                &BTreeMap::new(),
                &QueryContext::default(),
                branch,
            )?;
            Ok(agg.to_json())
        }
        "assert_fact" => {
            let entity = req_arg_str(args, "entity")?;
            let attribute = req_arg_str(args, "attribute")?;
            let value = Value::from_json(args.get("value").unwrap_or(&Json::Null))?;
            let lane = CommitLane::parse(
                args.get("lane")
                    .and_then(|v| v.as_str())
                    .unwrap_or("lane1_autonomous"),
            )?;
            let requested_role = args
                .get("role")
                .and_then(|v| v.as_str())
                .map(Role::parse)
                .transpose()?;
            let role = match (policy.pinned_role, requested_role) {
                (Some(pinned), Some(req)) if req != pinned => {
                    return Err(format!(
                        "role violation: MCP server is pinned to '{}' (via --role / WITNESS_ROLE); agent cannot self-declare '{}'",
                        pinned.as_str(),
                        req.as_str()
                    ));
                }
                (Some(pinned), _) => pinned,
                (None, Some(req)) => req,
                (None, None) => Role::Contributor,
            };
            let author = args
                .get("author")
                .and_then(|v| v.as_str())
                .unwrap_or("mcp-agent");
            let source_ids: Vec<String> = args
                .get("source_ids")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let derived_from: Vec<String> = args
                .get("derived_from")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let grounding = match args.get("quote").and_then(|v| v.as_str()) {
                Some(q) => EvidenceGrounding::FullQuote {
                    quote: q.to_string(),
                    source_line: format!("Source: {:?}", source_ids),
                },
                None if lane == CommitLane::Lane0Axiomatic => EvidenceGrounding::Axiomatic {
                    event_ref: format!("mcp:{}", author),
                },
                None => EvidenceGrounding::NoQuoteYet,
            };
            let conf = match args.get("label").and_then(|v| v.as_str()) {
                Some(l) => Confidentiality::single(Label::parse(l)?),
                None => Confidentiality::public(),
            };
            let input = ProposalInput {
                entity: entity.clone(),
                attribute: attribute.clone(),
                value: value.clone(),
                polarity: Polarity::Positive,
                claim: args
                    .get("claim")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| format!("{} {} is {}.", entity, attribute, value)),
                particulars: None,
                kind: "fact".to_string(),
                provenance: Provenance::parse(
                    args.get("provenance")
                        .and_then(|v| v.as_str())
                        .unwrap_or("recorded"),
                )?,
                grounding,
                source_ids,
                source_date: args
                    .get("source_date")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                source_timestamp: None,
                feature_version: None,
                valid_window: ValidWindow::default(),
                properties: BTreeMap::new(),
                key_spec: args
                    .get("key_spec")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                derived_from,
                confidentiality: conf,
                lane,
                hedged: TriState::Unattested,
                approval_id: None,
            };
            let watch_globs: Vec<String> = args
                .get("watch_globs")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let evidence_type = args
                .get("evidence_type")
                .and_then(|v| v.as_str())
                .map(EvidenceType::parse)
                .transpose()?;
            let evidence = args
                .get("evidence")
                .and_then(|v| v.as_str())
                .map(EvidenceLevel::parse)
                .transpose()?;
            let mem_meta = MemoryMeta {
                evidence,
                freshness: None,
                agreement: None,
                lifecycle: None,
                evidence_type,
                watch_globs,
                git_branch: args
                    .get("git_branch")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                env: args
                    .get("env")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                scope: args
                    .get("scope")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                tier: args
                    .get("tier")
                    .and_then(|v| v.as_str())
                    .map(MemoryTier::parse)
                    .transpose()?,
                ttl_ms: args
                    .get("ttl_ms")
                    .and_then(|v| v.as_i64())
                    .filter(|&n| n >= 0)
                    .map(|n| n as u64),
                half_life_ms: args
                    .get("half_life_ms")
                    .and_then(|v| v.as_i64())
                    .filter(|&n| n >= 0)
                    .map(|n| n as u64),
            };
            // Allow Lane 0 axiomatic commits when explicitly recording `declared` or `structural`
            // evidence_type claims under Reviewer+ role (without needing a fake quote).
            let effective_role = if input.lane == CommitLane::Lane0Axiomatic
                && matches!(role, Role::Reviewer | Role::Maintainer)
                && matches!(
                    mem_meta.evidence_type,
                    Some(EvidenceType::Declared | EvidenceType::Structural | EvidenceType::Derived)
                )
            {
                Role::Owner
            } else {
                role
            };
            let a = db
                .commit_assertion_with_memory(input, mem_meta, effective_role, author)
                .map_err(|e| e.to_string())?;
            Ok(a.to_json())
        }
        "ingest_source" => {
            let explicit_ref = args
                .get("source_ref")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let name = args
                .get("name")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .or_else(|| explicit_ref.clone())
                .ok_or_else(|| "missing required argument 'name' (or 'source_ref')".to_string())?;
            let url_opt = args
                .get("url")
                .and_then(|v| v.as_str())
                .map(|s| s.trim())
                .filter(|s| !s.is_empty());
            let body = args.get("body").and_then(|v| v.as_str());
            let source_type_arg = args.get("source_type").and_then(|v| v.as_str());
            let conf = match args.get("label").and_then(|v| v.as_str()) {
                Some(l) => Confidentiality::single(Label::parse(l)?),
                None => Confidentiality::public(),
            };
            let ingest_role = policy.pinned_role.unwrap_or(Role::Reviewer);
            let source_date = args
                .get("source_date")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());

            // Support canonical SourceRefs (`repo:<path>@<commit>`, `adr:<id>`, `run:<id>`, `eval:<id>`)
            // either via explicit `source_ref` argument OR automatically when `name` or `url` is
            // already formatted as a canonical SourceRef so `witness sync-git` tracks MCP sources!
            let canonical_ref = if let Some(ref sr) = explicit_ref {
                Some(SourceRef::parse(sr)?)
            } else if let Ok(sr) = SourceRef::parse(&name) {
                Some(sr)
            } else if let Some(u) = url_opt {
                SourceRef::parse(u).ok()
            } else {
                None
            };

            let src = if let Some(sref) = canonical_ref {
                let parsed_type = match source_type_arg {
                    Some(st) => Some(SourceType::parse(st)?),
                    None => None,
                };
                db.register_source_ref(
                    &sref,
                    &name,
                    url_opt,
                    parsed_type,
                    None,
                    source_date,
                    body.map(|s| s.as_bytes()),
                    conf,
                    ingest_role,
                    "mcp-reviewer",
                )
                .map_err(|e| e.to_string())?
            } else {
                let source_type = SourceType::parse(source_type_arg.unwrap_or("official_doc"))?;
                db.register_source(
                    &name,
                    url_opt.unwrap_or(""),
                    source_type,
                    None,
                    source_date,
                    body.map(|s| s.as_bytes()),
                    conf,
                    ingest_role,
                    "mcp-reviewer",
                )
                .map_err(|e| e.to_string())?
            };
            Ok(src.to_json())
        }
        "crystallize" => {
            let query = req_arg_str(args, "query")?;
            let budget = args
                .get("budget")
                .and_then(|v| v.as_i64())
                .unwrap_or(5)
                .max(1) as usize;
            let stage = args.get("stage").and_then(|v| v.as_bool()).unwrap_or(false);
            let rep = db.crystallize(&query, budget, stage, &QueryContext::default(), "mcp")?;
            Ok(rep.to_json())
        }
        "branch_op" => {
            let action = req_arg_str(args, "action")?;
            match action.as_str() {
                "fork" => {
                    let name = req_arg_str(args, "branch")?;
                    let from = args.get("from").and_then(|v| v.as_str());
                    let h = db.fork_branch(from, &name)?;
                    Ok(Json::obj(vec![
                        ("branch", Json::str(name)),
                        ("commit", Json::str(h.to_hex())),
                    ]))
                }
                "checkout" => {
                    let name = req_arg_str(args, "branch")?;
                    db.checkout(&name)?;
                    Ok(Json::obj(vec![("branch", Json::str(name))]))
                }
                "merge" => {
                    let merge_role = policy.pinned_role.unwrap_or(Role::Owner);
                    if !matches!(merge_role, Role::Reviewer | Role::Owner | Role::System) {
                        return Err(format!(
                            "role violation: MCP server is pinned to '{}'; merging branches requires Reviewer or Owner (--role reviewer or --role owner)",
                            merge_role.as_str()
                        ));
                    }
                    let source = req_arg_str(args, "branch")?;
                    let target = args.get("into").and_then(|v| v.as_str());
                    let rep = db.merge_branch(&source, target, "mcp", merge_role)?;
                    Ok(rep.to_json())
                }
                "list" => {
                    db.refresh_from_disk()?;
                    Ok(Json::Array(
                        db.list_branches()
                            .into_iter()
                            .map(|(b, h)| {
                                Json::obj(vec![
                                    ("branch", Json::str(b)),
                                    ("commit", Json::str(h.to_hex())),
                                ])
                            })
                            .collect(),
                    ))
                }
                other => Err(format!("unknown branch_op action '{}'", other)),
            }
        }
        "trace_lineage" => {
            let id = req_arg_str(args, "id")?;
            db.refresh_from_disk()?;
            Ok(db.trace(&id)?.to_json())
        }
        "list_gaps" => {
            db.refresh_from_disk()?;
            let gaps = db.list_gaps()?;
            Ok(Json::Array(gaps.iter().map(|g| g.to_json()).collect()))
        }
        "recall" => {
            let query = req_arg_str(args, "query")?;
            let token_budget = args
                .get("token_budget")
                .and_then(|v| v.as_i64())
                .unwrap_or(1200)
                .max(1) as usize;
            let hop_depth = args
                .get("hop_depth")
                .and_then(|v| v.as_i64())
                .unwrap_or(1)
                .max(0) as usize;
            let include_shadowed = args
                .get("include_shadowed")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let as_of_ms = args
                .get("as_of_ms")
                .and_then(|v| v.as_i64())
                .filter(|&n| n >= 0)
                .map(|n| n as u64);
            let filter_scopes: Vec<ScopeKind> = args
                .get("scopes")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str())
                        .map(ScopeKind::parse)
                        .collect::<Result<Vec<_>, _>>()
                })
                .transpose()?
                .unwrap_or_default();
            let mut req = RecallRequest::new(query, token_budget)
                .with_hop_depth(hop_depth)
                .with_scopes(filter_scopes);
            req.include_shadowed = include_shadowed;
            req.as_of_ms = as_of_ms;
            req.git_branch = args
                .get("git_branch")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            req.env = args
                .get("env")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());

            let mount_specs: Vec<String> = args
                .get("mounts")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();

            let res = if !mount_specs.is_empty() {
                let mut stack = ScopeMountStack::new();
                for s in &mount_specs {
                    let spec = ScopeMountSpec::parse(s).map_err(|e| e.to_string())?;
                    stack.mount_spec(&spec).map_err(|e| e.to_string())?;
                }
                stack.recall(&req).map_err(|e| e.to_string())?
            } else {
                db.recall(&req).map_err(|e| e.to_string())?
            };
            Ok(res.to_json())
        }
        "promote_claim" => {
            let claim_id = req_arg_str(args, "claim_id")?;
            let target_scope = req_arg_str(args, "target_scope")?;
            let requested_role = args
                .get("role")
                .and_then(|v| v.as_str())
                .map(Role::parse)
                .transpose()?;
            let role = match (policy.pinned_role, requested_role) {
                (Some(pinned), Some(req)) if req != pinned => {
                    return Err(format!(
                        "role violation: MCP server is pinned to '{}'; agent cannot self-declare '{}'",
                        pinned.as_str(),
                        req.as_str()
                    ));
                }
                (Some(pinned), _) => pinned,
                (None, Some(req)) => req,
                (None, None) => Role::Reviewer,
            };
            let author = args
                .get("author")
                .and_then(|v| v.as_str())
                .unwrap_or("mcp-reviewer");
            let from_mount = args.get("from_mount").and_then(|v| v.as_str());
            let mount_specs: Vec<String> = args
                .get("mounts")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();

            let rep = if !mount_specs.is_empty() {
                let mut stack = ScopeMountStack::new();
                for s in &mount_specs {
                    let spec = ScopeMountSpec::parse(s).map_err(|e| e.to_string())?;
                    stack.mount_spec(&spec).map_err(|e| e.to_string())?;
                }
                stack
                    .promote(from_mount, &claim_id, &target_scope, role, author)
                    .map_err(|e| e.to_string())?
            } else {
                let scope = ScopeKind::parse(&target_scope)?;
                db.promote_claim(&claim_id, scope, role, author)
                    .map_err(|e| e.to_string())?
            };
            Ok(rep.to_json())
        }
        "commit_session" => {
            let target_scope = req_arg_str(args, "target_scope")?;
            let requested_role = args
                .get("role")
                .and_then(|v| v.as_str())
                .map(Role::parse)
                .transpose()?;
            let role = match (policy.pinned_role, requested_role) {
                (Some(pinned), Some(req)) if req != pinned => {
                    return Err(format!(
                        "role violation: MCP server is pinned to '{}'; agent cannot self-declare '{}'",
                        pinned.as_str(),
                        req.as_str()
                    ));
                }
                (Some(pinned), _) => pinned,
                (None, Some(req)) => req,
                (None, None) => Role::Reviewer,
            };
            let author = args
                .get("author")
                .and_then(|v| v.as_str())
                .unwrap_or("mcp-session-exit");
            let session_scope = args.get("session_scope").and_then(|v| v.as_str());
            let claim_ids: Vec<String> = args
                .get("claim_ids")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let mount_specs: Vec<String> = args
                .get("mounts")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();

            let rep = if !mount_specs.is_empty() {
                let mut stack = ScopeMountStack::new();
                for s in &mount_specs {
                    let spec = ScopeMountSpec::parse(s).map_err(|e| e.to_string())?;
                    stack.mount_spec(&spec).map_err(|e| e.to_string())?;
                }
                let src = session_scope.unwrap_or("session");
                stack
                    .commit_session_exit(src, &target_scope, &claim_ids, role, author)
                    .map_err(|e| e.to_string())?
            } else {
                let scope = ScopeKind::parse(&target_scope)?;
                db.commit_session_exit(session_scope, scope, &claim_ids, role, author)
                    .map_err(|e| e.to_string())?
            };
            Ok(rep.to_json())
        }
        other => Err(format!("unknown tool '{}'", other)),
    }
}

fn tool_catalog() -> Json {
    let tool = |name: &str, desc: &str, props: Vec<(&str, &str)>, req: Vec<&str>| {
        let mut pmap = BTreeMap::new();
        for (k, ty) in props {
            let schema = if ty == "array" {
                Json::obj(vec![
                    ("items", Json::obj(vec![("type", Json::str("string"))])),
                    ("type", Json::str("array")),
                ])
            } else {
                Json::obj(vec![("type", Json::str(ty))])
            };
            pmap.insert(k.to_string(), schema);
        }
        Json::obj(vec![
            ("description", Json::str(desc)),
            (
                "inputSchema",
                Json::obj(vec![
                    ("properties", Json::Object(pmap)),
                    ("required", Json::Array(req.into_iter().map(Json::str).collect())),
                    ("type", Json::str("object")),
                ]),
            ),
            ("name", Json::str(name)),
        ])
    };

    Json::Array(vec![
        tool(
            "wql",
            "Execute any Witness Query Language (WQL) statement and return proof-carrying results.",
            vec![("query", "string")],
            vec!["query"],
        ),
        tool(
            "ask",
            "Open-world epistemic boolean query returning YES/NO/DISPUTED/HEDGED/NEEDS_RECHECK/NOT_STATED/HYPOTHETICAL plus proof witness and staleness warnings.",
            vec![
                ("entity", "string"),
                ("attribute", "string"),
                ("expected", "string"),
                ("as_of_date", "string"),
                ("branch", "string"),
            ],
            vec!["entity", "attribute", "expected"],
        ),
        tool(
            "get",
            "Resolve current or historical values for entity.attribute with full 5-stage epistemic pipeline.",
            vec![
                ("entity", "string"),
                ("attribute", "string"),
                ("as_of_date", "string"),
                ("branch", "string"),
            ],
            vec!["entity", "attribute"],
        ),
        tool(
            "aggregate",
            "Uncertainty-preserving Provenance Semiring aggregation (COUNT/SUM/MIN/MAX/AVG) with intervals and open/closed bounds.",
            vec![("op", "string"), ("attribute", "string"), ("branch", "string")],
            vec!["op", "attribute"],
        ),
        tool(
            "assert_fact",
            "Commit an assertion with role separation, quote verification, 4-axis epistemic state (evidence, freshness, agreement, lifecycle), evidence_type (direct|derived|structural|empirical|declared), watch_globs, git_branch, env, scope, tier, and TTL/half-life decay.",
            vec![
                ("entity", "string"),
                ("attribute", "string"),
                ("value", "string"),
                ("claim", "string"),
                ("lane", "string"),
                ("role", "string"),
                ("quote", "string"),
                ("source_ids", "array"),
                ("derived_from", "array"),
                ("label", "string"),
                ("scope", "string"),
                ("tier", "string"),
                ("evidence", "string"),
                ("evidence_type", "string"),
                ("watch_globs", "array"),
                ("git_branch", "string"),
                ("env", "string"),
                ("ttl_ms", "integer"),
                ("half_life_ms", "integer"),
            ],
            vec!["entity", "attribute", "value"],
        ),
        tool(
            "ingest_source",
            "Store a content-addressed raw document in CAS and index it into transactional BM25. Pass source_ref (e.g. 'repo:path/to/file@<commit>', 'adr:<id>', 'run:<id>', 'eval:<id>') so witness sync-git tracks file changes automatically.",
            vec![
                ("source_ref", "string"),
                ("name", "string"),
                ("url", "string"),
                ("body", "string"),
                ("source_type", "string"),
                ("label", "string"),
            ],
            vec!["name"],
        ),
        tool(
            "crystallize",
            "Lazily extract structured propositions from raw CAS documents within a doc budget, memoized by content hash.",
            vec![("query", "string"), ("budget", "integer"), ("stage", "boolean")],
            vec!["query"],
        ),
        tool(
            "branch_op",
            "O(1) copy-on-write branching: fork, checkout, conflict-tolerant 3-way merge, or list branches.",
            vec![
                ("action", "string"),
                ("branch", "string"),
                ("from", "string"),
                ("into", "string"),
            ],
            vec!["action"],
        ),
        tool(
            "trace_lineage",
            "Trace upstream causal ancestors and downstream blast radius for an assertion.",
            vec![("id", "string")],
            vec!["id"],
        ),
        tool(
            "list_gaps",
            "List read-driven epistemic maintenance gap events (miss/conflict/duplicate/stale).",
            vec![],
            vec![],
        ),
        tool(
            "recall",
            "Explainable 5-bucket token-budgeted recall (RECALL ... FIT <N> TOKENS): returns pinned, verified, historical, disputes, and session buckets + compact RecallReceipt (tokens per bucket, omitted counts, stale_excluded explanations, selection_reasons) strictly within token_budget.",
            vec![
                ("query", "string"),
                ("token_budget", "integer"),
                ("hop_depth", "integer"),
                ("scopes", "array"),
                ("mounts", "array"),
                ("git_branch", "string"),
                ("env", "string"),
                ("include_shadowed", "boolean"),
                ("as_of_ms", "integer"),
            ],
            vec!["query"],
        ),
        tool(
            "promote_claim",
            "Promote a verified claim upward to a broader writable scope (e.g. session -> project), copying linked SourceArtifacts and upgrading tier to durable while enforcing --role and RW access.",
            vec![
                ("claim_id", "string"),
                ("target_scope", "string"),
                ("from_mount", "string"),
                ("mounts", "array"),
                ("role", "string"),
                ("author", "string"),
            ],
            vec!["claim_id", "target_scope"],
        ),
        tool(
            "commit_session",
            "Batch exit commit for an ephemeral session scope (e.g. Swarm worker exit): promotes verified, current claims upward to a writable target scope (e.g. project) while leaving unpromoted scratch notes to expire naturally via their TTL lease.",
            vec![
                ("target_scope", "string"),
                ("session_scope", "string"),
                ("claim_ids", "array"),
                ("mounts", "array"),
                ("role", "string"),
                ("author", "string"),
            ],
            vec!["target_scope"],
        ),
    ])
}

fn req_arg_str(args: &Json, key: &str) -> Result<String, String> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| format!("missing required argument '{}'", key))
}

fn jsonrpc_ok(id: Json, result: Json) -> Json {
    Json::obj(vec![
        ("id", id),
        ("jsonrpc", Json::str("2.0")),
        ("result", result),
    ])
}

fn jsonrpc_error(id: Json, code: i64, message: &str) -> Json {
    Json::obj(vec![
        (
            "error",
            Json::obj(vec![
                ("code", Json::Int(code)),
                ("message", Json::str(message)),
            ]),
        ),
        ("id", id),
        ("jsonrpc", Json::str("2.0")),
    ])
}
