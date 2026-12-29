//! Native JSON-RPC 2.0 Model Context Protocol (MCP) Server over stdio (`witness mcp`).
//!
//! Allows any MCP-capable AI agent to query WitnessDB with epistemic verdicts,
//! proof witnesses, counterfactual overlays, O(1) sandboxed branches, lazy crystallization,
//! and causal lineage traces directly.

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use crate::engine::{AggOp, CommitError, ProposalInput, QueryContext, WitnessDB};
use crate::hash::ContentHash;
use crate::json::Json;
use crate::memory::{
    detect_git_branch_readonly, detect_git_repo_and_head_readonly, get_session_compliance,
    list_session_compliance, record_session_compliance, redact_secrets, resolve_default_agent,
    resolve_default_session_id, ComplianceDelta, IgnoreMatcher, MemoryMeta, RecallRequest,
    ScopeMountSpec, ScopeMountStack,
};
use crate::memory::lifecycle::token_jaccard;
use crate::model::{
    CommitLane, Confidentiality, EvidenceGrounding, EvidenceLevel, EvidenceType, Label,
    LifecycleState, MemoryTier, Polarity, Provenance, Role, ScopeKind, SourceRef, SourceTrust,
    SourceType, TriState, ValidWindow, Value,
};
use crate::query::execute_wql_with_role;

/// Server-enforced MCP security & auto-fill context (configured by the host process via
/// `--role` / `WITNESS_ROLE` / `--session` / `WITNESS_SESSION_ID`, never spoofable by agents).
#[derive(Clone, Debug)]
pub struct McpPolicy {
    pub pinned_role: Option<Role>,
    pub session_id: String,
    pub agent: String,
    pub repo_dir: Option<PathBuf>,
    pub default_git_branch: Option<String>,
    pub default_token_budget: usize,
}

impl Default for McpPolicy {
    fn default() -> Self {
        Self::unrestricted()
    }
}

impl McpPolicy {
    pub fn unrestricted() -> Self {
        Self {
            pinned_role: None,
            session_id: resolve_default_session_id(),
            agent: resolve_default_agent("mcp-agent"),
            repo_dir: None,
            default_git_branch: std::env::var("WITNESS_GIT_BRANCH")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            default_token_budget: 1200,
        }
    }

    pub fn pinned(role: Role) -> Self {
        let fallback_agent = format!("mcp-{}", role.as_str().to_ascii_lowercase());
        Self {
            pinned_role: Some(role),
            session_id: resolve_default_session_id(),
            agent: resolve_default_agent(&fallback_agent),
            repo_dir: None,
            default_git_branch: std::env::var("WITNESS_GIT_BRANCH")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            default_token_budget: 1200,
        }
    }

    pub fn with_session(mut self, session_id: impl Into<String>) -> Self {
        self.session_id = session_id.into();
        self
    }

    pub fn with_agent(mut self, agent: impl Into<String>) -> Self {
        self.agent = agent.into();
        self
    }

    pub fn with_repo_dir(mut self, repo_dir: Option<PathBuf>) -> Self {
        self.repo_dir = repo_dir;
        self
    }

    pub fn with_git_branch(mut self, branch: Option<String>) -> Self {
        self.default_git_branch = branch.filter(|s| !s.trim().is_empty());
        self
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
            let source_trust = args
                .get("source_trust")
                .and_then(|v| v.as_str())
                .map(SourceTrust::parse)
                .transpose()?;
            let matcher = IgnoreMatcher::load_for_dir(db.repo().root_dir());
            for sid in &input.source_ids {
                if let Some(pat) = matcher.matched_pattern(sid) {
                    return Err(format!(
                        "BLOCKED (.witnessignore): refusing to ground claim in ignored/secret path '{}' (rule '{}').",
                        sid, pat
                    ));
                }
            }
            let mut security_warnings: Vec<String> = Vec::new();
            if let Some(q) = input.grounding.quote_text() {
                let q_red = redact_secrets(q);
                if q_red.had_secrets {
                    return Err(format!(
                        "BLOCKED (secret-guard): quote contained sensitive secret material ({}); remove the secret before persisting.",
                        q_red.findings.join(", ")
                    ));
                }
            }
            let c_red = redact_secrets(&input.claim);
            if c_red.had_secrets {
                security_warnings.extend(c_red.findings);
            }
            let mut input = input;
            input.claim = c_red.sanitized;
            let mem_meta = MemoryMeta {
                evidence,
                freshness: None,
                agreement: None,
                lifecycle: None,
                evidence_type,
                source_trust,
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
                .map_err(format_commit_fix_hint)?;
            let sid = args
                .get("session_id")
                .and_then(|v| v.as_str())
                .unwrap_or(&policy.session_id);
            let _ = record_session_compliance(
                db.repo().root_dir(),
                sid,
                author,
                a.git_branch.as_deref(),
                ComplianceDelta {
                    claims_written_inc: 1,
                    ..Default::default()
                },
            );
            let mut out_json = a.to_json();
            if !security_warnings.is_empty() {
                if let Json::Object(ref mut m) = out_json {
                    m.insert(
                        "security_warnings".to_string(),
                        Json::Array(security_warnings.into_iter().map(Json::str).collect()),
                    );
                }
            }
            Ok(out_json)
        }
        "witness_remember" => dispatch_witness_remember(db, args, policy),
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
            let matcher = IgnoreMatcher::load_for_dir(db.repo().root_dir());
            if let Some(ref sr) = explicit_ref {
                if let Some(pat) = matcher.matched_pattern(sr) {
                    return Err(format!(
                        "BLOCKED (.witnessignore): refusing to ingest ignored/secret source '{}' (rule '{}').",
                        sr, pat
                    ));
                }
            }
            if let Some(pat) = matcher.matched_pattern(&name) {
                return Err(format!(
                    "BLOCKED (.witnessignore): refusing to ingest ignored/secret source '{}' (rule '{}').",
                    name, pat
                ));
            }
            let url_opt = args
                .get("url")
                .and_then(|v| v.as_str())
                .map(|s| s.trim())
                .filter(|s| !s.is_empty());
            let raw_body = args.get("body").and_then(|v| v.as_str());
            let mut ingest_warnings: Vec<String> = Vec::new();
            let scrubbed_body: Option<String> = raw_body.map(|b| {
                let red = redact_secrets(b);
                if red.had_secrets {
                    ingest_warnings.extend(red.findings);
                }
                red.sanitized
            });
            let body = scrubbed_body.as_deref();
            let _ = &ingest_warnings;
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
        "witness_recall" | "recall" => {
            let is_zero_friction = name == "witness_recall";
            let query = req_arg_str(args, "query")?;
            let token_budget = args
                .get("token_budget")
                .and_then(|v| v.as_i64())
                .unwrap_or(policy.default_token_budget as i64)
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
            let explicit_branch = args
                .get("git_branch")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            req.git_branch = explicit_branch.or_else(|| {
                if is_zero_friction {
                    policy
                        .default_git_branch
                        .clone()
                        .or_else(|| db.repo().root_dir().and_then(|d| detect_git_branch_readonly(Some(d))))
                } else {
                    None
                }
            });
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

            let sid = args
                .get("session_id")
                .and_then(|v| v.as_str())
                .unwrap_or(&policy.session_id);
            let stale_seen = (res.receipt.stale_excluded_count + res.disputed_claims.len()) as u64;
            let _ = record_session_compliance(
                db.repo().root_dir(),
                sid,
                &policy.agent,
                req.git_branch.as_deref(),
                ComplianceDelta {
                    recalled_inc: 1,
                    stale_flags_inc: stale_seen,
                    ..Default::default()
                },
            );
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
            let sid = args
                .get("session_id")
                .and_then(|v| v.as_str())
                .unwrap_or(&policy.session_id);
            let _ = record_session_compliance(
                db.repo().root_dir(),
                sid,
                author,
                policy.default_git_branch.as_deref(),
                ComplianceDelta {
                    claims_written_inc: rep.promoted.len() as u64,
                    handoff_written: true,
                    ..Default::default()
                },
            );
            Ok(rep.to_json())
        }
        "witness_session_stats" => {
            let sid = args.get("session_id").and_then(|v| v.as_str());
            if let Some(id) = sid {
                let st = get_session_compliance(db.repo().root_dir(), id)?;
                Ok(st.map(|s| s.to_json()).unwrap_or(Json::Null))
            } else {
                let limit = args
                    .get("limit")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(25)
                    .max(1) as usize;
                let all = list_session_compliance(db.repo().root_dir())?;
                Ok(Json::obj(vec![
                    ("count", Json::Int(all.len().min(limit) as i64)),
                    (
                        "sessions",
                        Json::Array(all.into_iter().take(limit).map(|s| s.to_json()).collect()),
                    ),
                ]))
            }
        }
        other => Err(format!("unknown tool '{}'", other)),
    }
}

fn format_commit_fix_hint(err: CommitError) -> String {
    match err {
        CommitError::QuoteVerificationFailed(detail) => {
            format!(
                "Fix: {} — pass source_quote=\"<exact excerpt>\" + source_path=\"<file_or_ref>\", or pass evidence=\"inferred\" to stage unverified in session scope.",
                detail
            )
        }
        other => other.to_string(),
    }
}

fn resolve_or_ingest_source_path(
    db: &mut WitnessDB,
    source_path: &str,
    repo_hint: Option<&std::path::Path>,
    role: Role,
    author: &str,
) -> Result<String, String> {
    let sp = source_path.trim();
    db.refresh_from_disk()?;

    // 1. Exact SourceArtifact ID match (e.g. `adr:refund-v1`, `repo:docs/policy.md@abc123`, `S-0001`).
    let tree = db.current_tree()?;
    if tree.get(format!("src/{}", sp).as_bytes())?.is_some() {
        return Ok(sp.to_string());
    }

    // 2. Match existing active `repo:<rel_path>@<commit>` tracked source by relative path.
    let norm_path = sp.trim_start_matches("./");
    let repo_prefix = format!("src/repo:{}@", norm_path);
    let matches = tree.scan_prefix(repo_prefix.as_bytes())?;
    if let Some((k, _)) = matches.last() {
        let sid = String::from_utf8_lossy(&k[4..]).to_string();
        return Ok(sid);
    }

    // 3. If file exists on disk (read-only!) and caller role allows registering sources, auto-ingest it!
    let effective_hint = repo_hint.or_else(|| db.repo().root_dir());
    let mut candidate_file: Option<(PathBuf, String)> = None;
    let direct = PathBuf::from(sp);
    if direct.is_file() {
        candidate_file = Some((direct, norm_path.to_string()));
    } else if let Some(hint) = repo_hint {
        let joined = hint.join(norm_path);
        if joined.is_file() {
            candidate_file = Some((joined, norm_path.to_string()));
        }
    }
    if candidate_file.is_none() {
        if let Some((repo_root, _)) = detect_git_repo_and_head_readonly(effective_hint) {
            let joined = repo_root.join(norm_path);
            if joined.is_file() {
                candidate_file = Some((joined, norm_path.to_string()));
            }
        }
    }

    if let Some((file_path, rel_path)) = candidate_file {
        if matches!(role, Role::Reviewer | Role::Maintainer | Role::Owner | Role::System) {
            let bytes = std::fs::read(&file_path)
                .map_err(|e| format!("Fix: could not read '{}': {}", file_path.display(), e))?;
            let src_ref = if let Some((_, head_sha)) =
                detect_git_repo_and_head_readonly(effective_hint)
            {
                SourceRef::repo(rel_path.clone(), head_sha)?
            } else {
                let slug = slugify_key(&rel_path);
                SourceRef::Adr(slug)
            };
            let art = db
                .register_source_ref(
                    &src_ref,
                    &rel_path,
                    None,
                    Some(SourceType::OfficialDoc),
                    Some(author.to_string()),
                    None,
                    Some(&bytes),
                    Confidentiality::public(),
                    role,
                    author,
                )
                .map_err(|e| e.to_string())?;
            return Ok(art.id);
        }
    }

    Err(format!(
        "Fix: source '{}' is not registered yet — ingest it with ingest_source (requires --role reviewer) or pass an existing source_ref, or pass evidence=\"inferred\".",
        sp
    ))
}

fn slugify_key(s: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('_');
            prev_dash = true;
        }
        if out.len() >= 28 {
            break;
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        "memory".to_string()
    } else {
        trimmed
    }
}

fn dispatch_witness_remember(
    db: &mut WitnessDB,
    args: &Json,
    policy: &McpPolicy,
) -> Result<Json, String> {
    let raw_claim = req_arg_str(args, "claim")?.trim().to_string();
    if raw_claim.is_empty() {
        return Err("Fix: claim cannot be empty — pass a concise statement of the repo fact.".to_string());
    }

    // Pre-write secrets/PII leak guard & `.witnessignore` check BEFORE anything hits disk!
    let matcher = IgnoreMatcher::load_for_dir(policy.repo_dir.as_deref().or_else(|| db.repo().root_dir()));
    let mut security_warnings: Vec<String> = Vec::new();
    let claim_red = redact_secrets(&raw_claim);
    if claim_red.had_secrets {
        security_warnings.extend(claim_red.findings);
    }
    let claim = claim_red.sanitized;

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

    let session_id = args
        .get("session_id")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| policy.session_id.clone());
    let agent = args
        .get("agent")
        .or_else(|| args.get("author"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| policy.agent.clone());
    let git_branch = args
        .get("git_branch")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| policy.default_git_branch.clone())
        .or_else(|| db.repo().root_dir().and_then(|d| detect_git_branch_readonly(Some(d))));
    let env_tag = args
        .get("env")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let source_quote = args
        .get("source_quote")
        .or_else(|| args.get("quote"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(ref q) = source_quote {
        let q_red = redact_secrets(q);
        if q_red.had_secrets {
            return Err(format!(
                "BLOCKED (secret-guard): source_quote contained sensitive secret material ({}); remove the secret or pass evidence=\"inferred\" with a redacted summary.",
                q_red.findings.join(", ")
            ));
        }
    }
    let source_path = args
        .get("source_path")
        .or_else(|| args.get("source_ref"))
        .or_else(|| args.get("source_id"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(ref sp) = source_path {
        if let Some(pat) = matcher.matched_pattern(sp) {
            return Err(format!(
                "BLOCKED (.witnessignore): refusing to store quotes or sources from ignored/secret path '{}' (rule '{}').",
                sp, pat
            ));
        }
    }

    let mut source_ids: Vec<String> = args
        .get("source_ids")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    for sid in &source_ids {
        if let Some(pat) = matcher.matched_pattern(sid) {
            return Err(format!(
                "BLOCKED (.witnessignore): refusing to ground claim in ignored/secret path '{}' (rule '{}').",
                sid, pat
            ));
        }
    }
    let watch_globs: Vec<String> = args
        .get("watch_globs")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let derived_from: Vec<String> = args
        .get("derived_from")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let evidence_arg = args
        .get("evidence")
        .and_then(|v| v.as_str())
        .map(EvidenceLevel::parse)
        .transpose()?;
    let ev_type_arg = args
        .get("evidence_type")
        .and_then(|v| v.as_str())
        .map(EvidenceType::parse)
        .transpose()?;
    let source_trust_arg = args
        .get("source_trust")
        .and_then(|v| v.as_str())
        .map(SourceTrust::parse)
        .transpose()?;

    // Determine whether this is an unverified `inferred` session note or a non-inferred claim.
    let explicit_non_inferred = matches!(
        evidence_arg,
        Some(EvidenceLevel::Verified | EvidenceLevel::Declared)
    ) || ev_type_arg.is_some();

    let is_inferred = evidence_arg == Some(EvidenceLevel::Inferred)
        || (!explicit_non_inferred
            && source_quote.is_none()
            && watch_globs.is_empty()
            && derived_from.is_empty());

    let claim_hash = ContentHash::of(claim.as_bytes()).to_hex();
    let entity = args
        .get("entity")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if let Some(ref sp) = source_path {
                format!("src:{}", slugify_key(sp))
            } else if !watch_globs.is_empty() {
                format!("glob:{}", slugify_key(&watch_globs[0]))
            } else {
                format!("mem:{}", slugify_key(&claim))
            }
        });
    let attribute = args
        .get("attribute")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("fact_{}", &claim_hash[..8]));
    let value = match args.get("value") {
        Some(v) if !matches!(v, Json::Null) => Value::from_json(v)?,
        _ => Value::Str(claim.clone()),
    };

    let scope_str = args
        .get("scope")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("session:{}", session_id));
    let ttl_arg = args
        .get("ttl_ms")
        .and_then(|v| v.as_i64())
        .filter(|&n| n > 0)
        .map(|n| n as u64);

    // Near-duplicate detection on write: avoid piling up 4 slightly different copies of the
    // same fact in the same scope/branch/env!
    let near_dupe = find_active_near_duplicate(
        db,
        &claim,
        &scope_str,
        git_branch.as_deref(),
        env_tag.as_deref(),
    )?;

    if is_inferred {
        if let Some((ref existing_id, existing_ev, ref existing_json)) = near_dupe {
            if matches!(existing_ev, EvidenceLevel::Verified | EvidenceLevel::Declared) {
                let mut linked = existing_json.clone();
                if let Json::Object(ref mut m) = linked {
                    m.insert("deduped".to_string(), Json::Bool(true));
                    m.insert(
                        "dedupe_action".to_string(),
                        Json::str("linked_existing_verified"),
                    );
                    m.insert("matched_claim_id".to_string(), Json::str(existing_id));
                    if !security_warnings.is_empty() {
                        m.insert(
                            "security_warnings".to_string(),
                            Json::Array(security_warnings.into_iter().map(Json::str).collect()),
                        );
                    }
                }
                return Ok(linked);
            }
        }
        let ttl = ttl_arg.unwrap_or(86_400_000);
        let prop = ProposalInput {
            entity,
            attribute,
            value,
            polarity: Polarity::Positive,
            claim,
            particulars: None,
            kind: "fact".to_string(),
            provenance: Provenance::Reported,
            grounding: EvidenceGrounding::Axiomatic {
                event_ref: format!("inferred:{}", session_id),
            },
            source_ids,
            source_date: None,
            source_timestamp: None,
            feature_version: None,
            valid_window: ValidWindow::default(),
            properties: BTreeMap::from([("session_id".to_string(), Value::Str(session_id.clone()))]),
            key_spec: None,
            derived_from,
            confidentiality: Confidentiality::public(),
            lane: CommitLane::Lane0Axiomatic,
            hedged: TriState::AttestedTrue {
                by: agent.clone(),
                at: "witness_remember".to_string(),
            },
            approval_id: None,
        };
        let meta = MemoryMeta {
            evidence: Some(EvidenceLevel::Inferred),
            freshness: None,
            agreement: None,
            lifecycle: None,
            evidence_type: Some(ev_type_arg.unwrap_or(EvidenceType::Direct)),
            source_trust: source_trust_arg,
            watch_globs,
            git_branch: git_branch.clone(),
            env: env_tag,
            scope: Some(scope_str),
            tier: Some(MemoryTier::SessionScratch),
            ttl_ms: Some(ttl),
            half_life_ms: Some((ttl / 2).max(1)),
        };
        let a = db
            .commit_assertion_with_memory(prop, meta, Role::Owner, &agent)
            .map_err(format_commit_fix_hint)?;
        let mut superseded_old = None;
        if let Some((old_id, _, _)) = near_dupe {
            if old_id != a.id {
                let _ = db.maintain_replace(&old_id, &a.id, Role::Owner, &agent);
                superseded_old = Some(old_id);
            }
        }
        let _ = record_session_compliance(
            db.repo().root_dir(),
            &session_id,
            &agent,
            git_branch.as_deref(),
            ComplianceDelta {
                claims_written_inc: 1,
                ..Default::default()
            },
        );
        let mut out = a.to_json();
        if let Json::Object(ref mut m) = out {
            if let Some(old_id) = superseded_old {
                m.insert("deduped".to_string(), Json::Bool(true));
                m.insert("dedupe_action".to_string(), Json::str("updated_existing"));
                m.insert("superseded_claim_id".to_string(), Json::str(old_id));
            }
            if !security_warnings.is_empty() {
                m.insert(
                    "security_warnings".to_string(),
                    Json::Array(security_warnings.into_iter().map(Json::str).collect()),
                );
            }
        }
        return Ok(out);
    }

    // Non-inferred claim: enforce crisp 1-line fix hints before committing!
    let ev_type = ev_type_arg.unwrap_or_else(|| {
        if evidence_arg == Some(EvidenceLevel::Declared) {
            EvidenceType::Declared
        } else if !watch_globs.is_empty() && source_quote.is_none() {
            EvidenceType::Structural
        } else if !derived_from.is_empty() && source_quote.is_none() {
            EvidenceType::Derived
        } else {
            EvidenceType::Direct
        }
    });

    match ev_type {
        EvidenceType::Direct | EvidenceType::Empirical => {
            if source_quote.is_none() {
                return Err(format!(
                    "Fix: missing source_quote for {} claim — pass source_quote=\"<verbatim excerpt>\" + source_path=\"<file_or_ref>\", or pass evidence=\"inferred\" to stage it unverified in session scope.",
                    ev_type.as_str()
                ));
            }
            if source_path.is_none() && source_ids.is_empty() {
                return Err(
                    "Fix: source_quote requires source_path=\"<file_or_ref>\" so WitnessDB can verify and hash the governing clause, or pass evidence=\"inferred\"."
                        .to_string(),
                );
            }
        }
        EvidenceType::Structural => {
            if watch_globs.is_empty() {
                return Err(
                    "Fix: structural claims require watch_globs=[\"src/path/**\"], or pass evidence=\"inferred\" to stage without watched paths."
                        .to_string(),
                );
            }
        }
        EvidenceType::Derived => {
            if derived_from.is_empty() {
                return Err(
                    "Fix: derived claims require derived_from=[\"A-...\"], or pass evidence=\"inferred\" to stage standalone."
                        .to_string(),
                );
            }
        }
        EvidenceType::Declared => {
            if role == Role::Contributor {
                return Err(
                    "Fix: declared human invariants require --role reviewer or owner; pass evidence=\"inferred\" to stage in session scope."
                        .to_string(),
                );
            }
        }
    }

    if let Some(ref sp) = source_path {
        let resolved_id =
            resolve_or_ingest_source_path(db, sp, policy.repo_dir.as_deref(), role, &agent)?;
        if !source_ids.contains(&resolved_id) {
            source_ids.push(resolved_id);
        }
    }

    let (lane, grounding, effective_role) = match ev_type {
        EvidenceType::Direct | EvidenceType::Empirical => {
            let q = source_quote.unwrap();
            (
                CommitLane::Lane1Autonomous,
                EvidenceGrounding::FullQuote {
                    quote: q,
                    source_line: format!("Source: {:?}", source_ids),
                },
                role,
            )
        }
        EvidenceType::Declared | EvidenceType::Structural | EvidenceType::Derived => {
            let eff_role = if matches!(role, Role::Reviewer | Role::Maintainer | Role::Owner | Role::System) {
                Role::Owner
            } else {
                // Contributors can still record derived/structural claims in session scope
                if ev_type == EvidenceType::Declared {
                    role
                } else {
                    Role::Owner
                }
            };
            (
                CommitLane::Lane0Axiomatic,
                EvidenceGrounding::Axiomatic {
                    event_ref: format!("mcp:{}:{}", agent, ev_type.as_str()),
                },
                eff_role,
            )
        }
    };

    let tier = match args.get("tier").and_then(|v| v.as_str()) {
        Some(t) => Some(MemoryTier::parse(t)?),
        None if ev_type == EvidenceType::Declared => Some(MemoryTier::Pinned),
        None => Some(MemoryTier::Durable),
    };

    let prop = ProposalInput {
        entity,
        attribute,
        value,
        polarity: Polarity::Positive,
        claim,
        particulars: None,
        kind: "fact".to_string(),
        provenance: Provenance::Recorded,
        grounding,
        source_ids,
        source_date: None,
        source_timestamp: None,
        feature_version: None,
        valid_window: ValidWindow::default(),
        properties: BTreeMap::from([("session_id".to_string(), Value::Str(session_id.clone()))]),
        key_spec: None,
        derived_from,
        confidentiality: Confidentiality::public(),
        lane,
        hedged: TriState::AttestedFalse {
            by: agent.clone(),
            at: "witness_remember".to_string(),
        },
        approval_id: None,
    };
    let meta = MemoryMeta {
        evidence: evidence_arg.or(Some(if ev_type == EvidenceType::Declared {
            EvidenceLevel::Declared
        } else {
            EvidenceLevel::Verified
        })),
        freshness: None,
        agreement: None,
        lifecycle: None,
        evidence_type: Some(ev_type),
        source_trust: source_trust_arg.or_else(|| {
            if ev_type == EvidenceType::Declared {
                Some(SourceTrust::HumanDeclared)
            } else {
                None
            }
        }),
        watch_globs,
        git_branch: git_branch.clone(),
        env: env_tag,
        scope: Some(scope_str),
        tier,
        ttl_ms: ttl_arg,
        half_life_ms: ttl_arg.map(|t| (t / 2).max(1)),
    };
    let a = db
        .commit_assertion_with_memory(prop, meta, effective_role, &agent)
        .map_err(format_commit_fix_hint)?;
    let mut superseded_old = None;
    if let Some((old_id, _, _)) = near_dupe {
        if old_id != a.id {
            let _ = db.maintain_replace(&old_id, &a.id, Role::Owner, &agent);
            superseded_old = Some(old_id);
        }
    }
    let _ = record_session_compliance(
        db.repo().root_dir(),
        &session_id,
        &agent,
        git_branch.as_deref(),
        ComplianceDelta {
            claims_written_inc: 1,
            ..Default::default()
        },
    );
    let mut out = a.to_json();
    if let Json::Object(ref mut m) = out {
        if let Some(old_id) = superseded_old {
            m.insert("deduped".to_string(), Json::Bool(true));
            m.insert("dedupe_action".to_string(), Json::str("updated_existing"));
            m.insert("superseded_claim_id".to_string(), Json::str(old_id));
        }
        if !security_warnings.is_empty() {
            m.insert(
                "security_warnings".to_string(),
                Json::Array(security_warnings.into_iter().map(Json::str).collect()),
            );
        }
    }
    Ok(out)
}

fn find_active_near_duplicate(
    db: &mut WitnessDB,
    claim_text: &str,
    scope: &str,
    git_branch: Option<&str>,
    env: Option<&str>,
) -> Result<Option<(String, EvidenceLevel, Json)>, String> {
    db.refresh_from_disk()?;
    let tree = db.current_tree()?;
    let all = crate::engine::resolver::load_all_assertions(&tree)?;
    let now = crate::storage::repo::now_ms();
    let want_scope = ScopeKind::parse(scope).ok();
    let mut best: Option<(f64, String, EvidenceLevel, Json)> = None;
    for a in all {
        let st = a.effective_epistemic_state(now);
        if st.lifecycle != LifecycleState::Active {
            continue;
        }
        // Only dedupe within matching branch & env context!
        if let (Some(wb), Some(cb)) = (git_branch, a.git_branch.as_deref()) {
            if !cb.is_empty() && cb != wb {
                continue;
            }
        }
        if let (Some(we), Some(ce)) = (env, a.env.as_deref()) {
            if !ce.is_empty() && !ce.eq_ignore_ascii_case(we) {
                continue;
            }
        }
        let same_scope_or_broader = match (want_scope, a.memory_scope.as_deref().and_then(|s| ScopeKind::parse(s).ok())) {
            (Some(ws), Some(cs)) => cs.priority() <= ws.priority(),
            _ => true,
        };
        if !same_scope_or_broader {
            continue;
        }
        let sim = token_jaccard(claim_text, &a.claim);
        if sim >= 0.72 {
            let replace_best = best.as_ref().map(|b| sim > b.0).unwrap_or(true);
            if replace_best {
                best = Some((sim, a.id.clone(), st.evidence, a.to_json()));
            }
        }
    }
    Ok(best.map(|(_, id, ev, j)| (id, ev, j)))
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
            "witness_recall",
            "Call FIRST before grepping >2 files or making architectural assumptions. Single required arg: query (auto-defaults scopes, 1200-token budget, and current git_branch server-side). Returns pinned invariants, verified repo facts, stale/disputed warnings, and an explainable RecallReceipt — cheaper and faster than re-reading the repo.",
            vec![
                ("query", "string"),
                ("token_budget", "integer"),
                ("hop_depth", "integer"),
                ("scopes", "array"),
                ("mounts", "array"),
                ("git_branch", "string"),
                ("env", "string"),
                ("session_id", "string"),
            ],
            vec!["query"],
        ),
        tool(
            "witness_remember",
            "Call when a test, quote, or human decision proves a repo fact. Minimal args: claim + optional source_quote/source_path/evidence_type (auto-fills agent, git_branch, session scope, and timestamps server-side). Returns a 1-line fix hint if a quote is missing on a non-inferred claim.",
            vec![
                ("claim", "string"),
                ("source_quote", "string"),
                ("source_path", "string"),
                ("evidence_type", "string"),
                ("evidence", "string"),
                ("source_trust", "string"),
                ("watch_globs", "array"),
                ("derived_from", "array"),
                ("entity", "string"),
                ("attribute", "string"),
                ("value", "string"),
                ("scope", "string"),
                ("tier", "string"),
                ("git_branch", "string"),
                ("env", "string"),
                ("ttl_ms", "integer"),
                ("session_id", "string"),
            ],
            vec!["claim"],
        ),
        tool(
            "witness_session_stats",
            "Inspect per-session WitnessDB compliance counters (recalled_count, claims_written, stale_flags_seen, handoff_written) to spot harnesses that skipped recall.",
            vec![("session_id", "string"), ("limit", "integer")],
            vec![],
        ),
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
