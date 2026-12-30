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
    build_recent_activity_digest, detect_git_branch_readonly, detect_git_repo_and_head_readonly,
    get_session_compliance, list_session_compliance, normalize_topic_slug,
    record_session_compliance, redact_secrets, resolve_default_agent, resolve_default_session_id,
    ComplianceDelta, IgnoreMatcher, MemoryMeta, RecallRequest, ScopeMountSpec, ScopeMountStack,
    DEFAULT_UNSORTED_HALF_LIFE_MS, DEFAULT_UNSORTED_TTL_MS, UNSORTED_DEFAULT_TTL_PROP,
    UNSORTED_TOPIC,
};
use crate::memory::lifecycle::token_jaccard;
use crate::model::{
    CommitLane, Confidentiality, EvidenceGrounding, EvidenceLevel, EvidenceType, Label,
    LifecycleState, MemoryTier, Polarity, Provenance, Role, ScopeKind, SourceRef, SourceTrust,
    SourceType, Status, TriState, ValidWindow, Value,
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
            if let Some(pri) = args.get("priority").and_then(|v| v.as_i64()) {
                input.properties.insert("priority".to_string(), Value::Int(pri));
            }
            let raw_topic = args
                .get("topic")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let topic_slug_opt = raw_topic
                .as_deref()
                .map(normalize_topic_slug)
                .filter(|s| !s.is_empty());
            let is_unsorted_topic = topic_slug_opt.is_none()
                || topic_slug_opt.as_deref() == Some(UNSORTED_TOPIC);
            let is_declared_fact = evidence_type == Some(EvidenceType::Declared)
                || evidence == Some(EvidenceLevel::Declared);
            let raw_ttl_ms = args
                .get("ttl_ms")
                .and_then(|v| v.as_i64())
                .filter(|&n| n >= 0)
                .map(|n| n as u64);
            let raw_half_life_ms = args
                .get("half_life_ms")
                .and_then(|v| v.as_i64())
                .filter(|&n| n >= 0)
                .map(|n| n as u64);
            let (eff_ttl_ms, eff_half_life_ms) =
                if is_unsorted_topic && !is_declared_fact && raw_ttl_ms.is_none() {
                    input.properties.insert(
                        UNSORTED_DEFAULT_TTL_PROP.to_string(),
                        Value::Bool(true),
                    );
                    (
                        Some(DEFAULT_UNSORTED_TTL_MS),
                        raw_half_life_ms.or(Some(DEFAULT_UNSORTED_HALF_LIFE_MS)),
                    )
                } else {
                    (raw_ttl_ms, raw_half_life_ms)
                };
            let scope_opt = args
                .get("scope")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let git_branch_opt = args
                .get("git_branch")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let env_opt = args
                .get("env")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let explicit_replaces = parse_str_or_array(args, &["replaces", "supersedes"]);
            let allow_conflict = args
                .get("allow_conflict")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let replace_existing = args
                .get("replace_existing")
                .and_then(|v| v.as_bool())
                .unwrap_or_else(|| {
                    !allow_conflict
                        && input.key_spec.is_none()
                        && input.lane != CommitLane::Lane2Governed
                });
            let prior_same_ea = if replace_existing {
                find_active_same_ea_ids(
                    db,
                    &input.entity,
                    &input.attribute,
                    scope_opt.as_deref(),
                    git_branch_opt.as_deref(),
                    env_opt.as_deref(),
                    role,
                )?
            } else {
                Vec::new()
            };
            let mem_meta = MemoryMeta {
                evidence,
                freshness: None,
                agreement: None,
                lifecycle: None,
                evidence_type,
                source_trust,
                watch_globs,
                git_branch: git_branch_opt,
                env: env_opt,
                scope: scope_opt,
                tier: args
                    .get("tier")
                    .and_then(|v| v.as_str())
                    .map(MemoryTier::parse)
                    .transpose()?,
                ttl_ms: eff_ttl_ms,
                half_life_ms: eff_half_life_ms,
                topic: Some(raw_topic.unwrap_or_else(|| UNSORTED_TOPIC.to_string())),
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
            let mut replaced_claim_ids: Vec<String> = Vec::new();
            if a.status == Status::InEffect {
                for old_id in explicit_replaces.into_iter().chain(prior_same_ea) {
                    if old_id != a.id && !replaced_claim_ids.contains(&old_id) {
                        if db.maintain_replace(&old_id, &a.id, Role::Owner, author).is_ok() {
                            replaced_claim_ids.push(old_id);
                        }
                    }
                }
            }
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
            if let Json::Object(ref mut m) = out_json {
                m.insert(
                    "grounding_status".to_string(),
                    Json::str(mcp_grounding_status(&a)),
                );
                if !replaced_claim_ids.is_empty() {
                    m.insert(
                        "replaced_claim_ids".to_string(),
                        Json::Array(replaced_claim_ids.into_iter().map(Json::str).collect()),
                    );
                }
                if !security_warnings.is_empty() {
                    m.insert(
                        "security_warnings".to_string(),
                        Json::Array(security_warnings.into_iter().map(Json::str).collect()),
                    );
                }
            }
            Ok(out_json)
        }
        "witness_remember" => dispatch_witness_remember(db, args, policy),
        "witness_update" | "update_claim" => dispatch_witness_update(db, args, policy),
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
            let filter_topics = parse_str_or_array(args, &["topic", "topics"]);
            let mut req = RecallRequest::new(query, token_budget)
                .with_hop_depth(hop_depth)
                .with_scopes(filter_scopes)
                .with_topics(filter_topics);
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
        "witness_topics" | "show_topics" => {
            let as_of_ms = args
                .get("as_of_ms")
                .and_then(|v| v.as_i64())
                .filter(|&n| n >= 0)
                .map(|n| n as u64);
            let mount_specs: Vec<String> = args
                .get("mounts")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let topics = if !mount_specs.is_empty() {
                let mut stack = ScopeMountStack::new();
                for s in &mount_specs {
                    let spec = ScopeMountSpec::parse(s).map_err(|e| e.to_string())?;
                    stack.mount_spec(&spec).map_err(|e| e.to_string())?;
                }
                stack.list_topics(as_of_ms).map_err(|e| e.to_string())?
            } else {
                db.list_topics(as_of_ms)?
            };
            Ok(Json::obj(vec![
                ("count", Json::Int(topics.len() as i64)),
                (
                    "topics",
                    Json::Array(topics.into_iter().map(|t| t.to_json()).collect()),
                ),
            ]))
        }
        "witness_recategorize" | "recategorize_claim" => {
            let claim_id = req_arg_str(args, "claim_id")?;
            let topic = req_arg_str(args, "topic")?;
            let role = policy.pinned_role.unwrap_or(Role::Contributor);
            let author = args
                .get("author")
                .and_then(|v| v.as_str())
                .unwrap_or(&policy.agent);
            let mount_sel = args.get("mount").and_then(|v| v.as_str());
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
                    .recategorize_claim(mount_sel, &claim_id, &topic, role, author)
                    .map_err(|e| e.to_string())?
            } else {
                db.recategorize_claim(&claim_id, &topic, role, author)?
            };
            Ok(rep.to_json())
        }
        "witness_activity" | "recent_activity" => {
            let limit = args
                .get("limit")
                .and_then(|v| v.as_i64())
                .unwrap_or(5)
                .max(1) as usize;
            let digest = build_recent_activity_digest(db.repo().root_dir(), limit)?;
            Ok(Json::obj(vec![
                ("count", Json::Int(digest.len() as i64)),
                (
                    "sessions",
                    Json::Array(digest.into_iter().map(|s| s.to_json()).collect()),
                ),
            ]))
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
    let explicit_entity = args
        .get("entity")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let explicit_attribute = args
        .get("attribute")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let explicit_ea = explicit_entity.is_some() && explicit_attribute.is_some();
    let entity = explicit_entity.unwrap_or_else(|| {
        if let Some(ref sp) = source_path {
            format!("src:{}", slugify_key(sp))
        } else if !watch_globs.is_empty() {
            format!("glob:{}", slugify_key(&watch_globs[0]))
        } else {
            format!("mem:{}", slugify_key(&claim))
        }
    });
    let attribute = explicit_attribute.unwrap_or_else(|| format!("fact_{}", &claim_hash[..8]));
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
    let raw_topic = args
        .get("topic")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let topic_slug_opt = raw_topic
        .as_deref()
        .map(normalize_topic_slug)
        .filter(|s| !s.is_empty());
    let is_unsorted_topic =
        topic_slug_opt.is_none() || topic_slug_opt.as_deref() == Some(UNSORTED_TOPIC);
    let explicit_replaces = parse_str_or_array(args, &["replaces", "supersedes"]);
    let allow_conflict = args
        .get("allow_conflict")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let prior_same_ea = if explicit_ea && !allow_conflict {
        find_active_same_ea_ids(
            db,
            &entity,
            &attribute,
            Some(scope_str.as_str()),
            git_branch.as_deref(),
            env_tag.as_deref(),
            role,
        )?
    } else {
        Vec::new()
    };

    // Near-duplicate detection on write: avoid piling up 4 slightly different copies of the
    // same fact in the same scope/branch/env!
    let near_dupe = if allow_conflict {
        None
    } else {
        find_active_near_duplicate(
            db,
            &claim,
            explicit_ea.then_some((entity.as_str(), attribute.as_str())),
            &scope_str,
            git_branch.as_deref(),
            env_tag.as_deref(),
        )?
    };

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
        let mut inf_props =
            BTreeMap::from([("session_id".to_string(), Value::Str(session_id.clone()))]);
        if let Some(pri) = args.get("priority").and_then(|v| v.as_i64()) {
            inf_props.insert("priority".to_string(), Value::Int(pri));
        }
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
            properties: inf_props,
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
            topic: Some(raw_topic.unwrap_or_else(|| UNSORTED_TOPIC.to_string())),
        };
        let a = db
            .commit_assertion_with_memory(prop, meta, Role::Owner, &agent)
            .map_err(format_commit_fix_hint)?;
        let mut superseded_old = None;
        let mut replaced_claim_ids: Vec<String> = Vec::new();
        for old_id in explicit_replaces.into_iter().chain(prior_same_ea) {
            if old_id != a.id && !replaced_claim_ids.contains(&old_id) {
                if db.maintain_replace(&old_id, &a.id, Role::Owner, &agent).is_ok() {
                    replaced_claim_ids.push(old_id);
                }
            }
        }
        if let Some((old_id, _, _)) = near_dupe {
            if old_id != a.id {
                if !replaced_claim_ids.contains(&old_id) {
                    let _ = db.maintain_replace(&old_id, &a.id, Role::Owner, &agent);
                    replaced_claim_ids.push(old_id.clone());
                }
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
            m.insert(
                "grounding_status".to_string(),
                Json::str(mcp_grounding_status(&a)),
            );
            if !replaced_claim_ids.is_empty() {
                m.insert(
                    "replaced_claim_ids".to_string(),
                    Json::Array(replaced_claim_ids.into_iter().map(Json::str).collect()),
                );
            }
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

    let mut props = BTreeMap::from([("session_id".to_string(), Value::Str(session_id.clone()))]);
    if let Some(pri) = args.get("priority").and_then(|v| v.as_i64()) {
        props.insert("priority".to_string(), Value::Int(pri));
    }
    let is_declared_ev = ev_type == EvidenceType::Declared
        || evidence_arg == Some(EvidenceLevel::Declared);
    let (eff_ttl, eff_half_life) = if is_unsorted_topic && !is_declared_ev && ttl_arg.is_none() {
        props.insert(UNSORTED_DEFAULT_TTL_PROP.to_string(), Value::Bool(true));
        (
            Some(DEFAULT_UNSORTED_TTL_MS),
            Some(DEFAULT_UNSORTED_HALF_LIFE_MS),
        )
    } else {
        (ttl_arg, ttl_arg.map(|t| (t / 2).max(1)))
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
        properties: props,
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
        ttl_ms: eff_ttl,
        half_life_ms: eff_half_life,
        topic: Some(raw_topic.unwrap_or_else(|| UNSORTED_TOPIC.to_string())),
    };
    let a = db
        .commit_assertion_with_memory(prop, meta, effective_role, &agent)
        .map_err(format_commit_fix_hint)?;
    let mut superseded_old = None;
    let mut replaced_claim_ids: Vec<String> = Vec::new();
    for old_id in explicit_replaces.into_iter().chain(prior_same_ea) {
        if old_id != a.id && !replaced_claim_ids.contains(&old_id) {
            if db.maintain_replace(&old_id, &a.id, Role::Owner, &agent).is_ok() {
                replaced_claim_ids.push(old_id);
            }
        }
    }
    if let Some((old_id, _, _)) = near_dupe {
        if old_id != a.id {
            if !replaced_claim_ids.contains(&old_id) {
                let _ = db.maintain_replace(&old_id, &a.id, Role::Owner, &agent);
                replaced_claim_ids.push(old_id.clone());
            }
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
        m.insert(
            "grounding_status".to_string(),
            Json::str(mcp_grounding_status(&a)),
        );
        if !replaced_claim_ids.is_empty() {
            m.insert(
                "replaced_claim_ids".to_string(),
                Json::Array(replaced_claim_ids.into_iter().map(Json::str).collect()),
            );
        }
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

/// Atomically correct/edit a single claim by ID, preserving immutable Merkle history via
/// `maintain_replace` so two sessions sharing one store never need to rebuild from a text file!
fn dispatch_witness_update(
    db: &mut WitnessDB,
    args: &Json,
    policy: &McpPolicy,
) -> Result<Json, String> {
    let raw_id = req_arg_str(args, "claim_id")?;
    let raw_claim = req_arg_str(args, "claim")?.trim().to_string();
    if raw_claim.is_empty() {
        return Err("Fix: claim cannot be empty.".to_string());
    }

    let role = policy.pinned_role.unwrap_or(Role::Contributor);
    let agent = args
        .get("agent")
        .or_else(|| args.get("author"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| policy.agent.clone());

    db.refresh_from_disk()?;
    let old = {
        let tree = db.current_tree()?;
        let resolved_id = crate::memory::resolve_claim_id_in_tree(&tree, &raw_id)?
            .ok_or_else(|| format!("claim '{}' not found", raw_id))?;
        crate::engine::resolver::load_assertion(&tree, &resolved_id)?
            .ok_or_else(|| format!("claim '{}' not found", resolved_id))?
    };

    let old_ev = old.effective_epistemic_state(crate::storage::repo::now_ms()).evidence;
    if role == Role::Contributor
        && (old_ev == EvidenceLevel::Declared
            || old.effective_evidence_type() == EvidenceType::Declared)
    {
        return Err(
            "role violation: Contributor cannot modify a declared human invariant (requires --role reviewer or owner)"
                .to_string(),
        );
    }

    let matcher = IgnoreMatcher::load_for_dir(policy.repo_dir.as_deref().or_else(|| db.repo().root_dir()));
    let mut security_warnings: Vec<String> = Vec::new();
    let claim_red = redact_secrets(&raw_claim);
    if claim_red.had_secrets {
        security_warnings.extend(claim_red.findings);
    }
    let claim = claim_red.sanitized;

    let new_quote = args
        .get("source_quote")
        .or_else(|| args.get("quote"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| old.grounding.quote_text().map(|s| s.to_string()));
    if let Some(ref q) = new_quote {
        let q_red = redact_secrets(q);
        if q_red.had_secrets {
            return Err(format!(
                "BLOCKED (secret-guard): source_quote contained sensitive secret material ({}).",
                q_red.findings.join(", ")
            ));
        }
    }

    let mut source_ids = old.source_ids.clone();
    if let Some(sp) = args
        .get("source_path")
        .or_else(|| args.get("source_ref"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(pat) = matcher.matched_pattern(sp) {
            return Err(format!(
                "BLOCKED (.witnessignore): refusing ignored/secret path '{}' (rule '{}').",
                sp, pat
            ));
        }
        let resolved_src =
            resolve_or_ingest_source_path(db, sp, policy.repo_dir.as_deref(), role, &agent)?;
        source_ids = vec![resolved_src];
    }

    let value = match args.get("value") {
        Some(v) if !matches!(v, Json::Null) => Value::from_json(v)?,
        _ => Value::Str(claim.clone()),
    };
    let mut props = old.properties.clone();
    props.insert("updated_from_claim".to_string(), Value::Str(old.id.clone()));
    if let Some(reason) = args.get("reason").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
        props.insert("update_reason".to_string(), Value::Str(reason.trim().to_string()));
    }
    if let Some(pri) = args.get("priority").and_then(|v| v.as_i64()) {
        props.insert("priority".to_string(), Value::Int(pri));
    }

    let topic_str = args
        .get("topic")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| old.effective_topic().to_string());

    let has_quote_and_src = new_quote.is_some() && !source_ids.is_empty();
    let (lane, grounding, effective_role) = if has_quote_and_src {
        (
            CommitLane::Lane1Autonomous,
            EvidenceGrounding::FullQuote {
                quote: new_quote.unwrap(),
                source_line: format!("Source: {:?}", source_ids),
            },
            role,
        )
    } else {
        (
            CommitLane::Lane0Axiomatic,
            EvidenceGrounding::Axiomatic {
                event_ref: format!("update:{}:{}", old.id, agent),
            },
            Role::Owner,
        )
    };

    let prop = ProposalInput {
        entity: old.entity.clone(),
        attribute: old.attribute.clone(),
        value,
        polarity: Polarity::Positive,
        claim,
        particulars: old.particulars.clone(),
        kind: old.kind.clone(),
        provenance: if has_quote_and_src {
            Provenance::Recorded
        } else {
            Provenance::Reported
        },
        grounding,
        source_ids,
        source_date: old.clocks.source_date.clone(),
        source_timestamp: old.source_timestamp.clone(),
        feature_version: old.feature_version.clone(),
        valid_window: ValidWindow::default(),
        properties: props,
        key_spec: old.key_spec.clone(),
        derived_from: old.derived_from.clone(),
        confidentiality: old.confidentiality.clone(),
        lane,
        hedged: TriState::AttestedFalse {
            by: agent.clone(),
            at: "witness_update".to_string(),
        },
        approval_id: None,
    };
    let meta = MemoryMeta {
        evidence: Some(if has_quote_and_src {
            EvidenceLevel::Verified
        } else {
            old_ev
        }),
        freshness: None,
        agreement: None,
        lifecycle: None,
        evidence_type: Some(old.effective_evidence_type()),
        source_trust: Some(old.effective_source_trust()),
        watch_globs: old.watch_globs.clone(),
        git_branch: old.git_branch.clone(),
        env: old.env.clone(),
        scope: old.memory_scope.clone(),
        tier: Some(old.effective_tier()),
        ttl_ms: old.ttl_ms,
        half_life_ms: old.half_life_ms,
        topic: Some(topic_str),
    };
    let updated = db
        .commit_assertion_with_memory(prop, meta, effective_role, &agent)
        .map_err(format_commit_fix_hint)?;
    let _ = db.maintain_replace(&old.id, &updated.id, Role::Owner, &agent);

    let sid = args
        .get("session_id")
        .and_then(|v| v.as_str())
        .unwrap_or(&policy.session_id);
    let _ = record_session_compliance(
        db.repo().root_dir(),
        sid,
        &agent,
        updated.git_branch.as_deref(),
        ComplianceDelta {
            claims_written_inc: 1,
            ..Default::default()
        },
    );

    let mut out = updated.to_json();
    if let Json::Object(ref mut m) = out {
        m.insert(
            "grounding_status".to_string(),
            Json::str(mcp_grounding_status(&updated)),
        );
        m.insert(
            "replaced_claim_ids".to_string(),
            Json::Array(vec![Json::str(old.id)]),
        );
        if !security_warnings.is_empty() {
            m.insert(
                "security_warnings".to_string(),
                Json::Array(security_warnings.into_iter().map(Json::str).collect()),
            );
        }
    }
    Ok(out)
}

fn mcp_grounding_status(a: &crate::model::Assertion) -> &'static str {
    let st = a.effective_epistemic_state(crate::storage::repo::now_ms());
    if st.evidence == EvidenceLevel::Declared {
        return "human_declared";
    }
    if st.evidence == EvidenceLevel::Inferred {
        return if !a.derived_from.is_empty() {
            "derived_from_claims"
        } else {
            "inferred_unquoted"
        };
    }
    if a.effective_evidence_type() == EvidenceType::Structural {
        return "structural_watch";
    }
    if a.grounding.quote_text().is_some() {
        if a.source_ids.iter().any(|s| s.starts_with("repo:")) {
            return "quote_matches_repo_file";
        }
        return "quote_matches_saved_text";
    }
    "quote_matches_saved_text"
}

fn parse_str_or_array(args: &Json, keys: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for key in keys {
        if let Some(v) = args.get(key) {
            match v {
                Json::Str(s) => {
                    for part in s.split(',').map(str::trim).filter(|x| !x.is_empty()) {
                        if !out.iter().any(|x| x == part) {
                            out.push(part.to_string());
                        }
                    }
                }
                Json::Array(arr) => {
                    for item in arr {
                        if let Some(s) = item.as_str().map(str::trim).filter(|x| !x.is_empty()) {
                            if !out.iter().any(|x| x == s) {
                                out.push(s.to_string());
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    out
}

fn find_active_same_ea_ids(
    db: &mut WitnessDB,
    entity: &str,
    attribute: &str,
    scope: Option<&str>,
    git_branch: Option<&str>,
    env: Option<&str>,
    caller_role: Role,
) -> Result<Vec<String>, String> {
    db.refresh_from_disk()?;
    let tree = db.current_tree()?;
    let now = crate::storage::repo::now_ms();
    let prefix = format!("idx/ea/{}\0{}\0", entity, attribute);
    let want_scope_kind = scope.and_then(|s| ScopeKind::parse(s).ok());
    let mut matches = Vec::new();
    for (k, _) in tree.scan_prefix(prefix.as_bytes())? {
        if let Some(aid_b) = k.strip_prefix(prefix.as_bytes()) {
            let aid = String::from_utf8_lossy(aid_b).to_string();
            let Some(a) = crate::engine::resolver::load_assertion(&tree, &aid)? else {
                continue;
            };
            let st = a.effective_epistemic_state(now);
            if a.status != Status::InEffect || st.lifecycle != LifecycleState::Active {
                continue;
            }
            // Protect declared human invariants from Contributor overwrites!
            if caller_role == Role::Contributor
                && (a.effective_evidence_type() == EvidenceType::Declared
                    || st.evidence == EvidenceLevel::Declared)
            {
                continue;
            }
            // Never replace claims from a different Git branch or runtime environment!
            if a.git_branch.as_deref().unwrap_or("") != git_branch.unwrap_or("") {
                continue;
            }
            if !a
                .env
                .as_deref()
                .unwrap_or("")
                .eq_ignore_ascii_case(env.unwrap_or(""))
            {
                continue;
            }
            // Match within the same scope tier (or exact scope string)
            let scope_matches = match (scope, a.memory_scope.as_deref()) {
                (None, None) => true,
                (Some(ws), Some(cs)) => {
                    ws == cs
                        || want_scope_kind.is_some()
                            && want_scope_kind == ScopeKind::parse(cs).ok()
                }
                _ => false,
            };
            if scope_matches {
                matches.push(aid);
            }
        }
    }
    Ok(matches)
}

fn find_active_near_duplicate(
    db: &mut WitnessDB,
    claim_text: &str,
    explicit_ea: Option<(&str, &str)>,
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
        // Never fuzzy-collapse distinct explicitly named `(entity, attribute)` keys (e.g. `pin:r01` vs `pin:r02`)!
        if let Some((want_e, want_a)) = explicit_ea {
            if !a.entity.starts_with("mem:")
                && (a.entity != want_e || a.attribute != want_a)
            {
                continue;
            }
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
        // Only apply numeric value-correction heuristic on non-Declared claims (so separate numbered
        // human rules never overwrite each other; use `witness_update` or same entity+attr for rules).
        let value_correction =
            st.evidence != EvidenceLevel::Declared && is_short_value_correction(claim_text, &a.claim);
        let eff_sim = if value_correction { sim.max(0.85) } else { sim };
        if eff_sim >= 0.72 {
            let replace_best = best.as_ref().map(|b| eff_sim > b.0).unwrap_or(true);
            if replace_best {
                best = Some((eff_sim, a.id.clone(), st.evidence, a.to_json()));
            }
        }
    }
    Ok(best.map(|(_, id, ev, j)| (id, ev, j)))
}

/// Detect short value corrections like `"port is 3000"` -> `"port is 4000"` or
/// `"timeout is 15s"` -> `"timeout is 30s"` where the non-numeric words match almost identically
/// while only a numeric literal changed!
fn is_short_value_correction(a: &str, b: &str) -> bool {
    let words_a: Vec<String> = a
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(|w| w.to_ascii_lowercase())
        .collect();
    let words_b: Vec<String> = b
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(|w| w.to_ascii_lowercase())
        .collect();
    if words_a.is_empty() || words_b.is_empty() || words_a.len() > 14 || words_b.len() > 14 {
        return false;
    }
    let has_num = |ws: &[String]| ws.iter().any(|w| w.chars().any(|c| c.is_ascii_digit()));
    if !has_num(&words_a) || !has_num(&words_b) {
        return false;
    }
    let non_num_a: std::collections::HashSet<&str> = words_a
        .iter()
        .filter(|w| !w.chars().any(|c| c.is_ascii_digit()))
        .map(|s| s.as_str())
        .collect();
    let non_num_b: std::collections::HashSet<&str> = words_b
        .iter()
        .filter(|w| !w.chars().any(|c| c.is_ascii_digit()))
        .map(|s| s.as_str())
        .collect();
    if non_num_a.len() < 2 || non_num_b.len() < 2 {
        return false;
    }
    let inter = non_num_a.intersection(&non_num_b).count();
    let union = non_num_a.union(&non_num_b).count();
    inter >= 2 && (inter as f64 / union.max(1) as f64) >= 0.85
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
            "Call FIRST before grepping >2 files or making architectural assumptions. Single required arg: query (auto-defaults scopes, 1200-token budget, and current git_branch server-side; optional topic/topics filter). Returns pinned invariants, verified repo facts, stale/disputed warnings, and an explainable RecallReceipt — cheaper and faster than re-reading the repo.",
            vec![
                ("query", "string"),
                ("topic", "string"),
                ("topics", "array"),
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
            "Call when a test, quote, or human decision proves a repo fact. Minimal args: claim + optional topic/source_quote/source_path/evidence_type/replaces (omitting topic assigns temporary unsorted bucket with 7d TTL; updating same entity+attribute or passing replaces supersedes old fact cleanly). Returns a 1-line fix hint if a quote is missing on a non-inferred claim.",
            vec![
                ("claim", "string"),
                ("topic", "string"),
                ("replaces", "array"),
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
                ("priority", "integer"),
                ("git_branch", "string"),
                ("env", "string"),
                ("ttl_ms", "integer"),
                ("allow_conflict", "boolean"),
                ("session_id", "string"),
            ],
            vec!["claim"],
        ),
        tool(
            "witness_update",
            "Correct or edit a single existing claim by claim_id in one atomic step (creates a new revision and supersedes the old claim cleanly, preserving full Merkle history with zero contradictions).",
            vec![
                ("claim_id", "string"),
                ("claim", "string"),
                ("value", "string"),
                ("topic", "string"),
                ("source_quote", "string"),
                ("source_path", "string"),
                ("priority", "integer"),
                ("reason", "string"),
                ("session_id", "string"),
            ],
            vec!["claim_id", "claim"],
        ),
        tool(
            "witness_topics",
            "List active free-form topics (plus temporary unsorted bucket) with active, verified, declared, stale, expired, and disputed counts.",
            vec![("mounts", "array"), ("as_of_ms", "integer")],
            vec![],
        ),
        tool(
            "witness_recategorize",
            "File an unsorted or existing claim into a normalized free-form topic slug in one step (reuses obvious existing slug matches and clears temporary unsorted TTL).",
            vec![
                ("claim_id", "string"),
                ("topic", "string"),
                ("mount", "string"),
                ("mounts", "array"),
            ],
            vec!["claim_id", "topic"],
        ),
        tool(
            "witness_activity",
            "Read the Layer 3 compact cross-harness recent activity digest (last N sessions across Claude, Codex, Cursor, Antigravity: files edited, test pass/fail, short error tails).",
            vec![("limit", "integer")],
            vec![],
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
            "Commit or update an assertion with role separation, quote verification, optional free-form topic (defaults to unsorted with 7d TTL), automatic replacement of prior same-key claims (or explicit replaces), 4-axis epistemic state, evidence_type, watch_globs, git_branch, env, scope, tier, and TTL/half-life decay.",
            vec![
                ("entity", "string"),
                ("attribute", "string"),
                ("value", "string"),
                ("claim", "string"),
                ("topic", "string"),
                ("replaces", "array"),
                ("replace_existing", "boolean"),
                ("allow_conflict", "boolean"),
                ("lane", "string"),
                ("role", "string"),
                ("quote", "string"),
                ("source_ids", "array"),
                ("derived_from", "array"),
                ("label", "string"),
                ("scope", "string"),
                ("tier", "string"),
                ("priority", "integer"),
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
            "Explainable 5-bucket token-budgeted recall (RECALL ... FIT <N> TOKENS): returns pinned, verified, historical, disputes, and session buckets + compact RecallReceipt (tokens per bucket, omitted counts, stale_excluded explanations, selection_reasons) strictly within token_budget. Supports optional topic/topics filtering.",
            vec![
                ("query", "string"),
                ("topic", "string"),
                ("topics", "array"),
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
