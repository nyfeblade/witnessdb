//! Native JSON-RPC 2.0 Model Context Protocol (MCP) Server over stdio (`witness mcp`).
//!
//! Allows any MCP-capable AI agent to query WitnessDB with epistemic verdicts,
//! proof witnesses, counterfactual overlays, O(1) sandboxed branches, lazy crystallization,
//! and causal lineage traces directly.

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};

use crate::engine::{AggOp, ProposalInput, QueryContext, WitnessDB};
use crate::json::Json;
use crate::model::{
    CommitLane, Confidentiality, EvidenceGrounding, Label, Polarity, Provenance, Role, SourceType,
    TriState, ValidWindow, Value,
};
use crate::query::execute_wql;

pub fn run_mcp_stdio(db: &mut WitnessDB) -> Result<(), String> {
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
        if let Some(resp) = handle_rpc(db, &req) {
            writeln!(stdout, "{}", resp.to_compact_string()).map_err(|e| e.to_string())?;
            stdout.flush().map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

pub fn handle_rpc(db: &mut WitnessDB, req: &Json) -> Option<Json> {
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
            match dispatch_tool(db, tool_name, &args) {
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

fn dispatch_tool(db: &mut WitnessDB, name: &str, args: &Json) -> Result<Json, String> {
    match name {
        "wql" => {
            let query = req_arg_str(args, "query")?;
            let out = execute_wql(db, &query)?;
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
            let role = Role::parse(
                args.get("role")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Contributor"),
            )?;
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
            let a = db
                .commit_assertion(input, role, author)
                .map_err(|e| e.to_string())?;
            Ok(a.to_json())
        }
        "ingest_source" => {
            let name = req_arg_str(args, "name")?;
            let url = args.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let body = args.get("body").and_then(|v| v.as_str());
            let source_type = SourceType::parse(
                args.get("source_type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("official_doc"),
            )?;
            let conf = match args.get("label").and_then(|v| v.as_str()) {
                Some(l) => Confidentiality::single(Label::parse(l)?),
                None => Confidentiality::public(),
            };
            let src = db
                .register_source(
                    &name,
                    url,
                    source_type,
                    None,
                    args.get("source_date")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string()),
                    body.map(|s| s.as_bytes()),
                    conf,
                    Role::Reviewer,
                    "mcp-reviewer",
                )
                .map_err(|e| e.to_string())?;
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
                    let source = req_arg_str(args, "branch")?;
                    let target = args.get("into").and_then(|v| v.as_str());
                    let rep = db.merge_branch(&source, target, "mcp", Role::Owner)?;
                    Ok(rep.to_json())
                }
                "list" => Ok(Json::Array(
                    db.list_branches()
                        .into_iter()
                        .map(|(b, h)| {
                            Json::obj(vec![
                                ("branch", Json::str(b)),
                                ("commit", Json::str(h.to_hex())),
                            ])
                        })
                        .collect(),
                )),
                other => Err(format!("unknown branch_op action '{}'", other)),
            }
        }
        "trace_lineage" => {
            let id = req_arg_str(args, "id")?;
            Ok(db.trace(&id)?.to_json())
        }
        "list_gaps" => {
            let gaps = db.list_gaps()?;
            Ok(Json::Array(gaps.iter().map(|g| g.to_json()).collect()))
        }
        other => Err(format!("unknown tool '{}'", other)),
    }
}

fn tool_catalog() -> Json {
    let tool = |name: &str, desc: &str, props: Vec<(&str, &str)>, req: Vec<&str>| {
        let mut pmap = BTreeMap::new();
        for (k, ty) in props {
            pmap.insert(k.to_string(), Json::obj(vec![("type", Json::str(ty))]));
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
            "Open-world epistemic boolean query returning YES/NO/DISPUTED/HEDGED/NOT_STATED/HYPOTHETICAL plus proof witness.",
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
            "Commit an assertion on Lane 0/1/2 with role separation, quote verification, and confidentiality lattice checks.",
            vec![
                ("entity", "string"),
                ("attribute", "string"),
                ("value", "string"),
                ("lane", "string"),
                ("role", "string"),
                ("quote", "string"),
                ("label", "string"),
            ],
            vec!["entity", "attribute", "value"],
        ),
        tool(
            "ingest_source",
            "Store a content-addressed raw document in CAS and index it into transactional BM25.",
            vec![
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
