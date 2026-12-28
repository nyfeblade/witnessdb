//! Bounded Deterministic Graph-Walk Helper over Epistemic Indexes (`idx/dep/*`, `idx/conf/*`, `idx/repl_by/*`).
//!
//! Performs deterministic BFS up to `(max_hops, max_nodes)` for 1–2 hop context packing
//! without requiring recursive SQL CTEs, automatically enforcing confidentiality clearance.

use std::collections::{BTreeSet, VecDeque};

use crate::engine::resolver::load_assertion;
use crate::json::Json;
use crate::model::{Clearance, Status, Value};
use crate::storage::ProllyTree;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EdgeKind {
    /// Upstream -> Downstream derivation (`idx/dep/<from>\0<to>`)
    DerivedBy,
    /// Downstream -> Upstream premise (`Assertion.derived_from`)
    DependsOn,
    /// Symmetric conflict edge (`idx/conf/<from>\0<to>`)
    ConflictsWith,
    /// Forward supersession (`idx/repl_by/<old>\0<new>`)
    ReplacedBy,
    /// Reverse supersession (`Assertion.replaces`)
    Replaces,
}

impl EdgeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            EdgeKind::DerivedBy => "derived_by",
            EdgeKind::DependsOn => "depends_on",
            EdgeKind::ConflictsWith => "conflicts_with",
            EdgeKind::ReplacedBy => "replaced_by",
            EdgeKind::Replaces => "replaces",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct GraphEdge {
    pub from: String,
    pub to: String,
    pub kind: EdgeKind,
}

impl GraphEdge {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("from", Json::str(&self.from)),
            ("kind", Json::str(self.kind.as_str())),
            ("to", Json::str(&self.to)),
        ])
    }
}

#[derive(Clone, Debug)]
pub struct GraphNode {
    pub id: String,
    pub hop: usize,
    pub entity: String,
    pub attribute: String,
    pub value: Value,
    pub claim: String,
    pub status: Status,
    pub source_ids: Vec<String>,
    pub quote: Option<String>,
    pub premise_tainted: Option<String>,
    pub discovered_via: Option<GraphEdge>,
}

impl GraphNode {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("attribute", Json::str(&self.attribute)),
            ("claim", Json::str(&self.claim)),
            (
                "discovered_via",
                self.discovered_via
                    .as_ref()
                    .map(|e| e.to_json())
                    .unwrap_or(Json::Null),
            ),
            ("entity", Json::str(&self.entity)),
            ("hop", Json::Int(self.hop as i64)),
            ("id", Json::str(&self.id)),
            (
                "premise_tainted",
                self.premise_tainted
                    .as_deref()
                    .map(Json::str)
                    .unwrap_or(Json::Null),
            ),
            (
                "quote",
                self.quote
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
        ])
    }
}

#[derive(Clone, Debug)]
pub struct GraphWalkOptions {
    pub max_hops: usize,
    pub max_nodes: usize,
    /// Empty means traverse all edge kinds (`DerivedBy`, `DependsOn`, `ConflictsWith`, `ReplacedBy`, `Replaces`).
    pub allowed_edges: Vec<EdgeKind>,
    pub clearance: Clearance,
    pub include_evidence: bool,
}

impl Default for GraphWalkOptions {
    fn default() -> Self {
        Self {
            max_hops: 2,
            max_nodes: 32,
            allowed_edges: Vec::new(),
            clearance: Clearance::admin(),
            include_evidence: true,
        }
    }
}

impl GraphWalkOptions {
    pub fn bounded(max_hops: usize, max_nodes: usize) -> Self {
        Self {
            max_hops,
            max_nodes: max_nodes.max(1),
            ..Self::default()
        }
    }

    pub fn allows(&self, kind: EdgeKind) -> bool {
        self.allowed_edges.is_empty() || self.allowed_edges.contains(&kind)
    }
}

#[derive(Clone, Debug)]
pub struct GraphWalkResult {
    pub seeds: Vec<String>,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub max_hops_reached: usize,
    pub truncated: bool,
}

impl GraphWalkResult {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            (
                "edges",
                Json::Array(self.edges.iter().map(|e| e.to_json()).collect()),
            ),
            ("max_hops_reached", Json::Int(self.max_hops_reached as i64)),
            (
                "nodes",
                Json::Array(self.nodes.iter().map(|n| n.to_json()).collect()),
            ),
            (
                "seeds",
                Json::Array(self.seeds.iter().map(Json::str).collect()),
            ),
            ("truncated", Json::Bool(self.truncated)),
        ])
    }
}

/// Inspect all direct 1-hop causal, conflict, and supersession edges incident on `node_id`
/// (`idx/dep/*`, `idx/conf/*`, `idx/repl_by/*`, plus upstream `derived_from` and `replaces`).
pub fn edges_for_node(
    tree: &ProllyTree,
    node_id: &str,
    allowed: &[EdgeKind],
) -> Result<Vec<GraphEdge>, String> {
    let allow = |k: EdgeKind| allowed.is_empty() || allowed.contains(&k);
    let mut out: BTreeSet<GraphEdge> = BTreeSet::new();

    if allow(EdgeKind::DerivedBy) {
        let prefix = format!("idx/dep/{}\0", node_id);
        for (k, _) in tree.scan_prefix(prefix.as_bytes())? {
            if let Some(target) = k.strip_prefix(prefix.as_bytes()) {
                out.insert(GraphEdge {
                    from: node_id.to_string(),
                    to: String::from_utf8_lossy(target).to_string(),
                    kind: EdgeKind::DerivedBy,
                });
            }
        }
    }

    if allow(EdgeKind::ConflictsWith) {
        let prefix = format!("idx/conf/{}\0", node_id);
        for (k, _) in tree.scan_prefix(prefix.as_bytes())? {
            if let Some(target) = k.strip_prefix(prefix.as_bytes()) {
                out.insert(GraphEdge {
                    from: node_id.to_string(),
                    to: String::from_utf8_lossy(target).to_string(),
                    kind: EdgeKind::ConflictsWith,
                });
            }
        }
    }

    if allow(EdgeKind::ReplacedBy) {
        let prefix = format!("idx/repl_by/{}\0", node_id);
        for (k, _) in tree.scan_prefix(prefix.as_bytes())? {
            if let Some(target) = k.strip_prefix(prefix.as_bytes()) {
                out.insert(GraphEdge {
                    from: node_id.to_string(),
                    to: String::from_utf8_lossy(target).to_string(),
                    kind: EdgeKind::ReplacedBy,
                });
            }
        }
    }

    if allow(EdgeKind::DependsOn) || allow(EdgeKind::Replaces) {
        if let Some(a) = load_assertion(tree, node_id)? {
            if allow(EdgeKind::DependsOn) {
                for up in a.derived_from {
                    out.insert(GraphEdge {
                        from: node_id.to_string(),
                        to: up,
                        kind: EdgeKind::DependsOn,
                    });
                }
            }
            if allow(EdgeKind::Replaces) {
                for old in a.replaces {
                    out.insert(GraphEdge {
                        from: node_id.to_string(),
                        to: old,
                        kind: EdgeKind::Replaces,
                    });
                }
            }
        }
    }

    Ok(out.into_iter().collect())
}

/// Deterministic bounded BFS starting from `start_ids` across `idx/dep/*`, `idx/conf/*`,
/// and `idx/repl_by/*` (plus reverse `derived_from` / `replaces`), capped by `max_hops`
/// and `max_nodes` for fast 1–2 hop context packing.
pub fn walk_graph(
    tree: &ProllyTree,
    start_ids: &[&str],
    opts: &GraphWalkOptions,
) -> Result<GraphWalkResult, String> {
    let max_nodes = opts.max_nodes.max(1);
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut nodes: Vec<GraphNode> = Vec::new();
    let mut edge_set: BTreeSet<GraphEdge> = BTreeSet::new();
    let mut queue: VecDeque<(String, usize)> = VecDeque::new();
    let mut seeds: Vec<String> = Vec::new();
    let mut max_hops_reached = 0usize;
    let mut truncated = false;

    for &sid in start_ids {
        let id = sid.to_string();
        if !visited.insert(id.clone()) {
            continue;
        }
        let Some(a) = load_assertion(tree, &id)? else {
            continue;
        };
        if !opts.clearance.can_read(&a.confidentiality) {
            continue;
        }
        if nodes.len() >= max_nodes {
            truncated = true;
            break;
        }
        seeds.push(id.clone());
        nodes.push(GraphNode {
            id: a.id.clone(),
            hop: 0,
            entity: a.entity,
            attribute: a.attribute,
            value: a.value,
            claim: a.claim,
            status: a.status,
            source_ids: a.source_ids,
            quote: if opts.include_evidence {
                a.grounding.quote_text().map(|s| s.to_string())
            } else {
                None
            },
            premise_tainted: a.premise_tainted,
            discovered_via: None,
        });
        queue.push_back((id, 0));
    }

    while let Some((cur_id, cur_hop)) = queue.pop_front() {
        let incident = edges_for_node(tree, &cur_id, &opts.allowed_edges)?;
        for edge in incident {
            let next_id = edge.to.clone();
            if cur_hop >= opts.max_hops {
                if !visited.contains(&next_id) {
                    truncated = true;
                } else {
                    edge_set.insert(edge);
                }
                continue;
            }

            let Some(next_a) = load_assertion(tree, &next_id)? else {
                continue;
            };
            if !opts.clearance.can_read(&next_a.confidentiality) {
                continue;
            }

            if visited.contains(&next_id) {
                edge_set.insert(edge);
                continue;
            }

            if nodes.len() >= max_nodes {
                truncated = true;
                continue;
            }

            visited.insert(next_id.clone());
            let next_hop = cur_hop + 1;
            max_hops_reached = max_hops_reached.max(next_hop);
            edge_set.insert(edge.clone());
            nodes.push(GraphNode {
                id: next_a.id.clone(),
                hop: next_hop,
                entity: next_a.entity,
                attribute: next_a.attribute,
                value: next_a.value,
                claim: next_a.claim,
                status: next_a.status,
                source_ids: next_a.source_ids,
                quote: if opts.include_evidence {
                    next_a.grounding.quote_text().map(|s| s.to_string())
                } else {
                    None
                },
                premise_tainted: next_a.premise_tainted,
                discovered_via: Some(edge),
            });
            queue.push_back((next_id, next_hop));
        }
    }

    Ok(GraphWalkResult {
        seeds,
        nodes,
        edges: edge_set.into_iter().collect(),
        max_hops_reached,
        truncated,
    })
}
