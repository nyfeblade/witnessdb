//! WitnessDB: A causal, epistemic, content-addressed Prolly-tree database engine.

pub mod bench;
pub mod demo;
pub mod engine;
pub mod hash;
pub mod json;
pub mod mcp;
pub mod model;
pub mod pgwire;
pub mod query;
pub mod relational;
pub mod sql;
pub mod storage;
pub mod unified;

pub use engine::{
    EdgeKind, GraphEdge, GraphNode, GraphWalkOptions, GraphWalkResult, ProposalInput, QueryContext,
    WitnessDB,
};
pub use model::{ResolvedSourceRef, SourceRef};
pub use pgwire::{PgWireClient, PgWireServer};
pub use query::{execute_wql, parse_wql, QueryOutput};
pub use relational::{ConcurrentRelationalDB, RelationalDB, SessionState};
pub use sql::{execute_sql, SqlError, SqlResultSet};
pub use unified::{ProofBundle, WitnessHarness};
