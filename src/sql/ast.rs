//! AST for WitnessDB v3 SQL (standard PostgreSQL subset + additive v2 extensions).

use crate::relational::{Cell, ColumnDef, IvmAggKind, LensOp, Scalar, WorldMode};

#[derive(Clone, Debug)]
pub enum SqlStmt {
    CreateTable {
        name: String,
        columns: Vec<ColumnDef>,
        pk_index: usize,
        world_mode: WorldMode,
    },
    CreateIndex {
        table: String,
        column: String,
    },
    AlterEvolve {
        table: String,
        lens: LensOp,
    },
    CreateIncrementalView {
        name: String,
        query: SelectQuery,
    },
    CreateInvariant {
        name: String,
        view_name: String,
        min_sum: Option<f64>,
        max_sum: Option<f64>,
        max_count: Option<i64>,
    },
    Insert {
        table: String,
        columns: Option<Vec<String>>,
        rows: Vec<Vec<Cell>>,
        valid_from: Option<i64>,
        valid_to: Option<i64>,
        label: Option<String>,
    },
    Update {
        table: String,
        assignments: Vec<(String, Cell)>,
        where_expr: Option<Expr>,
    },
    Delete {
        table: String,
        where_expr: Option<Expr>,
    },
    Select(SelectQuery),
    Explain(SelectQuery),
    Begin,
    Commit,
    Rollback,
    CreateBranch {
        name: String,
        from: Option<String>,
    },
    UseBranch {
        name: String,
    },
    MergeBranch {
        source: String,
        target: Option<String>,
    },
    DiffBranch {
        base: String,
        head: String,
    },
    ShowBranches,
    ShowTables,
    ShowViews,
    SetSession {
        key: String,
        value: String,
    },
    Checkpoint,
    VacuumGc {
        keep_history: bool,
    },
    /// Unified v1/v3 SQL seam: transactional BM25 search over sources & assertions.
    SearchBm25 {
        query: String,
        limit: usize,
    },
    /// Unified v1/v3 SQL seam: 5-stage epistemic proof witness query with resolved SourceRefs.
    Witness {
        entity: String,
        attribute: String,
        as_of_date: Option<String>,
    },
    /// Unified v1/v3 SQL seam: bounded BFS graph walk over `idx/dep/*`, `idx/conf/*`, `idx/repl_by/*`.
    GraphWalk {
        start_id: String,
        max_hops: usize,
        max_nodes: usize,
    },
    /// Pillar 1 ("Git for Truth"): register canonical `SourceRef` artifact + BM25 index.
    RegisterSource {
        source_ref: String,
        name: Option<String>,
        body: String,
        encrypt_subject: Option<String>,
    },
    /// Pillar 1 ("Git for Truth"): commit or propose (Lane 2) an epistemic assertion.
    ProposeAssertion {
        entity: String,
        attribute: String,
        value: Scalar,
        claim: Option<String>,
        source_ref: Option<String>,
        quote: Option<String>,
        derived_from: Vec<String>,
        lane: u8,
        scope: Option<String>,
        tier: Option<String>,
        ttl_ms: Option<u64>,
        half_life_ms: Option<u64>,
        evidence: Option<String>,
        evidence_type: Option<String>,
        watch_globs: Vec<String>,
        git_branch: Option<String>,
        env: Option<String>,
        topic: Option<String>,
        priority: Option<i64>,
        replaces: Vec<String>,
    },
    /// Atomically correct/edit a single claim by ID, superseding the old revision cleanly.
    UpdateClaim {
        claim_id: String,
        claim: String,
        value: Option<Scalar>,
        topic: Option<String>,
        quote: Option<String>,
        source_ref: Option<String>,
        priority: Option<i64>,
    },
    /// Native Memory-State Engine: token-budgeted recall (`RECALL '...' [TOPIC '...'] [SCOPES ...] [MOUNTS ...] [BRANCH ...] [ENV ...] [HOPS n] FIT <N> TOKENS`).
    Recall {
        query: String,
        scopes: Vec<String>,
        topics: Vec<String>,
        mounts: Vec<String>,
        git_branch: Option<String>,
        env: Option<String>,
        hop_depth: usize,
        token_budget: usize,
        as_of_ms: Option<u64>,
        include_shadowed: bool,
    },
    /// Native Memory-State Engine: file a claim into a normalized free-form topic in one step (`RECATEGORIZE [CLAIM] '<id>' [TO] '<topic>'`).
    RecategorizeClaim {
        claim_id: String,
        topic: String,
    },
    /// Native Memory-State Engine: explicit upward promotion (`PROMOTE CLAIM '<id>' TO '<scope>'`).
    PromoteClaim {
        claim_id: String,
        target_scope: String,
        from_mount: Option<String>,
        mounts: Vec<String>,
    },
    ShowProposals,
    AcceptProposal {
        id: String,
        hedged: bool,
    },
    RejectProposal {
        id: String,
        reason: String,
    },
    /// Pillar 2 (Live Self-Consistent World Model): supersede source & ripple causal taint!
    SupersedeSource {
        old_id: String,
        new_ref: String,
        body: String,
    },
    ResolveRecheck {
        id: String,
        verdict: String,
        reason: String,
    },
    WorldHealth {
        as_of_date: Option<String>,
    },
    /// Pillar 3 (Auditable AI System of Record): cryptographic Forensic Audit Certificate!
    AuditBelief {
        entity: String,
        attribute: String,
        as_of_commit: Option<String>,
        valid_date: Option<String>,
    },
    /// Pillar 3 (GDPR): per-subject envelope crypto-shredding!
    ShredSubject {
        subject: String,
    },
    ShowMetrics,
    /// Per-session compliance telemetry (recalled_count, claims_written, stale_flags_seen, handoff_written).
    ShowSessions,
    /// Active free-form topic counts + stale/expired/disputed counts (including `unsorted` bucket).
    ShowTopics {
        as_of_ms: Option<u64>,
    },
    /// Layer 3 compact cross-harness recent activity digest across all agents.
    ShowActivity {
        limit: usize,
    },
}

#[derive(Clone, Debug)]
pub struct SelectQuery {
    pub items: Vec<SelectItem>,
    pub from_table: Option<String>,
    pub from_alias: Option<String>,
    pub as_of_commit: Option<String>,
    pub at_valid_ts: Option<i64>,
    pub joins: Vec<JoinClause>,
    pub where_expr: Option<Expr>,
    pub group_by: Vec<String>,
    pub order_by: Vec<OrderSpec>,
    pub vector_order: Option<(String, Vec<f32>)>,
    pub limit: Option<usize>,
}

#[derive(Clone, Debug)]
pub enum SelectItem {
    Wildcard,
    Column {
        table: Option<String>,
        name: String,
        alias: Option<String>,
    },
    Aggregate {
        kind: IvmAggKind,
        col: Option<String>, // None for COUNT(*)
        alias: Option<String>,
    },
    FuncCall {
        name: String,
        alias: Option<String>,
    },
    Literal {
        val: Scalar,
        alias: Option<String>,
    },
}

#[derive(Clone, Debug)]
pub struct JoinClause {
    pub table: String,
    pub alias: Option<String>,
    pub left_table: Option<String>,
    pub left_col: String,
    pub right_table: Option<String>,
    pub right_col: String,
}

#[derive(Clone, Debug)]
pub struct OrderSpec {
    pub col: String,
    pub desc: bool,
}

#[derive(Clone, Debug)]
pub enum Expr {
    Col { table: Option<String>, name: String },
    Lit(Scalar),
    BinOp { left: Box<Expr>, op: BinOp, right: Box<Expr> },
    Between { expr: Box<Expr>, lo: Scalar, hi: Scalar },
    InList { expr: Box<Expr>, items: Vec<Scalar> },
    IsState { expr: Box<Expr>, state: EpistemicTest, negated: bool },
    Not(Box<Expr>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinOp {
    Eq,
    Neq,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    Like,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EpistemicTest {
    Null,
    Unknown,
    Disputed,
    Provisional,
    Refuted,
}
