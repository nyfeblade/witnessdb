//! Recursive-descent SQL parser for WitnessDB v3.

use crate::relational::{
    Cell, ColType, ColumnDef, ColumnMergeLaw, IvmAggKind, LensOp, Scalar, WorldMode,
};
use crate::sql::ast::{
    BinOp, EpistemicTest, Expr, JoinClause, OrderSpec, SelectItem, SelectQuery, SqlStmt,
};
use crate::sql::lexer::{tokenize_sql, SqlTok};

pub fn parse_sql(input: &str) -> Result<Vec<SqlStmt>, String> {
    let tokens = tokenize_sql(input)?;
    let mut p = Parser { tokens, pos: 0 };
    let mut stmts = Vec::new();
    while *p.peek() != SqlTok::Eof {
        while *p.peek() == SqlTok::Semi {
            p.next();
        }
        if *p.peek() == SqlTok::Eof {
            break;
        }
        stmts.push(p.parse_stmt()?);
        while *p.peek() == SqlTok::Semi {
            p.next();
        }
    }
    Ok(stmts)
}

struct Parser {
    tokens: Vec<SqlTok>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> &SqlTok {
        self.tokens.get(self.pos).unwrap_or(&SqlTok::Eof)
    }

    fn peek2(&self) -> &SqlTok {
        self.tokens.get(self.pos + 1).unwrap_or(&SqlTok::Eof)
    }

    fn next(&mut self) -> SqlTok {
        let t = self.peek().clone();
        if self.pos < self.tokens.len() {
            self.pos += 1;
        }
        t
    }

    fn is_kw(&self, kw: &str) -> bool {
        matches!(self.peek(), SqlTok::Ident(s) if s.eq_ignore_ascii_case(kw))
    }

    fn eat_kw(&mut self, kw: &str) -> bool {
        if self.is_kw(kw) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect_kw(&mut self, kw: &str) -> Result<(), String> {
        if self.eat_kw(kw) {
            Ok(())
        } else {
            Err(format!("expected SQL keyword '{}', found {:?}", kw, self.peek()))
        }
    }

    fn expect_tok(&mut self, expected: SqlTok) -> Result<(), String> {
        let got = self.next();
        if got == expected {
            Ok(())
        } else {
            Err(format!("expected {:?}, found {:?}", expected, got))
        }
    }

    fn expect_ident(&mut self) -> Result<String, String> {
        match self.next() {
            SqlTok::Ident(s) => Ok(s),
            other => Err(format!("expected identifier, found {:?}", other)),
        }
    }

    fn expect_string(&mut self) -> Result<String, String> {
        match self.next() {
            SqlTok::Str(s) | SqlTok::Ident(s) => Ok(s),
            other => Err(format!("expected string literal, found {:?}", other)),
        }
    }

    fn parse_stmt(&mut self) -> Result<SqlStmt, String> {
        let kw = match self.peek() {
            SqlTok::Ident(s) => s.to_ascii_uppercase(),
            other => return Err(format!("expected SQL statement, found {:?}", other)),
        };
        match kw.as_str() {
            "CREATE" => self.parse_create(),
            "ALTER" => self.parse_alter(),
            "INSERT" => self.parse_insert(),
            "UPDATE" => self.parse_update(),
            "DELETE" => self.parse_delete(),
            "SELECT" => Ok(SqlStmt::Select(self.parse_select()?)),
            "EXPLAIN" => {
                self.next();
                Ok(SqlStmt::Explain(self.parse_select()?))
            }
            "BEGIN" | "START" => {
                self.next();
                let _ = self.eat_kw("TRANSACTION");
                Ok(SqlStmt::Begin)
            }
            "COMMIT" => {
                self.next();
                let _ = self.eat_kw("TRANSACTION");
                Ok(SqlStmt::Commit)
            }
            "ROLLBACK" | "ABORT" => {
                self.next();
                let _ = self.eat_kw("TRANSACTION");
                Ok(SqlStmt::Rollback)
            }
            "USE" => {
                self.next();
                let _ = self.eat_kw("BRANCH");
                Ok(SqlStmt::UseBranch {
                    name: self.parse_branch_name()?,
                })
            }
            "MERGE" => {
                self.next();
                let _ = self.eat_kw("BRANCH");
                let source = self.parse_branch_name()?;
                let target = if self.eat_kw("INTO") {
                    Some(self.parse_branch_name()?)
                } else {
                    None
                };
                Ok(SqlStmt::MergeBranch { source, target })
            }
            "DIFF" => {
                self.next();
                let _ = self.eat_kw("BRANCH");
                let base = self.parse_branch_name()?;
                let _ = self.eat_kw("WITH");
                let head = self.parse_branch_name()?;
                Ok(SqlStmt::DiffBranch { base, head })
            }
            "SHOW" => {
                self.next();
                if self.eat_kw("BRANCHES") {
                    Ok(SqlStmt::ShowBranches)
                } else if self.eat_kw("TABLES") {
                    Ok(SqlStmt::ShowTables)
                } else if self.eat_kw("VIEWS") {
                    Ok(SqlStmt::ShowViews)
                } else if self.eat_kw("PROPOSALS") {
                    Ok(SqlStmt::ShowProposals)
                } else if self.eat_kw("METRICS") {
                    Ok(SqlStmt::ShowMetrics)
                } else if self.eat_kw("SESSIONS") {
                    Ok(SqlStmt::ShowSessions)
                } else if self.eat_kw("TOPICS") {
                    let as_of_ms = if self.eat_kw("AS_OF_MS") {
                        Some(self.parse_i64()?.max(0) as u64)
                    } else {
                        None
                    };
                    Ok(SqlStmt::ShowTopics { as_of_ms })
                } else if self.eat_kw("ACTIVITY") {
                    let limit = if self.eat_kw("LIMIT") {
                        self.parse_i64()?.max(1) as usize
                    } else {
                        5
                    };
                    Ok(SqlStmt::ShowActivity { limit })
                } else {
                    // Postgres driver introspection: `SHOW server_version` etc.
                    let var = self.expect_ident()?;
                    Ok(SqlStmt::Select(SelectQuery {
                        items: vec![SelectItem::Literal {
                            val: Scalar::Text(match var.to_ascii_lowercase().as_str() {
                                "server_version" => "16.0 (WitnessDB v3)".into(),
                                "transaction_isolation" => "serializable".into(),
                                "standard_conforming_strings" => "on".into(),
                                _ => "on".into(),
                            }),
                            alias: Some(var),
                        }],
                        from_table: None,
                        from_alias: None,
                        as_of_commit: None,
                        at_valid_ts: None,
                        joins: Vec::new(),
                        where_expr: None,
                        group_by: Vec::new(),
                        order_by: Vec::new(),
                        vector_order: None,
                        limit: None,
                    }))
                }
            }
            "SET" => self.parse_set(),
            "CHECKPOINT" => {
                self.next();
                Ok(SqlStmt::Checkpoint)
            }
            "VACUUM" => {
                self.next();
                let _ = self.eat_kw("GC");
                let keep_history = self.eat_kw("KEEP_HISTORY");
                Ok(SqlStmt::VacuumGc { keep_history })
            }
            "SEARCH" => {
                self.next();
                let _ = self.eat_kw("BM25");
                let query = self.expect_string()?;
                let limit = if self.eat_kw("LIMIT") {
                    self.parse_i64()?.max(1) as usize
                } else {
                    10
                };
                Ok(SqlStmt::SearchBm25 { query, limit })
            }
            "WITNESS" => {
                self.next();
                let entity = match self.peek() {
                    SqlTok::Str(_) => self.expect_string()?,
                    _ => self.expect_ident()?,
                };
                let attribute = if *self.peek() == SqlTok::Dot {
                    self.next();
                    self.expect_ident()?
                } else {
                    match self.peek() {
                        SqlTok::Str(_) => self.expect_string()?,
                        _ => self.expect_ident()?,
                    }
                };
                let as_of_date = if self.eat_kw("AS") {
                    self.expect_kw("OF")?;
                    Some(self.expect_string()?)
                } else if self.eat_kw("AT") {
                    Some(self.expect_string()?)
                } else {
                    None
                };
                Ok(SqlStmt::Witness {
                    entity,
                    attribute,
                    as_of_date,
                })
            }
            "GRAPH" => {
                self.next();
                self.expect_kw("WALK")?;
                let start_id = match self.peek() {
                    SqlTok::Str(_) => self.expect_string()?,
                    _ => self.expect_ident()?,
                };
                let mut max_hops = 2usize;
                let mut max_nodes = 32usize;
                loop {
                    if self.eat_kw("MAX_HOPS") || self.eat_kw("HOPS") {
                        max_hops = self.parse_i64()?.max(0) as usize;
                    } else if self.eat_kw("MAX_NODES") || self.eat_kw("LIMIT") {
                        max_nodes = self.parse_i64()?.max(1) as usize;
                    } else {
                        break;
                    }
                }
                Ok(SqlStmt::GraphWalk {
                    start_id,
                    max_hops,
                    max_nodes,
                })
            }
            "REGISTER" => {
                self.next();
                self.expect_kw("SOURCE")?;
                let source_ref = self.expect_string()?;
                let mut name = None;
                let mut body = String::new();
                let mut encrypt_subject = None;
                loop {
                    if self.eat_kw("NAME") {
                        name = Some(self.expect_string()?);
                    } else if self.eat_kw("BODY") {
                        body = self.expect_string()?;
                    } else if self.eat_kw("ENCRYPT") {
                        let _ = self.eat_kw("SUBJECT");
                        encrypt_subject = Some(self.expect_string()?);
                    } else {
                        break;
                    }
                }
                Ok(SqlStmt::RegisterSource {
                    source_ref,
                    name,
                    body,
                    encrypt_subject,
                })
            }
            "PROPOSE" => {
                self.next();
                let (entity, attribute) = self.parse_entity_attr()?;
                self.expect_tok(SqlTok::Eq)?;
                let value = self.parse_scalar_literal()?;
                let mut claim = None;
                let mut source_ref = None;
                let mut quote = None;
                let mut derived_from = Vec::new();
                let mut lane = 2u8;
                let mut scope = None;
                let mut tier = None;
                let mut ttl_ms = None;
                let mut half_life_ms = None;
                let mut evidence = None;
                let mut evidence_type = None;
                let mut watch_globs = Vec::new();
                let mut git_branch = None;
                let mut env = None;
                let mut topic = None;
                let mut priority = None;
                let mut replaces = Vec::new();
                loop {
                    if self.eat_kw("CLAIM") {
                        claim = Some(self.expect_string()?);
                    } else if self.eat_kw("SOURCE") {
                        source_ref = Some(self.expect_string()?);
                    } else if self.eat_kw("QUOTE") {
                        quote = Some(self.expect_string()?);
                    } else if self.eat_kw("DERIVED_FROM") {
                        derived_from.push(self.expect_string()?);
                    } else if self.eat_kw("REPLACES") || self.eat_kw("SUPERSEDES") {
                        replaces.push(self.parse_branch_name()?);
                    } else if self.eat_kw("LANE") {
                        lane = self.parse_i64()?.clamp(0, 2) as u8;
                    } else if self.eat_kw("SCOPE") {
                        scope = Some(self.expect_string()?);
                    } else if self.eat_kw("TOPIC") {
                        topic = Some(self.expect_string()?);
                    } else if self.eat_kw("PRIORITY") || self.eat_kw("ORDER") {
                        priority = Some(self.parse_i64()?);
                    } else if self.eat_kw("TIER") {
                        tier = Some(self.expect_string()?);
                    } else if self.eat_kw("TTL") || self.eat_kw("TTL_MS") {
                        ttl_ms = Some(self.parse_i64()?.max(0) as u64);
                    } else if self.eat_kw("HALF_LIFE") || self.eat_kw("HALF_LIFE_MS") {
                        half_life_ms = Some(self.parse_i64()?.max(0) as u64);
                    } else if self.eat_kw("EVIDENCE_TYPE") {
                        evidence_type = Some(self.expect_string()?);
                    } else if self.eat_kw("EVIDENCE") || self.eat_kw("STATE") {
                        evidence = Some(self.expect_string()?);
                    } else if self.eat_kw("WATCH_GLOB") || self.eat_kw("GLOB") {
                        let raw = self.expect_string()?;
                        for g in raw.split(',').map(|x| x.trim()).filter(|x| !x.is_empty()) {
                            watch_globs.push(g.to_string());
                        }
                    } else if self.eat_kw("GIT_BRANCH") || self.eat_kw("BRANCH") {
                        git_branch = Some(self.expect_string()?);
                    } else if self.eat_kw("ENV") {
                        env = Some(self.expect_string()?);
                    } else {
                        break;
                    }
                }
                Ok(SqlStmt::ProposeAssertion {
                    entity,
                    attribute,
                    value,
                    claim,
                    source_ref,
                    quote,
                    derived_from,
                    lane,
                    scope,
                    tier,
                    ttl_ms,
                    half_life_ms,
                    evidence,
                    evidence_type,
                    watch_globs,
                    git_branch,
                    env,
                    topic,
                    priority,
                    replaces,
                })
            }
            "RECALL" => {
                self.next();
                let query = self.expect_string()?;
                let mut scopes = Vec::new();
                let mut topics = Vec::new();
                let mut mounts = Vec::new();
                let mut git_branch = None;
                let mut env = None;
                let mut hop_depth = 1usize;
                let mut token_budget = 1200usize;
                let mut as_of_ms = None;
                let mut include_shadowed = false;
                loop {
                    if self.eat_kw("SCOPES") || self.eat_kw("SCOPE") {
                        let raw = self.expect_string()?;
                        for s in raw.split(',').map(|x| x.trim()).filter(|x| !x.is_empty()) {
                            scopes.push(s.to_string());
                        }
                    } else if self.eat_kw("TOPICS") || self.eat_kw("TOPIC") {
                        let raw = self.expect_string()?;
                        for t in raw.split(',').map(|x| x.trim()).filter(|x| !x.is_empty()) {
                            topics.push(t.to_string());
                        }
                    } else if self.eat_kw("MOUNTS") || self.eat_kw("MOUNT") {
                        let raw = self.expect_string()?;
                        for m in raw.split(',').map(|x| x.trim()).filter(|x| !x.is_empty()) {
                            mounts.push(m.to_string());
                        }
                    } else if self.eat_kw("GIT_BRANCH") || self.eat_kw("BRANCH") {
                        git_branch = Some(self.expect_string()?);
                    } else if self.eat_kw("ENV") {
                        env = Some(self.expect_string()?);
                    } else if self.eat_kw("HOPS") || self.eat_kw("MAX_HOPS") {
                        hop_depth = self.parse_i64()?.max(0) as usize;
                    } else if self.eat_kw("FIT") || self.eat_kw("BUDGET") {
                        token_budget = self.parse_i64()?.max(1) as usize;
                        let _ = self.eat_kw("TOKENS");
                    } else if self.eat_kw("AS_OF_MS") {
                        as_of_ms = Some(self.parse_i64()?.max(0) as u64);
                    } else if self.eat_kw("INCLUDE") {
                        let _ = self.eat_kw("SHADOWED");
                        include_shadowed = true;
                    } else {
                        break;
                    }
                }
                Ok(SqlStmt::Recall {
                    query,
                    scopes,
                    topics,
                    mounts,
                    git_branch,
                    env,
                    hop_depth,
                    token_budget,
                    as_of_ms,
                    include_shadowed,
                })
            }
            "RECATEGORIZE" => {
                self.next();
                let _ = self.eat_kw("CLAIM");
                let claim_id = self.parse_branch_name()?;
                let _ = self.eat_kw("TO");
                let topic = self.parse_branch_name()?;
                Ok(SqlStmt::RecategorizeClaim { claim_id, topic })
            }
            "PROMOTE" => {
                self.next();
                let _ = self.eat_kw("CLAIM");
                let claim_id = self.parse_branch_name()?;
                self.expect_kw("TO")?;
                let target_scope = self.expect_string()?;
                let mut from_mount = None;
                let mut mounts = Vec::new();
                loop {
                    if self.eat_kw("FROM") {
                        from_mount = Some(self.expect_string()?);
                    } else if self.eat_kw("MOUNTS") || self.eat_kw("MOUNT") {
                        let raw = self.expect_string()?;
                        for m in raw.split(',').map(|x| x.trim()).filter(|x| !x.is_empty()) {
                            mounts.push(m.to_string());
                        }
                    } else {
                        break;
                    }
                }
                Ok(SqlStmt::PromoteClaim {
                    claim_id,
                    target_scope,
                    from_mount,
                    mounts,
                })
            }
            "ACCEPT" => {
                self.next();
                let _ = self.eat_kw("PROPOSAL");
                let id = self.expect_string()?;
                let hedged = self.eat_kw("HEDGED");
                Ok(SqlStmt::AcceptProposal { id, hedged })
            }
            "REJECT" => {
                self.next();
                let _ = self.eat_kw("PROPOSAL");
                let id = self.expect_string()?;
                let reason = if self.eat_kw("REASON") {
                    self.expect_string()?
                } else {
                    "rejected by reviewer".to_string()
                };
                Ok(SqlStmt::RejectProposal { id, reason })
            }
            "SUPERSEDE" => {
                self.next();
                self.expect_kw("SOURCE")?;
                let old_id = self.expect_string()?;
                self.expect_kw("WITH")?;
                let new_ref = self.expect_string()?;
                self.expect_kw("BODY")?;
                let body = self.expect_string()?;
                Ok(SqlStmt::SupersedeSource {
                    old_id,
                    new_ref,
                    body,
                })
            }
            "RESOLVE" => {
                self.next();
                self.expect_kw("RECHECK")?;
                let id = self.parse_branch_name()?;
                self.expect_kw("AS")?;
                let verdict = self.expect_string()?;
                let reason = if self.eat_kw("REASON") {
                    self.expect_string()?
                } else {
                    String::new()
                };
                Ok(SqlStmt::ResolveRecheck {
                    id,
                    verdict,
                    reason,
                })
            }
            "WORLD" => {
                self.next();
                self.expect_kw("HEALTH")?;
                let as_of_date = if self.eat_kw("AS") {
                    self.expect_kw("OF")?;
                    Some(self.expect_string()?)
                } else {
                    None
                };
                Ok(SqlStmt::WorldHealth { as_of_date })
            }
            "AUDIT" => {
                self.next();
                let _ = self.eat_kw("BELIEF");
                let (entity, attribute) = self.parse_entity_attr()?;
                let mut as_of_commit = None;
                let mut valid_date = None;
                loop {
                    if self.eat_kw("AS") {
                        self.expect_kw("OF")?;
                        let _ = self.eat_kw("COMMIT");
                        as_of_commit = Some(self.expect_string()?);
                    } else if self.eat_kw("AT") {
                        let _ = self.eat_kw("VALID");
                        valid_date = Some(self.expect_string()?);
                    } else {
                        break;
                    }
                }
                Ok(SqlStmt::AuditBelief {
                    entity,
                    attribute,
                    as_of_commit,
                    valid_date,
                })
            }
            "SHRED" => {
                self.next();
                let _ = self.eat_kw("SUBJECT");
                let subject = self.expect_string()?;
                Ok(SqlStmt::ShredSubject { subject })
            }
            other => Err(format!("unsupported SQL command '{}'", other)),
        }
    }

    fn parse_create(&mut self) -> Result<SqlStmt, String> {
        self.expect_kw("CREATE")?;
        if self.eat_kw("TABLE") {
            let _ = self.eat_kw("IF") && self.eat_kw("NOT") && self.eat_kw("EXISTS");
            let name = self.expect_ident()?;
            self.expect_tok(SqlTok::LParen)?;
            let mut columns = Vec::new();
            let mut pk_index = 0usize;
            loop {
                let col_name = self.expect_ident()?;
                let col_type = self.parse_col_type()?;
                let mut col = ColumnDef::new(col_name, col_type);
                loop {
                    if self.eat_kw("PRIMARY") {
                        self.expect_kw("KEY")?;
                        pk_index = columns.len();
                    } else if self.eat_kw("NOT") {
                        self.expect_kw("NULL")?;
                        col.nullable = false;
                    } else if self.eat_kw("NULL") {
                        col.nullable = true;
                    } else if self.eat_kw("MERGE") {
                        col.merge_law = ColumnMergeLaw::parse(&self.expect_ident()?)?;
                    } else {
                        break;
                    }
                }
                columns.push(col);
                if *self.peek() == SqlTok::Comma {
                    self.next();
                } else {
                    break;
                }
            }
            self.expect_tok(SqlTok::RParen)?;
            let world_mode = if self.eat_kw("WORLD") {
                WorldMode::parse(&self.expect_ident()?.to_ascii_lowercase())?
            } else {
                WorldMode::Closed
            };
            Ok(SqlStmt::CreateTable {
                name,
                columns,
                pk_index,
                world_mode,
            })
        } else if self.eat_kw("INDEX") {
            let _idx_name = self.expect_ident()?;
            self.expect_kw("ON")?;
            let table = self.expect_ident()?;
            self.expect_tok(SqlTok::LParen)?;
            let column = self.expect_ident()?;
            self.expect_tok(SqlTok::RParen)?;
            Ok(SqlStmt::CreateIndex { table, column })
        } else if self.eat_kw("BRANCH") {
            let name = self.parse_branch_name()?;
            let from = if self.eat_kw("FROM") {
                Some(self.parse_branch_name()?)
            } else {
                None
            };
            Ok(SqlStmt::CreateBranch { name, from })
        } else if self.eat_kw("INCREMENTAL") {
            self.expect_kw("VIEW")?;
            let name = self.expect_ident()?;
            self.expect_kw("AS")?;
            let query = self.parse_select()?;
            Ok(SqlStmt::CreateIncrementalView { name, query })
        } else if self.eat_kw("INVARIANT") {
            let name = self.expect_ident()?;
            self.expect_kw("ON")?;
            let view_name = self.expect_ident()?;
            self.expect_kw("CHECK")?;
            let metric = self.expect_ident()?.to_ascii_uppercase();
            let op = self.next();
            let num = self.parse_num_f64()?;
            let (mut min_sum, mut max_sum, mut max_count) = (None, None, None);
            match (metric.as_str(), op) {
                ("SUM", SqlTok::Ge | SqlTok::Gt) => min_sum = Some(num),
                ("SUM", SqlTok::Le | SqlTok::Lt) => max_sum = Some(num),
                ("COUNT", SqlTok::Le | SqlTok::Lt) => max_count = Some(num as i64),
                _ => {
                    return Err(format!(
                        "unsupported invariant check '{}': use CHECK SUM >= N, SUM <= N, or COUNT <= N",
                        metric
                    ))
                }
            }
            Ok(SqlStmt::CreateInvariant {
                name,
                view_name,
                min_sum,
                max_sum,
                max_count,
            })
        } else {
            Err(format!("unsupported CREATE target {:?}", self.peek()))
        }
    }

    fn parse_col_type(&mut self) -> Result<ColType, String> {
        let ty = self.expect_ident()?.to_ascii_uppercase();
        match ty.as_str() {
            "INT" | "INTEGER" | "BIGINT" | "INT64" | "I64" => Ok(ColType::Int64),
            "FLOAT" | "DOUBLE" | "REAL" | "FLOAT64" | "F64" | "NUMERIC" => Ok(ColType::Float64),
            "BOOL" | "BOOLEAN" => Ok(ColType::Bool),
            "TEXT" | "VARCHAR" | "STRING" => {
                if *self.peek() == SqlTok::LParen {
                    self.next();
                    let _ = self.next();
                    self.expect_tok(SqlTok::RParen)?;
                }
                Ok(ColType::Text)
            }
            "BYTES" | "BYTEA" | "BLOB" => Ok(ColType::Bytes),
            "TIMESTAMP" => Ok(ColType::Timestamp),
            "VECTOR" | "VEC" => {
                self.expect_tok(SqlTok::LParen)?;
                let dim = match self.next() {
                    SqlTok::Int(n) => n.max(1) as usize,
                    other => return Err(format!("expected vector dim, found {:?}", other)),
                };
                self.expect_tok(SqlTok::RParen)?;
                Ok(ColType::Vector(dim))
            }
            other => Err(format!("unknown SQL column type '{}'", other)),
        }
    }

    fn parse_alter(&mut self) -> Result<SqlStmt, String> {
        self.expect_kw("ALTER")?;
        self.expect_kw("TABLE")?;
        let table = self.expect_ident()?;
        let _ = self.eat_kw("EVOLVE");
        if self.eat_kw("RENAME") {
            let _ = self.eat_kw("COLUMN");
            let old_name = self.expect_ident()?;
            self.expect_kw("TO")?;
            let new_name = self.expect_ident()?;
            Ok(SqlStmt::AlterEvolve {
                table,
                lens: LensOp::RenameColumn { old_name, new_name },
            })
        } else if self.eat_kw("ADD") {
            let _ = self.eat_kw("COLUMN");
            let name = self.expect_ident()?;
            let col_type = self.parse_col_type()?;
            let default = if self.eat_kw("DEFAULT") {
                self.parse_cell_literal()?
            } else {
                Cell::Unknown
            };
            Ok(SqlStmt::AlterEvolve {
                table,
                lens: LensOp::AddColumn {
                    col: ColumnDef::new(name, col_type),
                    default,
                },
            })
        } else if self.eat_kw("DROP") {
            let _ = self.eat_kw("COLUMN");
            let col_name = self.expect_ident()?;
            Ok(SqlStmt::AlterEvolve {
                table,
                lens: LensOp::DropColumn {
                    col_name: col_name.clone(),
                    fallback_col: ColumnDef::new(col_name, ColType::Text),
                    fallback_default: Cell::Unknown,
                },
            })
        } else if self.eat_kw("WIDEN") {
            let col_name = self.expect_ident()?;
            self.expect_kw("TO")?;
            let _ = self.parse_col_type()?;
            Ok(SqlStmt::AlterEvolve {
                table,
                lens: LensOp::WidenIntToFloat { col_name },
            })
        } else if self.eat_kw("SPLIT") {
            let source_col = self.expect_ident()?;
            self.expect_kw("INTO")?;
            self.expect_tok(SqlTok::LParen)?;
            let left_col = self.expect_ident()?;
            self.expect_tok(SqlTok::Comma)?;
            let right_col = self.expect_ident()?;
            self.expect_tok(SqlTok::RParen)?;
            self.expect_kw("BY")?;
            let delimiter = self.expect_string()?;
            Ok(SqlStmt::AlterEvolve {
                table,
                lens: LensOp::SplitColumn {
                    source_col,
                    delimiter,
                    left_col,
                    right_col,
                },
            })
        } else {
            Err(format!("unsupported ALTER TABLE EVOLVE op {:?}", self.peek()))
        }
    }

    fn parse_insert(&mut self) -> Result<SqlStmt, String> {
        self.expect_kw("INSERT")?;
        self.expect_kw("INTO")?;
        let table = self.expect_ident()?;
        let columns = if *self.peek() == SqlTok::LParen {
            self.next();
            let mut cols = Vec::new();
            loop {
                cols.push(self.expect_ident()?);
                if *self.peek() == SqlTok::Comma {
                    self.next();
                } else {
                    break;
                }
            }
            self.expect_tok(SqlTok::RParen)?;
            Some(cols)
        } else {
            None
        };
        self.expect_kw("VALUES")?;
        let mut rows = Vec::new();
        loop {
            self.expect_tok(SqlTok::LParen)?;
            let mut row = Vec::new();
            loop {
                row.push(self.parse_cell_literal()?);
                if *self.peek() == SqlTok::Comma {
                    self.next();
                } else {
                    break;
                }
            }
            self.expect_tok(SqlTok::RParen)?;
            rows.push(row);
            if *self.peek() == SqlTok::Comma {
                self.next();
            } else {
                break;
            }
        }
        let mut valid_from = None;
        let mut valid_to = None;
        let mut label = None;
        loop {
            if self.eat_kw("VALID") {
                self.expect_kw("FROM")?;
                valid_from = Some(self.parse_i64()?);
                if self.eat_kw("TO") {
                    valid_to = Some(self.parse_i64()?);
                }
            } else if self.eat_kw("LABEL") {
                label = Some(self.expect_string()?);
            } else {
                break;
            }
        }
        Ok(SqlStmt::Insert {
            table,
            columns,
            rows,
            valid_from,
            valid_to,
            label,
        })
    }

    fn parse_update(&mut self) -> Result<SqlStmt, String> {
        self.expect_kw("UPDATE")?;
        if self.is_kw("CLAIM")
            && !matches!(self.peek2(), SqlTok::Ident(s) if s.eq_ignore_ascii_case("SET"))
        {
            self.next();
            let claim_id = self.parse_branch_name()?;
            let _ = self.eat_kw("SET");
            let mut claim: Option<String> = None;
            let mut value: Option<Scalar> = None;
            let mut topic: Option<String> = None;
            let mut quote: Option<String> = None;
            let mut source_ref: Option<String> = None;
            let mut priority: Option<i64> = None;
            loop {
                if self.eat_kw("CLAIM") {
                    let _ = matches!(self.peek(), SqlTok::Eq).then(|| self.next());
                    claim = Some(self.expect_string()?);
                } else if self.eat_kw("VALUE") {
                    let _ = matches!(self.peek(), SqlTok::Eq).then(|| self.next());
                    value = Some(self.parse_scalar_literal()?);
                } else if self.eat_kw("TOPIC") {
                    let _ = matches!(self.peek(), SqlTok::Eq).then(|| self.next());
                    topic = Some(self.expect_string()?);
                } else if self.eat_kw("QUOTE") {
                    let _ = matches!(self.peek(), SqlTok::Eq).then(|| self.next());
                    quote = Some(self.expect_string()?);
                } else if self.eat_kw("SOURCE") {
                    let _ = matches!(self.peek(), SqlTok::Eq).then(|| self.next());
                    source_ref = Some(self.expect_string()?);
                } else if self.eat_kw("PRIORITY") || self.eat_kw("ORDER") {
                    let _ = matches!(self.peek(), SqlTok::Eq).then(|| self.next());
                    priority = Some(self.parse_i64()?);
                } else if *self.peek() == SqlTok::Comma {
                    self.next();
                } else {
                    break;
                }
            }
            let claim_text =
                claim.ok_or_else(|| "UPDATE CLAIM requires CLAIM '<new text>'".to_string())?;
            return Ok(SqlStmt::UpdateClaim {
                claim_id,
                claim: claim_text,
                value,
                topic,
                quote,
                source_ref,
                priority,
            });
        }
        let table = self.expect_ident()?;
        self.expect_kw("SET")?;
        let mut assignments = Vec::new();
        loop {
            let col = self.expect_ident()?;
            self.expect_tok(SqlTok::Eq)?;
            let val = self.parse_cell_literal()?;
            assignments.push((col, val));
            if *self.peek() == SqlTok::Comma {
                self.next();
            } else {
                break;
            }
        }
        let where_expr = if self.eat_kw("WHERE") {
            Some(self.parse_expr()?)
        } else {
            None
        };
        Ok(SqlStmt::Update {
            table,
            assignments,
            where_expr,
        })
    }

    fn parse_delete(&mut self) -> Result<SqlStmt, String> {
        self.expect_kw("DELETE")?;
        self.expect_kw("FROM")?;
        let table = self.expect_ident()?;
        let where_expr = if self.eat_kw("WHERE") {
            Some(self.parse_expr()?)
        } else {
            None
        };
        Ok(SqlStmt::Delete { table, where_expr })
    }

    fn parse_set(&mut self) -> Result<SqlStmt, String> {
        self.expect_kw("SET")?;
        let mut key = self.expect_ident()?;
        while *self.peek() == SqlTok::Dot {
            self.next();
            key.push('.');
            key.push_str(&self.expect_ident()?);
        }
        if *self.peek() == SqlTok::Eq || self.is_kw("TO") {
            self.next();
        }
        let value = match self.next() {
            SqlTok::Int(n) => n.to_string(),
            SqlTok::Float(f) => f.to_string(),
            SqlTok::Str(s) | SqlTok::Ident(s) => s,
            other => return Err(format!("expected SET value, found {:?}", other)),
        };
        Ok(SqlStmt::SetSession { key, value })
    }

    fn parse_select(&mut self) -> Result<SelectQuery, String> {
        self.expect_kw("SELECT")?;
        let mut items = Vec::new();
        loop {
            items.push(self.parse_select_item()?);
            if *self.peek() == SqlTok::Comma {
                self.next();
            } else {
                break;
            }
        }

        let mut from_table = None;
        let mut from_alias = None;
        let mut as_of_commit = None;
        let mut at_valid_ts = None;
        let mut joins = Vec::new();

        if self.eat_kw("FROM") {
            from_table = Some(self.expect_ident()?);
            // Optional alias (not a clause keyword)
            if self.eat_kw("AS") {
                if self.eat_kw("OF") {
                    let _ = self.eat_kw("COMMIT");
                    as_of_commit = Some(self.expect_string()?);
                } else {
                    from_alias = Some(self.expect_ident()?);
                }
            } else if let SqlTok::Ident(s) = self.peek() {
                if !is_clause_kw(s) {
                    from_alias = Some(self.expect_ident()?);
                }
            }
            loop {
                if self.eat_kw("AS") {
                    self.expect_kw("OF")?;
                    let _ = self.eat_kw("COMMIT");
                    as_of_commit = Some(self.expect_string()?);
                } else if self.eat_kw("AT") {
                    let _ = self.eat_kw("VALID");
                    at_valid_ts = Some(self.parse_i64()?);
                } else {
                    break;
                }
            }
            while self.eat_kw("INNER") || self.is_kw("JOIN") {
                if !self.is_kw("JOIN") {
                    self.expect_kw("JOIN")?;
                } else {
                    self.next();
                }
                let j_table = self.expect_ident()?;
                let j_alias = if self.eat_kw("AS") {
                    Some(self.expect_ident()?)
                } else if let SqlTok::Ident(s) = self.peek() {
                    if !is_clause_kw(s) {
                        Some(self.expect_ident()?)
                    } else {
                        None
                    }
                } else {
                    None
                };
                self.expect_kw("ON")?;
                let (lt, lc) = self.parse_col_ref()?;
                self.expect_tok(SqlTok::Eq)?;
                let (rt, rc) = self.parse_col_ref()?;
                joins.push(JoinClause {
                    table: j_table,
                    alias: j_alias,
                    left_table: lt,
                    left_col: lc,
                    right_table: rt,
                    right_col: rc,
                });
            }
        }

        let where_expr = if self.eat_kw("WHERE") {
            Some(self.parse_expr()?)
        } else {
            None
        };

        let mut group_by = Vec::new();
        if self.eat_kw("GROUP") {
            self.expect_kw("BY")?;
            loop {
                let (_, c) = self.parse_col_ref()?;
                group_by.push(c);
                if *self.peek() == SqlTok::Comma {
                    self.next();
                } else {
                    break;
                }
            }
        }

        let mut order_by = Vec::new();
        let mut vector_order = None;
        if self.eat_kw("ORDER") {
            self.expect_kw("BY")?;
            let (_, first_col) = self.parse_col_ref()?;
            if *self.peek() == SqlTok::VecDist {
                self.next();
                let vec = self.parse_vector_literal()?;
                vector_order = Some((first_col, vec));
            } else {
                let desc = if self.eat_kw("DESC") {
                    true
                } else {
                    let _ = self.eat_kw("ASC");
                    false
                };
                order_by.push(OrderSpec {
                    col: first_col,
                    desc,
                });
                while *self.peek() == SqlTok::Comma {
                    self.next();
                    let (_, c) = self.parse_col_ref()?;
                    let desc = if self.eat_kw("DESC") {
                        true
                    } else {
                        let _ = self.eat_kw("ASC");
                        false
                    };
                    order_by.push(OrderSpec { col: c, desc });
                }
            }
        }

        let limit = if self.eat_kw("LIMIT") {
            Some(self.parse_i64()?.max(0) as usize)
        } else {
            None
        };

        Ok(SelectQuery {
            items,
            from_table,
            from_alias,
            as_of_commit,
            at_valid_ts,
            joins,
            where_expr,
            group_by,
            order_by,
            vector_order,
            limit,
        })
    }

    fn parse_select_item(&mut self) -> Result<SelectItem, String> {
        if *self.peek() == SqlTok::Star {
            self.next();
            return Ok(SelectItem::Wildcard);
        }
        // Literal expression (e.g. `SELECT 1`)
        if matches!(self.peek(), SqlTok::Int(_) | SqlTok::Float(_) | SqlTok::Str(_)) {
            let val = self.parse_scalar_literal()?;
            let alias = if self.eat_kw("AS") {
                Some(self.expect_ident()?)
            } else {
                None
            };
            return Ok(SelectItem::Literal { val, alias });
        }
        // Aggregate or function call: `COUNT(*)`, `SUM(col)`, `version()`, `current_database()`
        if let SqlTok::Ident(name) = self.peek().clone() {
            if *self.peek2() == SqlTok::LParen {
                self.next();
                self.next(); // '('
                let upper = name.to_ascii_uppercase();
                let agg_opt = match upper.as_str() {
                    "COUNT" => Some(IvmAggKind::Count),
                    "SUM" => Some(IvmAggKind::Sum),
                    "MIN" => Some(IvmAggKind::Min),
                    "MAX" => Some(IvmAggKind::Max),
                    "AVG" => Some(IvmAggKind::Avg),
                    _ => None,
                };
                if let Some(kind) = agg_opt {
                    let col = if *self.peek() == SqlTok::Star {
                        self.next();
                        None
                    } else {
                        let (_, c) = self.parse_col_ref()?;
                        Some(c)
                    };
                    self.expect_tok(SqlTok::RParen)?;
                    let alias = if self.eat_kw("AS") {
                        Some(self.expect_ident()?)
                    } else {
                        None
                    };
                    return Ok(SelectItem::Aggregate { kind, col, alias });
                } else {
                    // Skip any optional args for zero-arg/metadata calls like version(), current_schema()
                    while *self.peek() != SqlTok::RParen && *self.peek() != SqlTok::Eof {
                        self.next();
                    }
                    self.expect_tok(SqlTok::RParen)?;
                    let alias = if self.eat_kw("AS") {
                        Some(self.expect_ident()?)
                    } else {
                        None
                    };
                    return Ok(SelectItem::FuncCall { name, alias });
                }
            }
        }
        let (table, name) = self.parse_col_ref()?;
        let alias = if self.eat_kw("AS") {
            Some(self.expect_ident()?)
        } else {
            None
        };
        Ok(SelectItem::Column { table, name, alias })
    }

    fn parse_col_ref(&mut self) -> Result<(Option<String>, String), String> {
        let first = self.expect_ident()?;
        if *self.peek() == SqlTok::Dot {
            self.next();
            let col = if *self.peek() == SqlTok::Star {
                self.next();
                "*".to_string()
            } else {
                self.expect_ident()?
            };
            Ok((Some(first), col))
        } else {
            Ok((None, first))
        }
    }

    fn parse_expr(&mut self) -> Result<Expr, String> {
        self.parse_or()
    }

    fn parse_or(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_and()?;
        while self.eat_kw("OR") {
            let right = self.parse_and()?;
            left = Expr::BinOp {
                left: Box::new(left),
                op: BinOp::Or,
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_not()?;
        while self.eat_kw("AND") {
            let right = self.parse_not()?;
            left = Expr::BinOp {
                left: Box::new(left),
                op: BinOp::And,
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_not(&mut self) -> Result<Expr, String> {
        if self.eat_kw("NOT") {
            Ok(Expr::Not(Box::new(self.parse_not()?)))
        } else {
            self.parse_cmp()
        }
    }

    fn parse_cmp(&mut self) -> Result<Expr, String> {
        let left = self.parse_primary()?;
        if self.eat_kw("IS") {
            let negated = self.eat_kw("NOT");
            let state = if self.eat_kw("NULL") {
                EpistemicTest::Null
            } else if self.eat_kw("UNKNOWN") {
                EpistemicTest::Unknown
            } else if self.eat_kw("DISPUTED") {
                EpistemicTest::Disputed
            } else if self.eat_kw("PROVISIONAL") {
                EpistemicTest::Provisional
            } else if self.eat_kw("REFUTED") {
                EpistemicTest::Refuted
            } else {
                return Err(format!("unexpected IS target {:?}", self.peek()));
            };
            return Ok(Expr::IsState {
                expr: Box::new(left),
                state,
                negated,
            });
        }
        if self.eat_kw("BETWEEN") {
            let lo = self.parse_scalar_literal()?;
            self.expect_kw("AND")?;
            let hi = self.parse_scalar_literal()?;
            return Ok(Expr::Between {
                expr: Box::new(left),
                lo,
                hi,
            });
        }
        if self.eat_kw("IN") {
            self.expect_tok(SqlTok::LParen)?;
            let mut items = Vec::new();
            loop {
                items.push(self.parse_scalar_literal()?);
                if *self.peek() == SqlTok::Comma {
                    self.next();
                } else {
                    break;
                }
            }
            self.expect_tok(SqlTok::RParen)?;
            return Ok(Expr::InList {
                expr: Box::new(left),
                items,
            });
        }
        if self.eat_kw("LIKE") {
            let right = self.parse_primary()?;
            return Ok(Expr::BinOp {
                left: Box::new(left),
                op: BinOp::Like,
                right: Box::new(right),
            });
        }
        let op = match self.peek() {
            SqlTok::Eq => Some(BinOp::Eq),
            SqlTok::Neq => Some(BinOp::Neq),
            SqlTok::Lt => Some(BinOp::Lt),
            SqlTok::Le => Some(BinOp::Le),
            SqlTok::Gt => Some(BinOp::Gt),
            SqlTok::Ge => Some(BinOp::Ge),
            _ => None,
        };
        if let Some(op) = op {
            self.next();
            let right = self.parse_primary()?;
            Ok(Expr::BinOp {
                left: Box::new(left),
                op,
                right: Box::new(right),
            })
        } else {
            Ok(left)
        }
    }

    fn parse_primary(&mut self) -> Result<Expr, String> {
        if *self.peek() == SqlTok::LParen {
            self.next();
            let e = self.parse_expr()?;
            self.expect_tok(SqlTok::RParen)?;
            return Ok(e);
        }
        match self.peek() {
            SqlTok::Int(_) | SqlTok::Float(_) | SqlTok::Str(_) | SqlTok::LBracket => {
                Ok(Expr::Lit(self.parse_scalar_literal()?))
            }
            SqlTok::Ident(s)
                if s.eq_ignore_ascii_case("TRUE")
                    || s.eq_ignore_ascii_case("FALSE")
                    || s.eq_ignore_ascii_case("NULL") =>
            {
                Ok(Expr::Lit(self.parse_scalar_literal()?))
            }
            SqlTok::Ident(_) => {
                let (table, name) = self.parse_col_ref()?;
                Ok(Expr::Col { table, name })
            }
            other => Err(format!("unexpected token in expression: {:?}", other)),
        }
    }

    fn parse_cell_literal(&mut self) -> Result<Cell, String> {
        if self.eat_kw("UNKNOWN") {
            return Ok(Cell::Unknown);
        }
        if self.eat_kw("REFUTED") {
            return Ok(Cell::Refuted);
        }
        if self.eat_kw("PROVISIONAL") {
            self.expect_tok(SqlTok::LParen)?;
            let s = self.parse_scalar_literal()?;
            self.expect_tok(SqlTok::RParen)?;
            return Ok(Cell::Provisional(s));
        }
        if self.eat_kw("DISPUTED") {
            self.expect_tok(SqlTok::LParen)?;
            let mut vals = Vec::new();
            loop {
                vals.push(self.parse_scalar_literal()?);
                if *self.peek() == SqlTok::Comma {
                    self.next();
                } else {
                    break;
                }
            }
            self.expect_tok(SqlTok::RParen)?;
            return Ok(Cell::Disputed(vals));
        }
        Ok(Cell::Known(self.parse_scalar_literal()?))
    }

    fn parse_scalar_literal(&mut self) -> Result<Scalar, String> {
        if *self.peek() == SqlTok::LBracket {
            return Ok(Scalar::Vector(self.parse_vector_literal()?));
        }
        match self.next() {
            SqlTok::Int(n) => Ok(Scalar::Int64(n)),
            SqlTok::Float(f) => Ok(Scalar::Float64(f)),
            SqlTok::Str(s) => Ok(Scalar::Text(s)),
            SqlTok::Ident(s) if s.eq_ignore_ascii_case("TRUE") => Ok(Scalar::Bool(true)),
            SqlTok::Ident(s) if s.eq_ignore_ascii_case("FALSE") => Ok(Scalar::Bool(false)),
            SqlTok::Ident(s) if s.eq_ignore_ascii_case("NULL") => Ok(Scalar::Null),
            other => Err(format!("expected literal value, found {:?}", other)),
        }
    }

    fn parse_vector_literal(&mut self) -> Result<Vec<f32>, String> {
        self.expect_tok(SqlTok::LBracket)?;
        let mut vals = Vec::new();
        if *self.peek() != SqlTok::RBracket {
            loop {
                vals.push(self.parse_num_f64()? as f32);
                if *self.peek() == SqlTok::Comma {
                    self.next();
                } else {
                    break;
                }
            }
        }
        self.expect_tok(SqlTok::RBracket)?;
        Ok(vals)
    }

    fn parse_entity_attr(&mut self) -> Result<(String, String), String> {
        let entity = match self.peek() {
            SqlTok::Str(_) => self.expect_string()?,
            _ => self.expect_ident()?,
        };
        let attribute = if *self.peek() == SqlTok::Dot {
            self.next();
            self.expect_ident()?
        } else {
            match self.peek() {
                SqlTok::Str(_) => self.expect_string()?,
                _ => self.expect_ident()?,
            }
        };
        Ok((entity, attribute))
    }

    fn parse_branch_name(&mut self) -> Result<String, String> {
        if let SqlTok::Str(_) = self.peek() {
            return self.expect_string();
        }
        let mut name = match self.next() {
            SqlTok::Ident(s) => s,
            SqlTok::Int(n) => n.to_string(),
            other => return Err(format!("expected branch name, found {:?}", other)),
        };
        loop {
            match self.peek() {
                SqlTok::Slash => {
                    self.next();
                    name.push('/');
                    match self.next() {
                        SqlTok::Ident(s) => name.push_str(&s),
                        SqlTok::Int(n) => name.push_str(&n.to_string()),
                        other => return Err(format!("expected branch segment after '/', found {:?}", other)),
                    }
                }
                SqlTok::Minus => {
                    self.next();
                    name.push('-');
                    match self.next() {
                        SqlTok::Ident(s) => name.push_str(&s),
                        SqlTok::Int(n) => name.push_str(&n.to_string()),
                        other => return Err(format!("expected branch segment after '-', found {:?}", other)),
                    }
                }
                SqlTok::Dot => {
                    self.next();
                    name.push('.');
                    match self.next() {
                        SqlTok::Ident(s) => name.push_str(&s),
                        SqlTok::Int(n) => name.push_str(&n.to_string()),
                        other => return Err(format!("expected branch segment after '.', found {:?}", other)),
                    }
                }
                _ => break,
            }
        }
        Ok(name)
    }

    fn parse_i64(&mut self) -> Result<i64, String> {
        match self.next() {
            SqlTok::Int(n) => Ok(n),
            other => Err(format!("expected integer, found {:?}", other)),
        }
    }

    fn parse_num_f64(&mut self) -> Result<f64, String> {
        match self.next() {
            SqlTok::Int(n) => Ok(n as f64),
            SqlTok::Float(f) => Ok(f),
            other => Err(format!("expected number, found {:?}", other)),
        }
    }
}

fn is_clause_kw(s: &str) -> bool {
    matches!(
        s.to_ascii_uppercase().as_str(),
        "WHERE"
            | "JOIN"
            | "INNER"
            | "LEFT"
            | "ON"
            | "GROUP"
            | "ORDER"
            | "LIMIT"
            | "AS"
            | "AT"
            | "HAVING"
    )
}
