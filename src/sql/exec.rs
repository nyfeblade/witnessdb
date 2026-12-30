//! SQL Cost-Based Planner & Executor over `ConcurrentRelationalDB` + `SessionState`.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};

use crate::hash::ContentHash;
use crate::model::{Confidentiality, Label};
use crate::relational::{
    BinaryRow, Cell, ConcurrentRelationalDB, GroupSemiringState, IvmAggKind, IvmInvariant,
    IvmViewKind, OccError, RangeOp, RelationalDB, RowMeta, Scalar, SessionState,
};
use crate::sql::ast::{
    BinOp, EpistemicTest, Expr, SelectItem, SelectQuery, SqlStmt,
};
use crate::sql::parser::parse_sql;

#[derive(Clone, Debug)]
pub struct SqlResultSet {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Option<String>>>,
    pub command_tag: String,
}

impl SqlResultSet {
    pub fn empty(tag: impl Into<String>) -> Self {
        Self {
            columns: Vec::new(),
            rows: Vec::new(),
            command_tag: tag.into(),
        }
    }

    pub fn format_table(&self) -> String {
        if self.columns.is_empty() {
            return self.command_tag.clone();
        }
        let mut widths: Vec<usize> = self.columns.iter().map(|c| c.len()).collect();
        for row in &self.rows {
            for (i, cell) in row.iter().enumerate() {
                if i < widths.len() {
                    let s = cell.as_deref().unwrap_or("NULL");
                    widths[i] = widths[i].max(s.len());
                }
            }
        }
        let mut lines = Vec::new();
        let hdr: Vec<String> = self
            .columns
            .iter()
            .enumerate()
            .map(|(i, c)| format!("{:width$}", c, width = widths[i]))
            .collect();
        lines.push(hdr.join(" | "));
        let sep: Vec<String> = widths.iter().map(|&w| "-".repeat(w)).collect();
        lines.push(sep.join("-+-"));
        for row in &self.rows {
            let line: Vec<String> = row
                .iter()
                .enumerate()
                .map(|(i, cell)| {
                    format!(
                        "{:width$}",
                        cell.as_deref().unwrap_or("NULL"),
                        width = widths[i]
                    )
                })
                .collect();
            lines.push(line.join(" | "));
        }
        lines.push(format!("({} row(s))", self.rows.len()));
        lines.join("\n")
    }
}

#[derive(Clone, Debug)]
pub struct SqlError {
    pub code: &'static str,
    pub message: String,
}

impl std::fmt::Display for SqlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[SQLSTATE {}] {}", self.code, self.message)
    }
}

impl SqlError {
    pub fn syntax(msg: impl Into<String>) -> Self {
        Self {
            code: "42601",
            message: msg.into(),
        }
    }
    pub fn runtime(msg: impl Into<String>) -> Self {
        Self {
            code: "XX000",
            message: msg.into(),
        }
    }
    pub fn from_occ(e: OccError) -> Self {
        match e {
            OccError::SerializationConflict { .. } => Self {
                code: "40001",
                message: e.to_string(),
            },
            OccError::InvariantViolation(_) => Self {
                code: "23514",
                message: e.to_string(),
            },
            OccError::Other(s) => Self::runtime(s),
        }
    }
}

pub fn execute_sql(
    db: &ConcurrentRelationalDB,
    session: &mut SessionState,
    sql: &str,
) -> Result<Vec<SqlResultSet>, SqlError> {
    let stmts = parse_sql(sql).map_err(SqlError::syntax)?;
    let mut results = Vec::with_capacity(stmts.len());
    for stmt in stmts {
        db.metrics()
            .sql_queries
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if session.tx_failed && !matches!(stmt, SqlStmt::Rollback) {
            return Err(SqlError {
                code: "25P02",
                message: "current transaction is aborted, commands ignored until ROLLBACK"
                    .to_string(),
            });
        }
        match exec_one(db, session, stmt) {
            Ok(rs) => results.push(rs),
            Err(e) => {
                if session.active_tx.is_some() {
                    session.tx_failed = true;
                }
                return Err(e);
            }
        }
    }
    Ok(results)
}

fn exec_one(
    db: &ConcurrentRelationalDB,
    session: &mut SessionState,
    stmt: SqlStmt,
) -> Result<SqlResultSet, SqlError> {
    match stmt {
        SqlStmt::Begin => {
            if session.active_tx.is_some() {
                return Err(SqlError::runtime("transaction already in progress"));
            }
            let mut guard = db.write().map_err(SqlError::runtime)?;
            ensure_branch(&mut guard, &session.branch)?;
            session.active_tx = Some(guard.begin_tx());
            session.tx_failed = false;
            Ok(SqlResultSet::empty("BEGIN"))
        }
        SqlStmt::Commit => {
            let Some(tx) = session.active_tx.take() else {
                return Ok(SqlResultSet::empty("COMMIT"));
            };
            session.tx_failed = false;
            let mut guard = db.write().map_err(SqlError::runtime)?;
            ensure_branch(&mut guard, &session.branch)?;
            guard.commit_tx(tx).map_err(SqlError::from_occ)?;
            Ok(SqlResultSet::empty("COMMIT"))
        }
        SqlStmt::Rollback => {
            if let Some(tx) = session.active_tx.take() {
                let guard = db.read().map_err(SqlError::runtime)?;
                guard.rollback_tx(tx);
            }
            session.tx_failed = false;
            Ok(SqlResultSet::empty("ROLLBACK"))
        }
        SqlStmt::CreateTable {
            name,
            columns,
            pk_index,
            world_mode,
        } => {
            let mut guard = db.write().map_err(SqlError::runtime)?;
            ensure_branch(&mut guard, &session.branch)?;
            guard
                .create_table(name, world_mode, columns, pk_index)
                .map_err(SqlError::runtime)?;
            Ok(SqlResultSet::empty("CREATE TABLE"))
        }
        SqlStmt::CreateIndex { table, column } => {
            let mut guard = db.write().map_err(SqlError::runtime)?;
            ensure_branch(&mut guard, &session.branch)?;
            let n = guard
                .create_index(&table, &column)
                .map_err(SqlError::runtime)?;
            Ok(SqlResultSet::empty(format!("CREATE INDEX {}", n)))
        }
        SqlStmt::AlterEvolve { table, lens } => {
            let mut guard = db.write().map_err(SqlError::runtime)?;
            ensure_branch(&mut guard, &session.branch)?;
            let v = guard
                .evolve_schema(&table, lens)
                .map_err(SqlError::runtime)?;
            Ok(SqlResultSet::empty(format!("ALTER TABLE EVOLVED v{}", v)))
        }
        SqlStmt::CreateIncrementalView { name, query } => {
            let mut guard = db.write().map_err(SqlError::runtime)?;
            ensure_branch(&mut guard, &session.branch)?;
            let from_tbl = query
                .from_table
                .ok_or_else(|| SqlError::syntax("INCREMENTAL VIEW requires FROM table"))?;
            if let Some(j) = query.joins.first() {
                // Determine which side of ON belongs to from_tbl vs j.table
                let (lcol, rcol) = if j.left_table.as_deref() == Some(j.table.as_str())
                    || j.left_table.as_deref() == j.alias.as_deref() && j.alias.is_some()
                {
                    (j.right_col.clone(), j.left_col.clone())
                } else {
                    (j.left_col.clone(), j.right_col.clone())
                };
                guard
                    .create_equi_join_view(name, &from_tbl, &lcol, &j.table, &rcol)
                    .map_err(SqlError::runtime)?;
            } else if let Some(gcol) = query.group_by.first() {
                let (agg_kind, agg_col) = query
                    .items
                    .iter()
                    .find_map(|it| match it {
                        SelectItem::Aggregate { kind, col, .. } => {
                            Some((*kind, col.clone().unwrap_or_else(|| gcol.clone())))
                        }
                        _ => None,
                    })
                    .ok_or_else(|| {
                        SqlError::syntax("GROUP BY INCREMENTAL VIEW requires an aggregate function")
                    })?;
                guard
                    .create_group_by_view(name, &from_tbl, gcol, &agg_col, agg_kind)
                    .map_err(SqlError::runtime)?;
            } else {
                return Err(SqlError::syntax(
                    "CREATE INCREMENTAL VIEW supports JOIN or GROUP BY queries",
                ));
            }
            Ok(SqlResultSet::empty("CREATE INCREMENTAL VIEW"))
        }
        SqlStmt::CreateInvariant {
            name,
            view_name,
            min_sum,
            max_sum,
            max_count,
        } => {
            let mut guard = db.write().map_err(SqlError::runtime)?;
            ensure_branch(&mut guard, &session.branch)?;
            guard
                .add_invariant(IvmInvariant {
                    name,
                    view_name,
                    min_sum,
                    max_sum,
                    max_count,
                })
                .map_err(SqlError::runtime)?;
            Ok(SqlResultSet::empty("CREATE INVARIANT"))
        }
        SqlStmt::Insert {
            table,
            columns,
            rows,
            valid_from,
            valid_to,
            label,
        } => {
            let conf = match label {
                Some(l) => Confidentiality::single(Label::parse(&l).map_err(SqlError::runtime)?),
                None => Confidentiality::public(),
            };
            let meta = RowMeta {
                valid_from,
                valid_to,
                confidentiality: conf,
            };
            let count = rows.len();

            if let Some(ref mut tx) = session.active_tx {
                sync_branch_if_needed(db, &session.branch)?;
                let guard = db.read().map_err(SqlError::runtime)?;
                let target_v = session.schema_pins.get(&table).copied();
                for r in rows {
                    let aligned = align_insert_cells(&guard, &table, target_v, &columns, r)?;
                    guard
                        .tx_put(tx, &table, target_v, aligned, meta.clone())
                        .map_err(SqlError::runtime)?;
                }
            } else {
                let mut guard = db.write().map_err(SqlError::runtime)?;
                ensure_branch(&mut guard, &session.branch)?;
                let target_v = session.schema_pins.get(&table).copied();
                let mut tx = guard.begin_tx();
                for r in rows {
                    let aligned = align_insert_cells(&guard, &table, target_v, &columns, r)?;
                    guard
                        .tx_put(&mut tx, &table, target_v, aligned, meta.clone())
                        .map_err(SqlError::runtime)?;
                }
                guard.commit_tx(tx).map_err(SqlError::from_occ)?;
            }
            Ok(SqlResultSet::empty(format!("INSERT 0 {}", count)))
        }
        SqlStmt::Update {
            table,
            assignments,
            where_expr,
        } => {
            let mut updated = 0usize;
            if let Some(ref mut tx) = session.active_tx {
                sync_branch_if_needed(db, &session.branch)?;
                let guard = db.read().map_err(SqlError::runtime)?;
                let cat = guard
                    .catalog(&table)
                    .ok_or_else(|| SqlError::runtime(format!("table '{}' not found", table)))?;
                let ver = session
                    .schema_pins
                    .get(&table)
                    .copied()
                    .unwrap_or(cat.latest_version);
                let schema = cat.schema_at(ver).map_err(SqlError::runtime)?;
                let col_names: Vec<String> =
                    schema.columns.iter().map(|c| c.name.clone()).collect();
                let existing = guard
                    .scan_all_rows(&table, Some(ver), None)
                    .map_err(SqlError::runtime)?;
                for (_, mut row) in existing {
                    if !session.clearance.can_read(&row.meta.confidentiality) {
                        continue;
                    }
                    if let Some(ref expr) = where_expr {
                        if !eval_expr_row(expr, &table, None, &col_names, &row.cells) {
                            continue;
                        }
                    }
                    for (cname, val) in &assignments {
                        if let Some(idx) = schema.col_index(cname) {
                            row.cells[idx] = val.clone();
                        } else {
                            return Err(SqlError::runtime(format!(
                                "column '{}.{}' not found at v{}",
                                table, cname, ver
                            )));
                        }
                    }
                    guard
                        .tx_put(tx, &table, Some(ver), row.cells, row.meta)
                        .map_err(SqlError::runtime)?;
                    updated += 1;
                }
            } else {
                let mut guard = db.write().map_err(SqlError::runtime)?;
                ensure_branch(&mut guard, &session.branch)?;
                let cat = guard
                    .catalog(&table)
                    .ok_or_else(|| SqlError::runtime(format!("table '{}' not found", table)))?
                    .clone();
                let ver = session
                    .schema_pins
                    .get(&table)
                    .copied()
                    .unwrap_or(cat.latest_version);
                let schema = cat.schema_at(ver).map_err(SqlError::runtime)?;
                let col_names: Vec<String> =
                    schema.columns.iter().map(|c| c.name.clone()).collect();
                let existing = guard
                    .scan_all_rows(&table, Some(ver), None)
                    .map_err(SqlError::runtime)?;
                let mut tx = guard.begin_tx();
                for (_, mut row) in existing {
                    if !session.clearance.can_read(&row.meta.confidentiality) {
                        continue;
                    }
                    if let Some(ref expr) = where_expr {
                        if !eval_expr_row(expr, &table, None, &col_names, &row.cells) {
                            continue;
                        }
                    }
                    for (cname, val) in &assignments {
                        if let Some(idx) = schema.col_index(cname) {
                            row.cells[idx] = val.clone();
                        } else {
                            return Err(SqlError::runtime(format!(
                                "column '{}.{}' not found at v{}",
                                table, cname, ver
                            )));
                        }
                    }
                    guard
                        .tx_put(&mut tx, &table, Some(ver), row.cells, row.meta)
                        .map_err(SqlError::runtime)?;
                    updated += 1;
                }
                guard.commit_tx(tx).map_err(SqlError::from_occ)?;
            }
            Ok(SqlResultSet::empty(format!("UPDATE {}", updated)))
        }
        SqlStmt::Delete { table, where_expr } => {
            let mut deleted = 0usize;
            if let Some(ref mut tx) = session.active_tx {
                sync_branch_if_needed(db, &session.branch)?;
                let guard = db.read().map_err(SqlError::runtime)?;
                let cat = guard
                    .catalog(&table)
                    .ok_or_else(|| SqlError::runtime(format!("table '{}' not found", table)))?;
                let ver = session
                    .schema_pins
                    .get(&table)
                    .copied()
                    .unwrap_or(cat.latest_version);
                let schema = cat.schema_at(ver).map_err(SqlError::runtime)?;
                let col_names: Vec<String> =
                    schema.columns.iter().map(|c| c.name.clone()).collect();
                let existing = guard
                    .scan_all_rows(&table, Some(ver), None)
                    .map_err(SqlError::runtime)?;
                for (_, row) in existing {
                    if !session.clearance.can_read(&row.meta.confidentiality) {
                        continue;
                    }
                    if let Some(ref expr) = where_expr {
                        if !eval_expr_row(expr, &table, None, &col_names, &row.cells) {
                            continue;
                        }
                    }
                    if let Some(pk) = row.cells[schema.pk_index].known_scalar() {
                        guard
                            .tx_delete(tx, &table, pk)
                            .map_err(SqlError::runtime)?;
                        deleted += 1;
                    }
                }
            } else {
                let mut guard = db.write().map_err(SqlError::runtime)?;
                ensure_branch(&mut guard, &session.branch)?;
                let cat = guard
                    .catalog(&table)
                    .ok_or_else(|| SqlError::runtime(format!("table '{}' not found", table)))?
                    .clone();
                let ver = session
                    .schema_pins
                    .get(&table)
                    .copied()
                    .unwrap_or(cat.latest_version);
                let schema = cat.schema_at(ver).map_err(SqlError::runtime)?;
                let col_names: Vec<String> =
                    schema.columns.iter().map(|c| c.name.clone()).collect();
                let existing = guard
                    .scan_all_rows(&table, Some(ver), None)
                    .map_err(SqlError::runtime)?;
                let mut tx = guard.begin_tx();
                for (_, row) in existing {
                    if !session.clearance.can_read(&row.meta.confidentiality) {
                        continue;
                    }
                    if let Some(ref expr) = where_expr {
                        if !eval_expr_row(expr, &table, None, &col_names, &row.cells) {
                            continue;
                        }
                    }
                    if let Some(pk) = row.cells[schema.pk_index].known_scalar() {
                        guard
                            .tx_delete(&mut tx, &table, pk)
                            .map_err(SqlError::runtime)?;
                        deleted += 1;
                    }
                }
                guard.commit_tx(tx).map_err(SqlError::from_occ)?;
            }
            Ok(SqlResultSet::empty(format!("DELETE {}", deleted)))
        }
        SqlStmt::Select(q) => exec_select(db, session, q),
        SqlStmt::Explain(q) => exec_explain(db, session, q),
        SqlStmt::CreateBranch { name, from } => {
            let mut guard = db.write().map_err(SqlError::runtime)?;
            let base = from.as_deref().unwrap_or(session.branch.as_str());
            let h = guard
                .fork_branch(Some(base), &name)
                .map_err(SqlError::runtime)?;
            Ok(SqlResultSet {
                columns: vec!["branch".into(), "commit".into()],
                rows: vec![vec![Some(name), Some(h.short())]],
                command_tag: "CREATE BRANCH".into(),
            })
        }
        SqlStmt::UseBranch { name } => {
            let mut guard = db.write().map_err(SqlError::runtime)?;
            guard.checkout(&name).map_err(SqlError::runtime)?;
            session.branch = name;
            Ok(SqlResultSet::empty("USE BRANCH"))
        }
        SqlStmt::MergeBranch { source, target } => {
            let mut guard = db.write().map_err(SqlError::runtime)?;
            let dst = target.unwrap_or_else(|| session.branch.clone());
            let rep = guard
                .merge_branch(&source, Some(&dst))
                .map_err(SqlError::runtime)?;
            Ok(SqlResultSet {
                columns: vec![
                    "merge_commit".into(),
                    "rows_merged".into(),
                    "epistemic_keys_merged".into(),
                    "outcomes".into(),
                    "epistemic_conflicts".into(),
                ],
                rows: vec![vec![
                    Some(rep.merge_commit.short()),
                    Some(rep.rows_merged.to_string()),
                    Some(rep.epistemic_keys_merged.to_string()),
                    Some(format!("{:?}", rep.outcomes)),
                    Some(format!("{:?}", rep.epistemic_conflicts)),
                ]],
                command_tag: "MERGE BRANCH".into(),
            })
        }
        SqlStmt::DiffBranch { base, head } => {
            let mut guard = db.write().map_err(SqlError::runtime)?;
            let diff = guard.diff_branches(&base, &head).map_err(SqlError::runtime)?;
            Ok(SqlResultSet {
                columns: vec!["changed_keys".into()],
                rows: vec![vec![Some(diff.len().to_string())]],
                command_tag: "DIFF BRANCH".into(),
            })
        }
        SqlStmt::ShowBranches => {
            let guard = db.read().map_err(SqlError::runtime)?;
            let rows = guard
                .store()
                .repo()
                .list_branches()
                .into_iter()
                .map(|(b, h)| {
                    vec![
                        Some(b.clone()),
                        Some(h.short()),
                        Some((b == session.branch).to_string()),
                    ]
                })
                .collect();
            Ok(SqlResultSet {
                columns: vec!["branch".into(), "commit".into(), "active".into()],
                rows,
                command_tag: "SHOW BRANCHES".into(),
            })
        }
        SqlStmt::ShowTables => {
            let guard = db.read().map_err(SqlError::runtime)?;
            let rows = guard
                .list_tables()
                .into_iter()
                .map(|t| {
                    let cat = guard.catalog(&t).unwrap();
                    vec![
                        Some(t),
                        Some(format!("v{}", cat.latest_version)),
                        Some(cat.world_mode.as_str().into()),
                    ]
                })
                .collect();
            Ok(SqlResultSet {
                columns: vec!["table".into(), "latest_version".into(), "world_mode".into()],
                rows,
                command_tag: "SHOW TABLES".into(),
            })
        }
        SqlStmt::ShowViews => {
            let guard = db.read().map_err(SqlError::runtime)?;
            let rows = guard
                .ivm
                .list_views()
                .into_iter()
                .map(|v| {
                    let st = guard.ivm.view_stats(&v).unwrap();
                    vec![
                        Some(v),
                        Some(st.rows_materialized.to_string()),
                        Some(st.total_deltas_processed.to_string()),
                    ]
                })
                .collect();
            Ok(SqlResultSet {
                columns: vec![
                    "view".into(),
                    "rows_materialized".into(),
                    "deltas_processed".into(),
                ],
                rows,
                command_tag: "SHOW VIEWS".into(),
            })
        }
        SqlStmt::SetSession { key, value } => {
            if let Some(tbl) = key.strip_prefix("schema_version.") {
                let ver = value
                    .parse::<u32>()
                    .map_err(|_| SqlError::syntax(format!("invalid schema version '{}'", value)))?;
                session.schema_pins.insert(tbl.to_string(), ver);
            } else if key.eq_ignore_ascii_case("branch") {
                let mut guard = db.write().map_err(SqlError::runtime)?;
                guard.checkout(&value).map_err(SqlError::runtime)?;
                session.branch = value;
            }
            // Standard Postgres driver SET commands (`client_encoding`, `application_name`, etc.) succeed silently!
            Ok(SqlResultSet::empty("SET"))
        }
        SqlStmt::Checkpoint => {
            let mut guard = db.write().map_err(SqlError::runtime)?;
            ensure_branch(&mut guard, &session.branch)?;
            let h = guard.checkpoint().map_err(SqlError::runtime)?;
            Ok(SqlResultSet {
                columns: vec!["commit".into()],
                rows: vec![vec![Some(h.to_hex())]],
                command_tag: "CHECKPOINT".into(),
            })
        }
        SqlStmt::VacuumGc { keep_history } => {
            let mut guard = db.write().map_err(SqlError::runtime)?;
            let st = guard.gc_compact(keep_history).map_err(SqlError::runtime)?;
            Ok(SqlResultSet {
                columns: vec![
                    "live_objects".into(),
                    "reclaimed_objects".into(),
                    "bytes_reclaimed".into(),
                ],
                rows: vec![vec![
                    Some(st.live_objects.to_string()),
                    Some(st.reclaimed_objects.to_string()),
                    Some(st.bytes_reclaimed.to_string()),
                ]],
                command_tag: "VACUUM GC".into(),
            })
        }
        SqlStmt::SearchBm25 { query, limit } => {
            let mut guard = db.write().map_err(SqlError::runtime)?;
            let tree = guard
                .store_mut()
                .branch_tree_checkpointed(&session.branch)
                .map_err(SqlError::runtime)?;
            let hits = crate::engine::crystallize::search_bm25(
                &tree,
                guard.store().repo().cas(),
                &query,
                limit,
                &session.clearance,
            )
            .map_err(SqlError::runtime)?;
            let rows: Vec<Vec<Option<String>>> = hits
                .into_iter()
                .map(|h| {
                    vec![
                        Some(h.doc_id),
                        Some(h.doc_kind),
                        Some(format!("{:.4}", h.score)),
                        Some(h.snippet),
                    ]
                })
                .collect();
            let n = rows.len();
            Ok(SqlResultSet {
                columns: vec!["doc_id".into(), "doc_kind".into(), "score".into(), "snippet".into()],
                rows,
                command_tag: format!("SEARCH BM25 {}", n),
            })
        }
        SqlStmt::Witness {
            entity,
            attribute,
            as_of_date,
        } => {
            let mut guard = db.write().map_err(SqlError::runtime)?;
            let tree = guard
                .store_mut()
                .branch_tree_checkpointed(&session.branch)
                .map_err(SqlError::runtime)?;
            let mut ctx = crate::engine::QueryContext {
                clearance: session.clearance.clone(),
                ..crate::engine::QueryContext::default()
            };
            if let Some(d) = as_of_date {
                ctx.as_of_date = d;
            }
            let empty = BTreeMap::new();
            let res = crate::engine::resolver::resolve(
                &tree,
                &entity,
                &attribute,
                None,
                &empty,
                &ctx,
            )
            .map_err(SqlError::runtime)?;
            let resolved_sources = res.resolved_sources(&tree).map_err(SqlError::runtime)?;
            let vals: Vec<String> = res.values.iter().map(|v| v.to_string()).collect();
            let cited_ids: Vec<String> = res
                .cited
                .iter()
                .chain(res.disputed_sides.iter())
                .map(|c| c.id.clone())
                .collect();
            let src_refs: Vec<String> = resolved_sources
                .iter()
                .map(|s| format!("{}#{}", s.id, s.content_hash.short()))
                .collect();
            let quotes: Vec<String> = res
                .cited
                .iter()
                .chain(res.disputed_sides.iter())
                .filter_map(|c| c.quote.clone())
                .collect();
            let warns: Vec<String> = res
                .warnings
                .iter()
                .map(|w| w.to_json().to_compact_string())
                .collect();
            Ok(SqlResultSet {
                columns: vec![
                    "verdict".into(),
                    "values".into(),
                    "cited_ids".into(),
                    "sources".into(),
                    "quotes".into(),
                    "warnings".into(),
                ],
                rows: vec![vec![
                    Some(res.verdict.as_str().to_string()),
                    Some(vals.join(" | ")),
                    Some(cited_ids.join(", ")),
                    Some(src_refs.join(", ")),
                    Some(quotes.join(" | ")),
                    Some(warns.join(" | ")),
                ]],
                command_tag: "WITNESS 1".into(),
            })
        }
        SqlStmt::GraphWalk {
            start_id,
            max_hops,
            max_nodes,
        } => {
            let mut guard = db.write().map_err(SqlError::runtime)?;
            let tree = guard
                .store_mut()
                .branch_tree_checkpointed(&session.branch)
                .map_err(SqlError::runtime)?;
            let opts = crate::engine::GraphWalkOptions {
                max_hops,
                max_nodes,
                clearance: session.clearance.clone(),
                ..crate::engine::GraphWalkOptions::default()
            };
            let walk = crate::engine::walk_graph(&tree, &[start_id.as_str()], &opts)
                .map_err(SqlError::runtime)?;
            let rows: Vec<Vec<Option<String>>> = walk
                .nodes
                .into_iter()
                .map(|n| {
                    let via = match n.discovered_via {
                        Some(e) => format!("{} -[{}]-> {}", e.from, e.kind.as_str(), e.to),
                        None => "seed".to_string(),
                    };
                    vec![
                        Some(n.hop.to_string()),
                        Some(n.id),
                        Some(format!("{}.{}", n.entity, n.attribute)),
                        Some(n.value.to_string()),
                        Some(n.status.as_str().to_string()),
                        Some(n.source_ids.join(", ")),
                        Some(via),
                    ]
                })
                .collect();
            let n = rows.len();
            Ok(SqlResultSet {
                columns: vec![
                    "hop".into(),
                    "node_id".into(),
                    "subject".into(),
                    "value".into(),
                    "status".into(),
                    "source_ids".into(),
                    "via_edge".into(),
                ],
                rows,
                command_tag: format!("GRAPH WALK {}", n),
            })
        }
        SqlStmt::RegisterSource {
            source_ref,
            name,
            body,
            encrypt_subject,
        } => {
            let sref = crate::model::SourceRef::parse(&source_ref).map_err(SqlError::syntax)?;
            let mut h = crate::unified::WitnessHarness::from_db(db.clone());
            h.session_mut().branch = session.branch.clone();
            h.session_mut().clearance = session.clearance.clone();
            h.session_mut().principal = session.principal.clone();
            h.session_mut().role = session.role;
            let disp_name = name.unwrap_or_else(|| source_ref.clone());
            let src = if let Some(subj) = encrypt_subject {
                h.register_encrypted_source(
                    &sref,
                    &subj,
                    &disp_name,
                    None,
                    None,
                    body.as_bytes(),
                    session.role,
                    &session.principal,
                )
                .map_err(|e| SqlError::runtime(e.to_string()))?
            } else {
                h.register_source(
                    &sref,
                    &disp_name,
                    None,
                    None,
                    Some(body.as_bytes()),
                    Confidentiality::public(),
                    session.role,
                    &session.principal,
                )
                .map_err(|e| SqlError::runtime(e.to_string()))?
            };
            Ok(SqlResultSet {
                columns: vec!["source_id".into(), "content_hash".into()],
                rows: vec![vec![Some(src.id), Some(src.content_hash.short())]],
                command_tag: "REGISTER SOURCE".into(),
            })
        }
        SqlStmt::ProposeAssertion {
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
        } => {
            let mut h = crate::unified::WitnessHarness::from_db(db.clone());
            h.session_mut().branch = session.branch.clone();
            h.session_mut().clearance = session.clearance.clone();
            h.session_mut().principal = session.principal.clone();
            h.session_mut().role = session.role;
            let mval = scalar_to_model_value(&value);
            let commit_lane = match lane {
                0 => crate::model::CommitLane::Lane0Axiomatic,
                1 => crate::model::CommitLane::Lane1Autonomous,
                _ => crate::model::CommitLane::Lane2Governed,
            };
            let grounding = match (&quote, lane) {
                (Some(q), _) => crate::model::EvidenceGrounding::FullQuote {
                    quote: q.clone(),
                    source_line: "sql".into(),
                },
                (None, 0) => crate::model::EvidenceGrounding::Axiomatic {
                    event_ref: source_ref.clone().unwrap_or_else(|| "sql:lane0".into()),
                },
                _ => crate::model::EvidenceGrounding::NoQuoteYet,
            };
            let prov = if lane == 0 {
                crate::model::Provenance::Axiomatic
            } else {
                crate::model::Provenance::Recorded
            };
            let mut conf = Confidentiality::public();
            if let Some(ref sid) = source_ref {
                if let Ok(Some(src)) = h.get_source(sid) {
                    conf = conf.join(&src.confidentiality);
                }
            }
            if !derived_from.is_empty() {
                if let Ok(mut guard) = db.write() {
                    if let Ok(tree) = guard.store_mut().branch_tree_checkpointed(&session.branch) {
                        for pid in &derived_from {
                            if let Ok(Some(parent)) = crate::engine::resolver::load_assertion(&tree, pid) {
                                conf = conf.join(&parent.confidentiality);
                            }
                        }
                    }
                }
            }
            let parsed_tier = tier
                .as_deref()
                .map(crate::model::MemoryTier::parse)
                .transpose()
                .map_err(SqlError::syntax)?;
            let parsed_evidence = evidence
                .as_deref()
                .map(crate::model::EvidenceLevel::parse)
                .transpose()
                .map_err(SqlError::syntax)?;
            let parsed_ev_type = evidence_type
                .as_deref()
                .map(crate::model::EvidenceType::parse)
                .transpose()
                .map_err(SqlError::syntax)?;
            let is_declared = parsed_ev_type == Some(crate::model::EvidenceType::Declared)
                || parsed_evidence == Some(crate::model::EvidenceLevel::Declared);
            let topic_slug = topic
                .as_deref()
                .map(crate::memory::normalize_topic_slug)
                .filter(|s| !s.is_empty());
            let is_unsorted = topic_slug.is_none()
                || topic_slug.as_deref() == Some(crate::memory::UNSORTED_TOPIC);
            let mut props = BTreeMap::new();
            if let Some(pri) = priority {
                props.insert("priority".to_string(), crate::model::Value::Int(pri));
            }
            let (eff_ttl, eff_half_life) = if is_unsorted && !is_declared && ttl_ms.is_none() {
                props.insert(
                    crate::memory::UNSORTED_DEFAULT_TTL_PROP.to_string(),
                    crate::model::Value::Bool(true),
                );
                (
                    Some(crate::memory::DEFAULT_UNSORTED_TTL_MS),
                    half_life_ms.or(Some(crate::memory::DEFAULT_UNSORTED_HALF_LIFE_MS)),
                )
            } else {
                (ttl_ms, half_life_ms)
            };
            let mem_meta = crate::memory::MemoryMeta {
                evidence: parsed_evidence,
                freshness: None,
                agreement: None,
                lifecycle: None,
                evidence_type: parsed_ev_type,
                source_trust: None,
                watch_globs,
                git_branch,
                env,
                scope,
                tier: parsed_tier,
                ttl_ms: eff_ttl,
                half_life_ms: eff_half_life,
                topic: Some(
                    topic
                        .unwrap_or_else(|| crate::memory::UNSORTED_TOPIC.to_string()),
                ),
            };
            let claim_text = claim
                .unwrap_or_else(|| format!("{}.{} = {}", entity, attribute, format_scalar_plain(&value)));
            let input = crate::engine::ProposalInput {
                entity: entity.clone(),
                attribute: attribute.clone(),
                value: mval,
                polarity: crate::model::Polarity::Positive,
                claim: claim_text,
                particulars: None,
                kind: "fact".into(),
                provenance: prov,
                grounding,
                source_ids: source_ref.into_iter().collect(),
                source_date: Some("2026-12-28".into()),
                source_timestamp: None,
                feature_version: None,
                valid_window: crate::model::ValidWindow::default(),
                properties: props,
                key_spec: None,
                derived_from,
                confidentiality: conf,
                lane: commit_lane,
                hedged: crate::model::TriState::Unattested,
                approval_id: None,
            };
            let a = if lane == 2 {
                h.propose_fact_with_memory(input, mem_meta, &session.principal)
                    .map_err(|e| SqlError::runtime(e.to_string()))?
            } else {
                h.assert_fact_with_memory(input, mem_meta, session.role, &session.principal)
                    .map_err(|e| SqlError::runtime(e.to_string()))?
            };
            if a.status == crate::model::Status::InEffect && !replaces.is_empty() {
                for old_id in &replaces {
                    if old_id != &a.id {
                        let _ = h.record_replacement(
                            old_id,
                            &a.id,
                            crate::model::Role::Owner,
                            &session.principal,
                        );
                    }
                }
            }
            let topic_str = a.effective_topic().to_string();
            Ok(SqlResultSet {
                columns: vec![
                    "assertion_id".into(),
                    "status".into(),
                    "lane".into(),
                    "topic".into(),
                ],
                rows: vec![vec![
                    Some(a.id),
                    Some(a.status.as_str().into()),
                    Some(a.lane.as_str().into()),
                    Some(topic_str),
                ]],
                command_tag: "PROPOSE".into(),
            })
        }
        SqlStmt::Recall {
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
        } => {
            let mut filter_scopes = Vec::new();
            for s in scopes {
                filter_scopes.push(crate::model::ScopeKind::parse(&s).map_err(SqlError::syntax)?);
            }
            let mut req = crate::memory::RecallRequest::new(query, token_budget)
                .with_hop_depth(hop_depth)
                .with_scopes(filter_scopes)
                .with_topics(topics)
                .with_clearance(session.clearance.clone());
            req.include_shadowed = include_shadowed;
            req.as_of_ms = as_of_ms;
            req.git_branch = git_branch;
            req.env = env;

            let res = if !mounts.is_empty() {
                let mut stack = crate::memory::ScopeMountStack::new();
                for spec_s in mounts {
                    let spec = crate::memory::ScopeMountSpec::parse(&spec_s)
                        .map_err(|e| SqlError::syntax(e.to_string()))?;
                    stack
                        .mount_spec(&spec)
                        .map_err(|e| SqlError::runtime(e.to_string()))?;
                }
                stack
                    .recall(&req)
                    .map_err(|e| SqlError::runtime(e.to_string()))?
            } else {
                let mut h = crate::unified::WitnessHarness::from_db(db.clone());
                h.session_mut().branch = session.branch.clone();
                h.session_mut().clearance = session.clearance.clone();
                h.recall(&req)
                    .map_err(|e| SqlError::runtime(e.to_string()))?
            };

            let json_str = res.to_json().to_compact_string();
            let receipt_json = res.receipt.to_json().to_compact_string();
            Ok(SqlResultSet {
                columns: vec![
                    "tokens_used".into(),
                    "token_budget".into(),
                    "truncated".into(),
                    "pinned_count".into(),
                    "claim_count".into(),
                    "edge_count".into(),
                    "warning_count".into(),
                    "elapsed_us".into(),
                    "packed_context".into(),
                    "recall_json".into(),
                    "receipt_summary".into(),
                    "receipt_json".into(),
                ],
                rows: vec![vec![
                    Some(res.tokens_used.to_string()),
                    Some(res.token_budget.to_string()),
                    Some(res.truncated.to_string()),
                    Some(res.pinned_rules.len().to_string()),
                    Some((res.claims.len() + res.session_claims.len()).to_string()),
                    Some(res.edges.len().to_string()),
                    Some(res.warnings.len().to_string()),
                    Some(res.elapsed_us.to_string()),
                    Some(res.packed_context),
                    Some(json_str),
                    Some(res.receipt.summary_line),
                    Some(receipt_json),
                ]],
                command_tag: "RECALL 1".into(),
            })
        }
        SqlStmt::UpdateClaim {
            claim_id,
            claim,
            value,
            topic,
            quote,
            source_ref,
            priority,
        } => {
            let mut h = crate::unified::WitnessHarness::from_db(db.clone());
            h.session_mut().branch = session.branch.clone();
            h.session_mut().clearance = session.clearance.clone();
            h.session_mut().principal = session.principal.clone();
            h.session_mut().role = session.role;
            let resolved_id = {
                let mut guard = db.write().map_err(SqlError::runtime)?;
                let tree = guard
                    .store_mut()
                    .branch_tree_checkpointed(&session.branch)
                    .map_err(SqlError::runtime)?;
                crate::memory::resolve_claim_id_in_tree(&tree, &claim_id)
                    .map_err(SqlError::runtime)?
                    .ok_or_else(|| SqlError::runtime(format!("claim '{}' not found", claim_id)))?
            };
            let old = h
                .get_assertion(&resolved_id)
                .map_err(SqlError::runtime)?
                .ok_or_else(|| SqlError::runtime(format!("claim '{}' not found", resolved_id)))?;
            let red = crate::memory::redact_secrets(&claim);
            let clean_claim = red.sanitized;
            let new_val = value
                .as_ref()
                .map(scalar_to_model_value)
                .unwrap_or_else(|| crate::model::Value::Str(clean_claim.clone()));
            let new_quote = quote.or_else(|| old.grounding.quote_text().map(|s| s.to_string()));
            let new_sources = source_ref
                .map(|s| vec![s])
                .unwrap_or_else(|| old.source_ids.clone());
            let has_q_src = new_quote.is_some() && !new_sources.is_empty();
            let (commit_lane, grounding, eff_role) = if has_q_src {
                (
                    crate::model::CommitLane::Lane1Autonomous,
                    crate::model::EvidenceGrounding::FullQuote {
                        quote: new_quote.unwrap(),
                        source_line: format!("Source: {:?}", new_sources),
                    },
                    session.role,
                )
            } else {
                (
                    crate::model::CommitLane::Lane0Axiomatic,
                    crate::model::EvidenceGrounding::Axiomatic {
                        event_ref: format!("sql_update:{}", old.id),
                    },
                    crate::model::Role::Owner,
                )
            };
            let mut props = old.properties.clone();
            props.insert(
                "updated_from_claim".to_string(),
                crate::model::Value::Str(old.id.clone()),
            );
            if let Some(pri) = priority {
                props.insert("priority".to_string(), crate::model::Value::Int(pri));
            }
            let old_ev = old
                .effective_epistemic_state(crate::storage::repo::now_ms())
                .evidence;
            let mem_meta = crate::memory::MemoryMeta {
                evidence: Some(if has_q_src {
                    crate::model::EvidenceLevel::Verified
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
                topic: Some(topic.unwrap_or_else(|| old.effective_topic().to_string())),
            };
            let input = crate::engine::ProposalInput {
                entity: old.entity.clone(),
                attribute: old.attribute.clone(),
                value: new_val,
                polarity: crate::model::Polarity::Positive,
                claim: clean_claim,
                particulars: old.particulars.clone(),
                kind: old.kind.clone(),
                provenance: if has_q_src {
                    crate::model::Provenance::Recorded
                } else {
                    crate::model::Provenance::Reported
                },
                grounding,
                source_ids: new_sources,
                source_date: old.clocks.source_date.clone(),
                source_timestamp: old.source_timestamp.clone(),
                feature_version: old.feature_version.clone(),
                valid_window: crate::model::ValidWindow::default(),
                properties: props,
                key_spec: old.key_spec.clone(),
                derived_from: old.derived_from.clone(),
                confidentiality: old.confidentiality.clone(),
                lane: commit_lane,
                hedged: crate::model::TriState::AttestedFalse {
                    by: session.principal.clone(),
                    at: "sql_update".into(),
                },
                approval_id: None,
            };
            let updated = h
                .assert_fact_with_memory(input, mem_meta, eff_role, &session.principal)
                .map_err(|e| SqlError::runtime(e.to_string()))?;
            let _ = h.record_replacement(
                &old.id,
                &updated.id,
                crate::model::Role::Owner,
                &session.principal,
            );
            let topic_str = updated.effective_topic().to_string();
            Ok(SqlResultSet {
                columns: vec![
                    "claim_id".into(),
                    "replaced_claim_id".into(),
                    "topic".into(),
                    "status".into(),
                ],
                rows: vec![vec![
                    Some(updated.id),
                    Some(old.id),
                    Some(topic_str),
                    Some(updated.status.as_str().into()),
                ]],
                command_tag: "UPDATE CLAIM".into(),
            })
        }
        SqlStmt::RecategorizeClaim { claim_id, topic } => {
            let mut h = crate::unified::WitnessHarness::from_db(db.clone());
            h.session_mut().branch = session.branch.clone();
            h.session_mut().clearance = session.clearance.clone();
            h.session_mut().principal = session.principal.clone();
            h.session_mut().role = session.role;
            let rep = h
                .recategorize_claim(&claim_id, &topic, session.role, &session.principal)
                .map_err(SqlError::runtime)?;
            Ok(SqlResultSet {
                columns: vec![
                    "claim_id".into(),
                    "old_topic".into(),
                    "new_topic".into(),
                    "matched_existing_topic".into(),
                    "ttl_cleared".into(),
                    "ttl_ms".into(),
                    "freshness".into(),
                ],
                rows: vec![vec![
                    Some(rep.claim_id),
                    Some(rep.old_topic),
                    Some(rep.new_topic),
                    Some(rep.matched_existing_topic.to_string()),
                    Some(rep.ttl_cleared.to_string()),
                    rep.ttl_ms.map(|v| v.to_string()),
                    Some(rep.freshness.as_str().into()),
                ]],
                command_tag: "RECATEGORIZE".into(),
            })
        }
        SqlStmt::PromoteClaim {
            claim_id,
            target_scope,
            from_mount,
            mounts,
        } => {
            let rep = if !mounts.is_empty() {
                let mut stack = crate::memory::ScopeMountStack::new();
                for spec_s in mounts {
                    let spec = crate::memory::ScopeMountSpec::parse(&spec_s)
                        .map_err(|e| SqlError::syntax(e.to_string()))?;
                    stack
                        .mount_spec(&spec)
                        .map_err(|e| SqlError::runtime(e.to_string()))?;
                }
                stack
                    .promote(
                        from_mount.as_deref(),
                        &claim_id,
                        &target_scope,
                        session.role,
                        &session.principal,
                    )
                    .map_err(|e| SqlError::runtime(e.to_string()))?
            } else {
                let scope =
                    crate::model::ScopeKind::parse(&target_scope).map_err(SqlError::syntax)?;
                let mut h = crate::unified::WitnessHarness::from_db(db.clone());
                h.session_mut().branch = session.branch.clone();
                h.session_mut().clearance = session.clearance.clone();
                h.session_mut().principal = session.principal.clone();
                h.session_mut().role = session.role;
                h.promote_claim(&claim_id, scope, session.role, &session.principal)
                    .map_err(|e| SqlError::runtime(e.to_string()))?
            };
            Ok(SqlResultSet {
                columns: vec![
                    "source_claim_id".into(),
                    "source_scope".into(),
                    "target_claim_id".into(),
                    "target_scope".into(),
                    "upgraded_tier".into(),
                    "evidence".into(),
                    "freshness".into(),
                    "evidence_type".into(),
                    "clause_hash".into(),
                    "copied_sources".into(),
                ],
                rows: vec![vec![
                    Some(rep.source_claim_id),
                    Some(rep.source_scope.as_str().into()),
                    Some(rep.target_claim_id),
                    Some(rep.target_scope.as_str().into()),
                    Some(rep.upgraded_tier.as_str().into()),
                    Some(rep.epistemic_state.evidence.as_str().into()),
                    Some(rep.epistemic_state.freshness.as_str().into()),
                    Some(rep.evidence_type.as_str().into()),
                    rep.clause_hash,
                    Some(rep.copied_sources.join(",")),
                ]],
                command_tag: "PROMOTE CLAIM".into(),
            })
        }
        SqlStmt::ShowProposals => {
            let mut h = crate::unified::WitnessHarness::from_db(db.clone());
            h.session_mut().branch = session.branch.clone();
            h.session_mut().clearance = session.clearance.clone();
            let props = h.list_proposals().map_err(SqlError::runtime)?;
            let rows: Vec<Vec<Option<String>>> = props
                .into_iter()
                .map(|a| {
                    vec![
                        Some(a.id),
                        Some(format!("{}.{}", a.entity, a.attribute)),
                        Some(a.value.to_string()),
                        Some(a.author),
                        Some(a.source_ids.join(", ")),
                    ]
                })
                .collect();
            let n = rows.len();
            Ok(SqlResultSet {
                columns: vec![
                    "id".into(),
                    "subject".into(),
                    "value".into(),
                    "author".into(),
                    "source_ids".into(),
                ],
                rows,
                command_tag: format!("SHOW PROPOSALS {}", n),
            })
        }
        SqlStmt::AcceptProposal { id, hedged } => {
            let mut h = crate::unified::WitnessHarness::from_db(db.clone());
            h.session_mut().branch = session.branch.clone();
            h.session_mut().clearance = session.clearance.clone();
            let a = h
                .accept_proposal(&id, hedged, session.role, &session.principal)
                .map_err(|e| SqlError::runtime(e.to_string()))?;
            Ok(SqlResultSet {
                columns: vec!["assertion_id".into(), "status".into()],
                rows: vec![vec![Some(a.id), Some(a.status.as_str().into())]],
                command_tag: "ACCEPT PROPOSAL".into(),
            })
        }
        SqlStmt::RejectProposal { id, reason } => {
            let mut h = crate::unified::WitnessHarness::from_db(db.clone());
            h.session_mut().branch = session.branch.clone();
            h.session_mut().clearance = session.clearance.clone();
            let a = h
                .reject_proposal(&id, &reason, session.role, &session.principal)
                .map_err(|e| SqlError::runtime(e.to_string()))?;
            Ok(SqlResultSet {
                columns: vec!["assertion_id".into(), "status".into()],
                rows: vec![vec![Some(a.id), Some(a.status.as_str().into())]],
                command_tag: "REJECT PROPOSAL".into(),
            })
        }
        SqlStmt::SupersedeSource {
            old_id,
            new_ref,
            body,
        } => {
            let sref = crate::model::SourceRef::parse(&new_ref).map_err(SqlError::syntax)?;
            let mut h = crate::unified::WitnessHarness::from_db(db.clone());
            h.session_mut().branch = session.branch.clone();
            h.session_mut().clearance = session.clearance.clone();
            let rep = h
                .supersede_source(
                    &old_id,
                    &sref,
                    &new_ref,
                    None,
                    None,
                    body.as_bytes(),
                    Confidentiality::public(),
                    session.role,
                    &session.principal,
                )
                .map_err(|e| SqlError::runtime(e.to_string()))?;
            let rechecks: Vec<String> = rep
                .needs_recheck
                .iter()
                .map(|n| format!("{} ({})", n.assertion_id, n.minimal_diff))
                .collect();
            let cascaded: Vec<String> = rep
                .cascaded_stale
                .iter()
                .map(|c| format!("{}@hop{}", c.assertion_id, c.hop))
                .collect();
            Ok(SqlResultSet {
                columns: vec![
                    "new_source_id".into(),
                    "still_backed".into(),
                    "needs_recheck".into(),
                    "directly_invalidated".into(),
                    "cascaded_stale".into(),
                    "watch_events".into(),
                ],
                rows: vec![vec![
                    Some(rep.new_source_id),
                    Some(rep.still_backed.join(", ")),
                    Some(rechecks.join(", ")),
                    Some(rep.directly_invalidated.join(", ")),
                    Some(cascaded.join(", ")),
                    Some(rep.watch_events.len().to_string()),
                ]],
                command_tag: "SUPERSEDE SOURCE".into(),
            })
        }
        SqlStmt::ResolveRecheck {
            id,
            verdict,
            reason,
        } => {
            let parsed_verdict =
                crate::model::RecheckVerdict::parse(&verdict).map_err(SqlError::syntax)?;
            let mut h = crate::unified::WitnessHarness::from_db(db.clone());
            h.session_mut().branch = session.branch.clone();
            h.session_mut().clearance = session.clearance.clone();
            h.session_mut().principal = session.principal.clone();
            h.session_mut().role = session.role;
            // Support unquoted `A-0001` (which SQL lexer tokenizes as `A` `-` `1` -> `"A-1"`) cleanly.
            let resolved_id = if h.get_assertion(&id).map_err(SqlError::runtime)?.is_some() {
                id
            } else if let Some(num_str) = id.strip_prefix("A-") {
                if let Ok(num) = num_str.parse::<u64>() {
                    let padded = format!("A-{:04}", num);
                    if h.get_assertion(&padded).map_err(SqlError::runtime)?.is_some() {
                        padded
                    } else {
                        id
                    }
                } else {
                    id
                }
            } else {
                id
            };
            let rep = h
                .resolve_recheck(
                    &resolved_id,
                    parsed_verdict,
                    &reason,
                    session.role,
                    &session.principal,
                )
                .map_err(|e| SqlError::runtime(e.to_string()))?;
            Ok(SqlResultSet {
                columns: vec![
                    "assertion_id".into(),
                    "verdict".into(),
                    "status".into(),
                    "reason".into(),
                    "cleared_downstream".into(),
                    "updated_downstream".into(),
                ],
                rows: vec![vec![
                    Some(rep.assertion_id),
                    Some(rep.verdict.as_str().into()),
                    Some(rep.status.as_str().into()),
                    Some(rep.reason),
                    Some(rep.cleared_downstream.join(", ")),
                    Some(rep.updated_downstream.join(", ")),
                ]],
                command_tag: "RESOLVE RECHECK".into(),
            })
        }
        SqlStmt::WorldHealth { as_of_date } => {
            let mut h = crate::unified::WitnessHarness::from_db(db.clone());
            h.session_mut().branch = session.branch.clone();
            let rep = h
                .world_health(as_of_date.as_deref())
                .map_err(SqlError::runtime)?;
            Ok(SqlResultSet {
                columns: vec![
                    "active".into(),
                    "pending_proposals".into(),
                    "disputed".into(),
                    "needs_recheck".into(),
                    "premise_tainted".into(),
                    "stale_recheck".into(),
                    "open_gaps".into(),
                ],
                rows: vec![vec![
                    Some(rep.active_in_effect.to_string()),
                    Some(rep.pending_proposals.to_string()),
                    Some(rep.disputed_assertions.join(", ")),
                    Some(rep.needs_recheck_assertions.join(", ")),
                    Some(rep.premise_tainted_assertions.join(", ")),
                    Some(rep.stale_recheck_assertions.join(", ")),
                    Some(rep.open_gaps.to_string()),
                ]],
                command_tag: "WORLD HEALTH".into(),
            })
        }
        SqlStmt::AuditBelief {
            entity,
            attribute,
            as_of_commit,
            valid_date,
        } => {
            let mut h = crate::unified::WitnessHarness::from_db(db.clone());
            h.session_mut().branch = session.branch.clone();
            h.session_mut().clearance = session.clearance.clone();
            h.session_mut().principal = session.principal.clone();
            h.session_mut().role = session.role;
            let cert = h
                .audit_belief(
                    &entity,
                    &attribute,
                    as_of_commit.as_deref(),
                    None,
                    valid_date.as_deref(),
                )
                .map_err(SqlError::runtime)?;
            let vals: Vec<String> = cert.values.iter().map(|v| v.to_string()).collect();
            let quotes: Vec<String> = cert
                .cited_evidence
                .iter()
                .map(|c| {
                    format!(
                        "{}:[{}]:{}",
                        c.assertion_id,
                        c.quote_verification.as_str(),
                        c.quote.as_deref().unwrap_or("")
                    )
                })
                .collect();
            let srcs: Vec<String> = cert
                .cited_evidence
                .iter()
                .flat_map(|c| c.source_refs.iter().map(|s| format!("{}#{}", s.id, s.content_hash.short())))
                .collect();
            Ok(SqlResultSet {
                columns: vec![
                    "verdict".into(),
                    "values".into(),
                    "commit_hash".into(),
                    "tree_root".into(),
                    "sources".into(),
                    "verified_quotes".into(),
                    "certificate_hash".into(),
                ],
                rows: vec![vec![
                    Some(cert.verdict.as_str().into()),
                    Some(vals.join(" | ")),
                    Some(cert.commit_hash.short()),
                    Some(cert.tree_root.short()),
                    Some(srcs.join(", ")),
                    Some(quotes.join(" | ")),
                    Some(cert.certificate_hash.to_hex()),
                ]],
                command_tag: "AUDIT BELIEF".into(),
            })
        }
        SqlStmt::ShredSubject { subject } => {
            let mut h = crate::unified::WitnessHarness::from_db(db.clone());
            h.session_mut().branch = session.branch.clone();
            h.session_mut().principal = session.principal.clone();
            h.session_mut().role = session.role;
            let r = h.shred_subject(&subject).map_err(SqlError::runtime)?;
            Ok(SqlResultSet {
                columns: vec!["subject".into(), "key_id".into(), "was_present".into()],
                rows: vec![vec![
                    Some(r.subject),
                    Some(r.key_id),
                    Some(r.was_present.to_string()),
                ]],
                command_tag: "SHRED SUBJECT".into(),
            })
        }
        SqlStmt::ShowMetrics => {
            let m = db.metrics().snapshot();
            Ok(SqlResultSet {
                columns: vec![
                    "sql_queries".into(),
                    "occ_commits".into(),
                    "occ_conflicts".into(),
                    "occ_retries".into(),
                    "group_batches".into(),
                    "group_ops".into(),
                    "source_ripples".into(),
                    "audit_queries".into(),
                    "shred_events".into(),
                ],
                rows: vec![vec![
                    Some(m.sql_queries.to_string()),
                    Some(m.occ_commits.to_string()),
                    Some(m.occ_conflicts.to_string()),
                    Some(m.occ_retries.to_string()),
                    Some(m.group_batches.to_string()),
                    Some(m.group_ops.to_string()),
                    Some(m.source_ripples.to_string()),
                    Some(m.audit_queries.to_string()),
                    Some(m.shred_events.to_string()),
                ]],
                command_tag: "SHOW METRICS".into(),
            })
        }
        SqlStmt::ShowSessions => {
            let db_dir = {
                let guard = db.read().map_err(SqlError::runtime)?;
                guard.store().repo().root_dir().map(|p| p.to_path_buf())
            };
            let sessions = crate::memory::list_session_compliance(db_dir.as_deref())
                .map_err(SqlError::runtime)?;
            let rows = sessions
                .into_iter()
                .map(|s| {
                    vec![
                        Some(s.session_id.clone()),
                        Some(s.agent.clone()),
                        s.git_branch.clone(),
                        Some(s.recalled_count.to_string()),
                        Some(s.claims_written.to_string()),
                        Some(s.stale_flags_seen.to_string()),
                        Some(s.handoff_written.to_string()),
                        Some(s.compliant().to_string()),
                        Some(s.status().to_string()),
                        Some(s.last_activity_ms.to_string()),
                    ]
                })
                .collect();
            Ok(SqlResultSet {
                columns: vec![
                    "session_id".into(),
                    "agent".into(),
                    "git_branch".into(),
                    "recalled_count".into(),
                    "claims_written".into(),
                    "stale_flags_seen".into(),
                    "handoff_written".into(),
                    "compliant".into(),
                    "status".into(),
                    "last_activity_ms".into(),
                ],
                rows,
                command_tag: "SHOW SESSIONS".into(),
            })
        }
        SqlStmt::ShowTopics { as_of_ms } => {
            let mut h = crate::unified::WitnessHarness::from_db(db.clone());
            h.session_mut().branch = session.branch.clone();
            h.session_mut().clearance = session.clearance.clone();
            let topics = h.list_topics(as_of_ms).map_err(SqlError::runtime)?;
            let n = topics.len();
            let rows = topics
                .into_iter()
                .map(|t| {
                    vec![
                        Some(t.topic),
                        Some(t.active_count.to_string()),
                        Some(t.stale_count.to_string()),
                        Some(t.expired_count.to_string()),
                        Some(t.disputed_count.to_string()),
                        Some(t.verified_count.to_string()),
                        Some(t.declared_count.to_string()),
                        Some(t.inferred_count.to_string()),
                        Some(t.is_unsorted.to_string()),
                        Some(t.latest_tx_ms.to_string()),
                    ]
                })
                .collect();
            Ok(SqlResultSet {
                columns: vec![
                    "topic".into(),
                    "active_count".into(),
                    "stale_count".into(),
                    "expired_count".into(),
                    "disputed_count".into(),
                    "verified_count".into(),
                    "declared_count".into(),
                    "inferred_count".into(),
                    "is_unsorted".into(),
                    "latest_tx_ms".into(),
                ],
                rows,
                command_tag: format!("SHOW TOPICS {}", n),
            })
        }
        SqlStmt::ShowActivity { limit } => {
            let db_dir = {
                let guard = db.read().map_err(SqlError::runtime)?;
                guard.store().repo().root_dir().map(|p| p.to_path_buf())
            };
            let digest = crate::memory::build_recent_activity_digest(db_dir.as_deref(), limit)
                .map_err(SqlError::runtime)?;
            let n = digest.len();
            let rows = digest
                .into_iter()
                .map(|s| {
                    vec![
                        Some(s.session_id),
                        Some(s.agent),
                        s.git_branch,
                        Some(s.files_changed.join(", ")),
                        Some(s.test_status),
                        Some(s.tests_passed.to_string()),
                        Some(s.tests_failed.to_string()),
                        s.last_error_tail,
                        s.summary,
                        Some(s.last_ts_ms.to_string()),
                    ]
                })
                .collect();
            Ok(SqlResultSet {
                columns: vec![
                    "session_id".into(),
                    "agent".into(),
                    "git_branch".into(),
                    "files_changed".into(),
                    "test_status".into(),
                    "tests_passed".into(),
                    "tests_failed".into(),
                    "last_error_tail".into(),
                    "summary".into(),
                    "last_ts_ms".into(),
                ],
                rows,
                command_tag: format!("SHOW ACTIVITY {}", n),
            })
        }
    }
}

fn ensure_branch(guard: &mut RelationalDB, branch: &str) -> Result<(), SqlError> {
    if guard.current_branch() != branch {
        guard.checkout(branch).map_err(SqlError::runtime)?;
    }
    Ok(())
}

fn sync_branch_if_needed(db: &ConcurrentRelationalDB, branch: &str) -> Result<(), SqlError> {
    {
        let guard = db.read().map_err(SqlError::runtime)?;
        if guard.current_branch() == branch {
            return Ok(());
        }
    }
    let mut guard = db.write().map_err(SqlError::runtime)?;
    ensure_branch(&mut guard, branch)
}

fn align_insert_cells(
    db: &RelationalDB,
    table: &str,
    target_v: Option<u32>,
    columns: &Option<Vec<String>>,
    values: Vec<Cell>,
) -> Result<Vec<Cell>, SqlError> {
    let cat = db
        .catalog(table)
        .ok_or_else(|| SqlError::runtime(format!("table '{}' not found", table)))?;
    let v = target_v.unwrap_or(cat.latest_version);
    let schema = cat.schema_at(v).map_err(SqlError::runtime)?;
    match columns {
        None => Ok(values),
        Some(cols) => {
            if cols.len() != values.len() {
                return Err(SqlError::syntax(
                    "INSERT column count does not match VALUES count",
                ));
            }
            let mut aligned = vec![Cell::Unknown; schema.columns.len()];
            for (cname, val) in cols.iter().zip(values.into_iter()) {
                let idx = schema.col_index(cname).ok_or_else(|| {
                    SqlError::runtime(format!("unknown column '{}.{}' at v{}", table, cname, v))
                })?;
                aligned[idx] = val;
            }
            Ok(aligned)
        }
    }
}

fn exec_explain(
    db: &ConcurrentRelationalDB,
    session: &SessionState,
    q: SelectQuery,
) -> Result<SqlResultSet, SqlError> {
    let guard = db.read().map_err(SqlError::runtime)?;
    let mut plan = Vec::new();
    let Some(ref tbl) = q.from_table else {
        plan.push("ConstantProjection (no table scan)".to_string());
        return Ok(SqlResultSet {
            columns: vec!["QUERY PLAN".into()],
            rows: plan.into_iter().map(|l| vec![Some(l)]).collect(),
            command_tag: "EXPLAIN".into(),
        });
    };

    if guard.ivm.has_view(tbl) {
        let st = guard.ivm.view_stats(tbl).unwrap();
        plan.push(format!(
            "IncrementalViewScan on {} (O(1) DBSP materialized: {} rows, {} deltas)",
            tbl, st.rows_materialized, st.total_deltas_processed
        ));
    } else if let Some(ref commit_hex) = q.as_of_commit {
        plan.push(format!(
            "TimeTravelCommitScan on {} AS OF COMMIT {}",
            tbl, commit_hex
        ));
    } else if let Some((ref vcol, ref qv)) = q.vector_order {
        plan.push(format!(
            "TransactionalVectorTopKScan on {}.{} (dim={}, branch={})",
            tbl,
            vcol,
            qv.len(),
            session.branch
        ));
    } else if let Some(cat) = guard.catalog(tbl) {
        let ver = session
            .schema_pins
            .get(tbl)
            .copied()
            .unwrap_or(cat.latest_version);
        let schema = cat.schema_at(ver).map_err(SqlError::runtime)?;
        let pk_name = &schema.columns[schema.pk_index].name;
        if let Some((col, _)) = extract_indexable_predicate(&q.where_expr) {
            if col == *pk_name {
                plan.push(format!(
                    "PrimaryKeyPointLookup on {} (O(log N), lens=v{}, branch={})",
                    tbl, ver, session.branch
                ));
            } else if cat.indexed_cols.contains(&col) {
                plan.push(format!(
                    "SecondaryIndexRangeScan on {}.{} (O(log N + K), lens=v{}, branch={})",
                    tbl, col, ver, session.branch
                ));
            } else {
                plan.push(format!(
                    "BinaryTableScan on {} (lens=v{}, adaptive auto-index tracking on '{}')",
                    tbl, ver, col
                ));
            }
        } else {
            plan.push(format!(
                "BinaryTableScan on {} (lens=v{}, world={}, branch={})",
                tbl,
                ver,
                cat.world_mode.as_str(),
                session.branch
            ));
        }
        for j in &q.joins {
            plan.push(format!(
                "  -> HashJoin {} ON {} = {}",
                j.table, j.left_col, j.right_col
            ));
        }
        if !q.group_by.is_empty() {
            plan.push(format!(
                "  -> SemiringGroupBy ({:?}, preserves Disputed intervals)",
                q.group_by
            ));
        }
    }

    Ok(SqlResultSet {
        columns: vec!["QUERY PLAN".into()],
        rows: plan.into_iter().map(|l| vec![Some(l)]).collect(),
        command_tag: "EXPLAIN".into(),
    })
}

fn exec_select(
    db: &ConcurrentRelationalDB,
    session: &mut SessionState,
    q: SelectQuery,
) -> Result<SqlResultSet, SqlError> {
    // Constant / metadata SELECT without FROM (e.g. `SELECT 1`, `SELECT version()`)
    let Some(from_tbl) = q.from_table.clone() else {
        let mut cols = Vec::new();
        let mut row = Vec::new();
        for item in &q.items {
            match item {
                SelectItem::Literal { val, alias } => {
                    cols.push(alias.clone().unwrap_or_else(|| "?column?".into()));
                    row.push(Some(format_scalar_plain(val)));
                }
                SelectItem::FuncCall { name, alias } => {
                    cols.push(alias.clone().unwrap_or_else(|| name.clone()));
                    let v = match name.to_ascii_lowercase().as_str() {
                        "version" => "PostgreSQL 16.0 (WitnessDB v3)".to_string(),
                        "current_database" => "witnessdb".to_string(),
                        "current_schema" => "public".to_string(),
                        "current_user" => "witness".to_string(),
                        _ => String::new(),
                    };
                    row.push(Some(v));
                }
                _ => {
                    cols.push("?column?".into());
                    row.push(None);
                }
            }
        }
        return Ok(SqlResultSet {
            columns: cols,
            rows: vec![row],
            command_tag: "SELECT 1".into(),
        });
    };

    // Ensure active branch matches this session's branch (fast read-lock no-op in common case).
    sync_branch_if_needed(db, &session.branch)?;

    // Fast path 1: Reading straight from a standing DBSP Incremental View in O(1)!
    {
        let guard = db.read().map_err(SqlError::runtime)?;
        if let Some(vkind) = guard.ivm.view_kind(&from_tbl) {
            return exec_select_ivm_view(&guard, &from_tbl, vkind, &q);
        }
    }

    // Fast path 2: Transactional Vector Top-K Search (`ORDER BY emb <-> [...] LIMIT k`)
    if let Some((ref vcol, ref qvec)) = q.vector_order {
        let guard = db.read().map_err(SqlError::runtime)?;
        let cat = guard
            .catalog(&from_tbl)
            .ok_or_else(|| SqlError::runtime(format!("table '{}' not found", from_tbl)))?;
        let top_k = q.limit.unwrap_or(10);
        let hits = guard
            .vector_search(
                &from_tbl,
                vcol,
                qvec,
                top_k,
                q.at_valid_ts,
                &session.clearance,
                Some(&session.branch),
            )
            .map_err(SqlError::runtime)?;
        let schema = cat.latest_schema();
        let mut cols: Vec<String> = schema.columns.iter().map(|c| c.name.clone()).collect();
        cols.push("_similarity".into());
        let rows: Vec<Vec<Option<String>>> = hits
            .into_iter()
            .map(|h| {
                let mut vals: Vec<Option<String>> =
                    h.row.cells.iter().map(format_cell_wire).collect();
                vals.push(Some(format!("{:.4}", h.similarity)));
                vals
            })
            .collect();
        let n = rows.len();
        return Ok(SqlResultSet {
            columns: cols,
            rows,
            command_tag: format!("SELECT {}", n),
        });
    }

    // Load base rows (choosing Time-Travel, PrimaryKey, Secondary Range Index, or Table Scan!)
    let (base_col_names, base_rows): (Vec<String>, Vec<BinaryRow>) =
        if let Some(ref commit_prefix) = q.as_of_commit {
            let guard = db.read().map_err(SqlError::runtime)?;
            let target_hash = resolve_commit_prefix(&guard, &session.branch, commit_prefix)?;
            let target_v = session.schema_pins.get(&from_tbl).copied();
            let tree = guard
                .store()
                .repo()
                .tree_for_commit(&target_hash)
                .map_err(SqlError::runtime)?;
            let cat_raw = tree
                .get(format!("rel/meta/{}", from_tbl).as_bytes())
                .map_err(SqlError::runtime)?
                .ok_or_else(|| SqlError::runtime(format!("table '{}' missing at commit", from_tbl)))?;
            let cat = crate::relational::TableCatalogEntry::from_json(
                &crate::json::Json::parse(std::str::from_utf8(&cat_raw).unwrap_or("")).map_err(SqlError::runtime)?,
            )
            .map_err(SqlError::runtime)?;
            let v = target_v.unwrap_or(cat.latest_version);
            let cols = cat
                .schema_at(v)
                .map_err(SqlError::runtime)?
                .columns
                .iter()
                .map(|c| c.name.clone())
                .collect();
            let rows = guard
                .scan_table_at_commit(&from_tbl, &target_hash, Some(v))
                .map_err(SqlError::runtime)?
                .into_iter()
                .map(|(_, r)| r)
                .filter(|r| session.clearance.can_read(&r.meta.confidentiality))
                .filter(|r| q.at_valid_ts.map_or(true, |ts| r.meta.is_valid_at(ts)))
                .collect();
            (cols, rows)
        } else if q.joins.is_empty() && extract_indexable_predicate(&q.where_expr).is_some() {
            // Single-table query with an indexable predicate -> leverage PK lookup or secondary/auto-index!
            let (pred_col, range_op) = extract_indexable_predicate(&q.where_expr).unwrap();
            let mut guard = db.write().map_err(SqlError::runtime)?;
            let cat = guard
                .catalog(&from_tbl)
                .ok_or_else(|| SqlError::runtime(format!("table '{}' not found", from_tbl)))?
                .clone();
            let ver = session
                .schema_pins
                .get(&from_tbl)
                .copied()
                .unwrap_or(cat.latest_version);
            let schema = cat.schema_at(ver).map_err(SqlError::runtime)?;
            let cols: Vec<String> = schema.columns.iter().map(|c| c.name.clone()).collect();
            let pk_name = &schema.columns[schema.pk_index].name;
            let branch_arg = if session.branch == guard.current_branch() {
                None
            } else {
                Some(session.branch.as_str())
            };

            let rows = if pred_col == *pk_name && matches!(range_op, RangeOp::Eq(_)) {
                if let RangeOp::Eq(pk_s) = range_op {
                    match guard
                        .get_row(&from_tbl, &pk_s, Some(ver), q.at_valid_ts, &session.clearance, branch_arg)
                        .map_err(SqlError::runtime)?
                    {
                        Some(r) => vec![r],
                        None => Vec::new(),
                    }
                } else {
                    Vec::new()
                }
            } else if cat.latest_schema().col_index(&pred_col).is_some() {
                guard
                    .scan_where(
                        &from_tbl,
                        &pred_col,
                        range_op,
                        Some(ver),
                        q.at_valid_ts,
                        &session.clearance,
                        branch_arg,
                    )
                    .map_err(SqlError::runtime)?
                    .rows
                    .into_iter()
                    .map(|rv| rv.row)
                    .collect()
            } else {
                guard
                    .scan_all_rows(&from_tbl, Some(ver), branch_arg)
                    .map_err(SqlError::runtime)?
                    .into_iter()
                    .map(|(_, r)| r)
                    .filter(|r| session.clearance.can_read(&r.meta.confidentiality))
                    .filter(|r| q.at_valid_ts.map_or(true, |ts| r.meta.is_valid_at(ts)))
                    .collect()
            };
            (cols, rows)
        } else {
            let guard = db.read().map_err(SqlError::runtime)?;
            let cat = guard
                .catalog(&from_tbl)
                .ok_or_else(|| SqlError::runtime(format!("table '{}' not found", from_tbl)))?;
            let ver = session
                .schema_pins
                .get(&from_tbl)
                .copied()
                .unwrap_or(cat.latest_version);
            let cols = cat
                .schema_at(ver)
                .map_err(SqlError::runtime)?
                .columns
                .iter()
                .map(|c| c.name.clone())
                .collect();
            let rows = guard
                .scan_all_rows(&from_tbl, Some(ver), Some(&session.branch))
                .map_err(SqlError::runtime)?
                .into_iter()
                .map(|(_, r)| r)
                .filter(|r| session.clearance.can_read(&r.meta.confidentiality))
                .filter(|r| q.at_valid_ts.map_or(true, |ts| r.meta.is_valid_at(ts)))
                .collect();
            (cols, rows)
        };

    // Build combined tuple table (executing HashJoin for any JOIN clauses!)
    let mut combined_cols: Vec<(String, String)> = base_col_names
        .iter()
        .map(|c| (q.from_alias.clone().unwrap_or_else(|| from_tbl.clone()), c.clone()))
        .collect();
    let mut combined_rows: Vec<(Vec<Cell>, Confidentiality)> = base_rows
        .into_iter()
        .map(|r| (r.cells, r.meta.confidentiality))
        .collect();

    if !q.joins.is_empty() {
        let guard = db.read().map_err(SqlError::runtime)?;
        for j in &q.joins {
            let r_cat = guard
                .catalog(&j.table)
                .ok_or_else(|| SqlError::runtime(format!("join table '{}' not found", j.table)))?;
            let r_ver = session
                .schema_pins
                .get(&j.table)
                .copied()
                .unwrap_or(r_cat.latest_version);
            let r_schema = r_cat.schema_at(r_ver).map_err(SqlError::runtime)?;
            let r_col_names: Vec<String> = r_schema.columns.iter().map(|c| c.name.clone()).collect();
            let r_alias = j.alias.clone().unwrap_or_else(|| j.table.clone());

            // Resolve join column indices on left (combined) and right
            let (l_idx, r_idx) = if let (Some(li), Some(ri)) = (
                find_combined_col(&combined_cols, j.left_table.as_deref(), &j.left_col),
                r_schema.col_index(&j.right_col),
            ) {
                (li, ri)
            } else if let (Some(li), Some(ri)) = (
                find_combined_col(&combined_cols, j.right_table.as_deref(), &j.right_col),
                r_schema.col_index(&j.left_col),
            ) {
                (li, ri)
            } else {
                return Err(SqlError::runtime(format!(
                    "could not resolve JOIN columns {} = {}",
                    j.left_col, j.right_col
                )));
            };

            let r_rows: Vec<BinaryRow> = guard
                .scan_all_rows(&j.table, Some(r_ver), Some(&session.branch))
                .map_err(SqlError::runtime)?
                .into_iter()
                .map(|(_, r)| r)
                .filter(|r| session.clearance.can_read(&r.meta.confidentiality))
                .collect();

            // Hash Join O(|L| + |R|)!
            let mut right_hash: HashMap<Vec<u8>, Vec<BinaryRow>> = HashMap::new();
            for rr in r_rows {
                if let Some(Cell::Known(s)) = rr.cells.get(r_idx) {
                    right_hash.entry(s.canonical_bytes()).or_default().push(rr);
                }
            }
            let mut next_rows = Vec::new();
            for (l_cells, l_conf) in combined_rows {
                if let Some(Cell::Known(ls)) = l_cells.get(l_idx) {
                    if let Some(matches) = right_hash.get(&ls.canonical_bytes()) {
                        for rr in matches {
                            let mut merged = l_cells.clone();
                            merged.extend(rr.cells.iter().cloned());
                            let conf = l_conf.join(&rr.meta.confidentiality);
                            next_rows.push((merged, conf));
                        }
                    }
                }
            }
            for cn in r_col_names {
                combined_cols.push((r_alias.clone(), cn));
            }
            combined_rows = next_rows;
        }
    }

    // Apply WHERE predicate
    if let Some(ref expr) = q.where_expr {
        combined_rows.retain(|(cells, _)| eval_expr_combined(expr, &combined_cols, cells));
    }

    // Check if query is an aggregation (GROUP BY or aggregate functions in SELECT list)
    let has_agg = !q.group_by.is_empty()
        || q.items
            .iter()
            .any(|it| matches!(it, SelectItem::Aggregate { .. }));

    if has_agg {
        return exec_group_by_select(&q, &combined_cols, &combined_rows);
    }

    // Apply ORDER BY
    if !q.order_by.is_empty() {
        let specs: Vec<(usize, bool)> = q
            .order_by
            .iter()
            .filter_map(|o| {
                find_combined_col(&combined_cols, None, &o.col).map(|idx| (idx, o.desc))
            })
            .collect();
        combined_rows.sort_by(|(a, _), (b, _)| {
            for &(idx, desc) in &specs {
                let ord = cmp_cells(&a[idx], &b[idx]);
                if ord != Ordering::Equal {
                    return if desc { ord.reverse() } else { ord };
                }
            }
            Ordering::Equal
        });
    }

    if let Some(lim) = q.limit {
        combined_rows.truncate(lim);
    }

    // Project SELECT items
    let mut out_cols = Vec::new();
    let mut proj_indices: Vec<usize> = Vec::new();
    for item in &q.items {
        match item {
            SelectItem::Wildcard => {
                for (i, (_, cn)) in combined_cols.iter().enumerate() {
                    out_cols.push(cn.clone());
                    proj_indices.push(i);
                }
            }
            SelectItem::Column { table, name, alias } => {
                if name == "*" {
                    for (i, (tn, cn)) in combined_cols.iter().enumerate() {
                        if table.as_deref() == Some(tn.as_str()) {
                            out_cols.push(cn.clone());
                            proj_indices.push(i);
                        }
                    }
                } else {
                    let idx = find_combined_col(&combined_cols, table.as_deref(), name)
                        .ok_or_else(|| SqlError::runtime(format!("unknown column '{}'", name)))?;
                    out_cols.push(alias.clone().unwrap_or_else(|| name.clone()));
                    proj_indices.push(idx);
                }
            }
            _ => {}
        }
    }

    let out_rows: Vec<Vec<Option<String>>> = combined_rows
        .iter()
        .map(|(cells, _)| {
            proj_indices
                .iter()
                .map(|&i| format_cell_wire(&cells[i]))
                .collect()
        })
        .collect();
    let n = out_rows.len();
    Ok(SqlResultSet {
        columns: out_cols,
        rows: out_rows,
        command_tag: format!("SELECT {}", n),
    })
}

fn exec_select_ivm_view(
    db: &RelationalDB,
    view_name: &str,
    vkind: IvmViewKind,
    q: &SelectQuery,
) -> Result<SqlResultSet, SqlError> {
    match vkind {
        IvmViewKind::GroupByAgg {
            group_col,
            agg_col,
            ..
        } => {
            let mut groups = db
                .query_group_by_view(view_name)
                .map_err(SqlError::runtime)?;
            if let Some(lim) = q.limit {
                groups.truncate(lim);
            }
            let cols = vec![
                group_col,
                format!("sum_{}", agg_col),
                "count".into(),
                "interval_min".into(),
                "interval_max".into(),
                "confidentiality".into(),
            ];
            let rows: Vec<Vec<Option<String>>> = groups
                .into_iter()
                .map(|g| {
                    vec![
                        g.group_key.as_ref().map(format_scalar_plain),
                        Some(format_f64_clean(g.confirmed_sum)),
                        Some(g.confirmed_count.to_string()),
                        Some(format_f64_clean(g.interval_sum_min())),
                        Some(format_f64_clean(g.interval_sum_max())),
                        Some(g.confidentiality().to_string()),
                    ]
                })
                .collect();
            let n = rows.len();
            Ok(SqlResultSet {
                columns: cols,
                rows,
                command_tag: format!("SELECT {}", n),
            })
        }
        IvmViewKind::EquiJoin {
            left_table,
            right_table,
            ..
        } => {
            let mut tuples = db.query_join_view(view_name).map_err(SqlError::runtime)?;
            if let Some(lim) = q.limit {
                tuples.truncate(lim);
            }
            let mut cols = Vec::new();
            if let Some(lc) = db.catalog(&left_table) {
                for c in &lc.latest_schema().columns {
                    cols.push(format!("{}.{}", left_table, c.name));
                }
            }
            if let Some(rc) = db.catalog(&right_table) {
                for c in &rc.latest_schema().columns {
                    cols.push(format!("{}.{}", right_table, c.name));
                }
            }
            cols.push("_confidentiality".into());
            let rows: Vec<Vec<Option<String>>> = tuples
                .into_iter()
                .map(|t| {
                    let mut r: Vec<Option<String>> =
                        t.left_row.cells.iter().map(format_cell_wire).collect();
                    r.extend(t.right_row.cells.iter().map(format_cell_wire));
                    r.push(Some(t.confidentiality.to_string()));
                    r
                })
                .collect();
            let n = rows.len();
            Ok(SqlResultSet {
                columns: cols,
                rows,
                command_tag: format!("SELECT {}", n),
            })
        }
    }
}

fn exec_group_by_select(
    q: &SelectQuery,
    combined_cols: &[(String, String)],
    combined_rows: &[(Vec<Cell>, Confidentiality)],
) -> Result<SqlResultSet, SqlError> {
    let g_indices: Vec<usize> = q
        .group_by
        .iter()
        .map(|g| {
            find_combined_col(combined_cols, None, g)
                .ok_or_else(|| SqlError::runtime(format!("GROUP BY column '{}' not found", g)))
        })
        .collect::<Result<Vec<_>, _>>()?;

    // Group rows by encoded group tuple
    let mut buckets: BTreeMap<Vec<u8>, (Vec<Cell>, Vec<&(Vec<Cell>, Confidentiality)>)> =
        BTreeMap::new();
    if g_indices.is_empty() {
        buckets.insert(Vec::new(), (Vec::new(), combined_rows.iter().collect()));
    } else {
        for r in combined_rows {
            let mut key = Vec::new();
            let mut gcells = Vec::with_capacity(g_indices.len());
            for &gi in &g_indices {
                let c = r.0[gi].clone();
                c.encode(&mut key);
                gcells.push(c);
            }
            buckets
                .entry(key)
                .or_insert_with(|| (gcells, Vec::new()))
                .1
                .push(r);
        }
    }

    let mut out_cols = Vec::new();
    for item in &q.items {
        match item {
            SelectItem::Column { name, alias, .. } => {
                out_cols.push(alias.clone().unwrap_or_else(|| name.clone()));
            }
            SelectItem::Aggregate { kind, col, alias } => {
                out_cols.push(alias.clone().unwrap_or_else(|| {
                    format!(
                        "{}({})",
                        kind.as_str(),
                        col.as_deref().unwrap_or("*")
                    )
                }));
            }
            _ => out_cols.push("?col?".into()),
        }
    }

    let mut out_rows = Vec::new();
    for (_, (gcells, rows)) in buckets {
        let mut out_r = Vec::new();
        for item in &q.items {
            match item {
                SelectItem::Column { name, .. } => {
                    if let Some(pos) = q.group_by.iter().position(|g| g == name) {
                        out_r.push(format_cell_wire(&gcells[pos]));
                    } else {
                        out_r.push(None);
                    }
                }
                SelectItem::Aggregate { kind, col, .. } => {
                    let mut st = GroupSemiringState::default();
                    let col_idx = col
                        .as_deref()
                        .and_then(|c| find_combined_col(combined_cols, None, c));
                    for (cells, conf) in &rows {
                        let cell = match col_idx {
                            Some(ci) => &cells[ci],
                            None => &Cell::Known(Scalar::Int64(1)),
                        };
                        st.apply_row(cell, conf, 1);
                    }
                    let val_str = match kind {
                        IvmAggKind::Count => {
                            if st.disputed_count > 0 {
                                format!(
                                    "{}..{}",
                                    st.confirmed_count,
                                    st.confirmed_count + st.disputed_count
                                )
                            } else {
                                st.confirmed_count.to_string()
                            }
                        }
                        IvmAggKind::Sum => {
                            if st.disputed_count > 0 {
                                format!(
                                    "{}..{}",
                                    format_f64_clean(st.interval_sum_min()),
                                    format_f64_clean(st.interval_sum_max())
                                )
                            } else {
                                format_f64_clean(st.confirmed_sum)
                            }
                        }
                        IvmAggKind::Min => st
                            .min_confirmed()
                            .map(format_f64_clean)
                            .unwrap_or_else(|| "NULL".into()),
                        IvmAggKind::Max => st
                            .max_confirmed()
                            .map(format_f64_clean)
                            .unwrap_or_else(|| "NULL".into()),
                        IvmAggKind::Avg => st
                            .avg_confirmed()
                            .map(format_f64_clean)
                            .unwrap_or_else(|| "NULL".into()),
                    };
                    out_r.push(Some(val_str));
                }
                _ => out_r.push(None),
            }
        }
        out_rows.push(out_r);
    }

    if !q.order_by.is_empty() {
        let sort_specs: Vec<(usize, bool)> = q
            .order_by
            .iter()
            .filter_map(|o| {
                out_cols
                    .iter()
                    .position(|c| c == &o.col)
                    .map(|idx| (idx, o.desc))
            })
            .collect();
        if !sort_specs.is_empty() {
            out_rows.sort_by(|a, b| {
                for &(idx, desc) in &sort_specs {
                    let ord = match (a[idx].as_deref(), b[idx].as_deref()) {
                        (Some(sa), Some(sb)) => match (sa.parse::<f64>(), sb.parse::<f64>()) {
                            (Ok(fa), Ok(fb)) => fa.total_cmp(&fb),
                            _ => sa.cmp(sb),
                        },
                        (None, None) => Ordering::Equal,
                        (None, Some(_)) => Ordering::Greater,
                        (Some(_), None) => Ordering::Less,
                    };
                    if ord != Ordering::Equal {
                        return if desc { ord.reverse() } else { ord };
                    }
                }
                Ordering::Equal
            });
        }
    }

    if let Some(lim) = q.limit {
        out_rows.truncate(lim);
    }
    let n = out_rows.len();
    Ok(SqlResultSet {
        columns: out_cols,
        rows: out_rows,
        command_tag: format!("SELECT {}", n),
    })
}

fn resolve_commit_prefix(
    db: &RelationalDB,
    branch: &str,
    prefix: &str,
) -> Result<ContentHash, SqlError> {
    if prefix.len() == 64 {
        return ContentHash::from_hex(prefix).map_err(SqlError::runtime);
    }
    let log = db
        .store()
        .log(Some(branch), 10_000)
        .map_err(SqlError::runtime)?;
    for (h, _) in log {
        if h.to_hex().starts_with(prefix) {
            return Ok(h);
        }
    }
    Err(SqlError::runtime(format!(
        "commit '{}' not found in branch '{}' history",
        prefix, branch
    )))
}

fn extract_indexable_predicate(where_expr: &Option<Expr>) -> Option<(String, RangeOp)> {
    let expr = where_expr.as_ref()?;
    match expr {
        Expr::BinOp { left, op, right } => match (&**left, op, &**right) {
            (Expr::Col { name, .. }, BinOp::Eq, Expr::Lit(s)) => Some((name.clone(), RangeOp::Eq(s.clone()))),
            (Expr::Col { name, .. }, BinOp::Gt, Expr::Lit(s)) => Some((name.clone(), RangeOp::Gt(s.clone()))),
            (Expr::Col { name, .. }, BinOp::Ge, Expr::Lit(s)) => Some((name.clone(), RangeOp::Ge(s.clone()))),
            (Expr::Col { name, .. }, BinOp::Lt, Expr::Lit(s)) => Some((name.clone(), RangeOp::Lt(s.clone()))),
            (Expr::Col { name, .. }, BinOp::Le, Expr::Lit(s)) => Some((name.clone(), RangeOp::Le(s.clone()))),
            (l, BinOp::And, r) => extract_indexable_predicate(&Some(l.clone()))
                .or_else(|| extract_indexable_predicate(&Some(r.clone()))),
            _ => None,
        },
        Expr::Between { expr, lo, hi } => match &**expr {
            Expr::Col { name, .. } => Some((name.clone(), RangeOp::Between(lo.clone(), hi.clone()))),
            _ => None,
        },
        _ => None,
    }
}

fn find_combined_col(
    cols: &[(String, String)],
    table: Option<&str>,
    name: &str,
) -> Option<usize> {
    if let Some(t) = table {
        cols.iter().position(|(tn, cn)| tn == t && cn == name)
    } else {
        cols.iter().position(|(_, cn)| cn == name)
    }
}

fn eval_expr_row(
    expr: &Expr,
    table: &str,
    alias: Option<&str>,
    col_names: &[String],
    cells: &[Cell],
) -> bool {
    let cols: Vec<(String, String)> = col_names
        .iter()
        .map(|c| (alias.unwrap_or(table).to_string(), c.clone()))
        .collect();
    eval_expr_combined(expr, &cols, cells)
}

fn eval_expr_combined(expr: &Expr, cols: &[(String, String)], cells: &[Cell]) -> bool {
    match expr {
        Expr::Not(inner) => !eval_expr_combined(inner, cols, cells),
        Expr::BinOp { left, op: BinOp::And, right } => {
            eval_expr_combined(left, cols, cells) && eval_expr_combined(right, cols, cells)
        }
        Expr::BinOp { left, op: BinOp::Or, right } => {
            eval_expr_combined(left, cols, cells) || eval_expr_combined(right, cols, cells)
        }
        Expr::IsState { expr, state, negated } => {
            let cell = eval_val(expr, cols, cells);
            let m = match (cell, state) {
                (Cell::Known(Scalar::Null), EpistemicTest::Null) => true,
                (Cell::Unknown, EpistemicTest::Unknown) => true,
                (Cell::Disputed(_), EpistemicTest::Disputed) => true,
                (Cell::Provisional(_), EpistemicTest::Provisional) => true,
                (Cell::Refuted, EpistemicTest::Refuted) => true,
                _ => false,
            };
            if *negated { !m } else { m }
        }
        Expr::Between { expr, lo, hi } => {
            let Cell::Known(s) = eval_val(expr, cols, cells) else {
                return false;
            };
            matches!(s.cmp_total(lo), Ordering::Greater | Ordering::Equal)
                && matches!(s.cmp_total(hi), Ordering::Less | Ordering::Equal)
        }
        Expr::InList { expr, items } => {
            let Cell::Known(s) = eval_val(expr, cols, cells) else {
                return false;
            };
            items.iter().any(|it| s.cmp_total(it) == Ordering::Equal)
        }
        Expr::BinOp { left, op, right } => {
            let (Cell::Known(ls), Cell::Known(rs)) =
                (eval_val(left, cols, cells), eval_val(right, cols, cells))
            else {
                return false;
            };
            match op {
                BinOp::Eq => ls.cmp_total(&rs) == Ordering::Equal,
                BinOp::Neq => ls.cmp_total(&rs) != Ordering::Equal,
                BinOp::Lt => ls.cmp_total(&rs) == Ordering::Less,
                BinOp::Le => matches!(ls.cmp_total(&rs), Ordering::Less | Ordering::Equal),
                BinOp::Gt => ls.cmp_total(&rs) == Ordering::Greater,
                BinOp::Ge => matches!(ls.cmp_total(&rs), Ordering::Greater | Ordering::Equal),
                BinOp::Like => match (ls.as_str(), rs.as_str()) {
                    (Some(text), Some(pat)) => sql_like(text, pat),
                    _ => false,
                },
                BinOp::And | BinOp::Or => unreachable!(),
            }
        }
        Expr::Lit(Scalar::Bool(b)) => *b,
        _ => false,
    }
}

fn eval_val(expr: &Expr, cols: &[(String, String)], cells: &[Cell]) -> Cell {
    match expr {
        Expr::Lit(s) => Cell::Known(s.clone()),
        Expr::Col { table, name } => find_combined_col(cols, table.as_deref(), name)
            .and_then(|i| cells.get(i).cloned())
            .unwrap_or(Cell::Unknown),
        _ => Cell::Unknown,
    }
}

fn cmp_cells(a: &Cell, b: &Cell) -> Ordering {
    match (a.known_scalar(), b.known_scalar()) {
        (Some(sa), Some(sb)) => sa.cmp_total(sb),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

fn sql_like(text: &str, pat: &str) -> bool {
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pat.chars().collect();
    let (mut ti, mut pi) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '_' || p[pi] == t[ti]) {
            ti += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == '%' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '%' {
        pi += 1;
    }
    pi == p.len()
}

fn format_scalar_plain(s: &Scalar) -> String {
    match s {
        Scalar::Null => "NULL".into(),
        Scalar::Bool(b) => if *b { "t" } else { "f" }.into(),
        Scalar::Int64(n) => n.to_string(),
        Scalar::Float64(f) => format_f64_clean(*f),
        Scalar::Text(t) => t.clone(),
        Scalar::Bytes(b) => format!("\\x{}", b.iter().map(|x| format!("{:02x}", x)).collect::<String>()),
        Scalar::Timestamp(ts) => ts.to_string(),
        Scalar::Vector(v) => format!(
            "[{}]",
            v.iter()
                .map(|x| format!("{}", x))
                .collect::<Vec<_>>()
                .join(",")
        ),
    }
}

fn format_cell_wire(c: &Cell) -> Option<String> {
    match c {
        Cell::Known(Scalar::Null) => None,
        Cell::Known(s) => Some(format_scalar_plain(s)),
        Cell::Unknown => Some("UNKNOWN".into()),
        Cell::Refuted => Some("REFUTED".into()),
        Cell::Provisional(s) => Some(format!("PROVISIONAL({})", format_scalar_plain(s))),
        Cell::Disputed(vs) => Some(format!(
            "DISPUTED({})",
            vs.iter()
                .map(format_scalar_plain)
                .collect::<Vec<_>>()
                .join(" | ")
        )),
    }
}

fn format_f64_clean(f: f64) -> String {
    if (f - f.round()).abs() < 1e-9 && f.abs() < 1e15 {
        format!("{}", f.round() as i64)
    } else {
        format!("{:.4}", f)
    }
}

fn scalar_to_model_value(s: &Scalar) -> crate::model::Value {
    match s {
        Scalar::Null => crate::model::Value::Null,
        Scalar::Bool(b) => crate::model::Value::Bool(*b),
        Scalar::Int64(n) | Scalar::Timestamp(n) => crate::model::Value::Int(*n),
        Scalar::Float64(f) => crate::model::Value::Float(*f),
        Scalar::Text(t) => crate::model::Value::Str(t.clone()),
        Scalar::Bytes(b) => crate::model::Value::Str(format_scalar_plain(&Scalar::Bytes(b.clone()))),
        Scalar::Vector(v) => crate::model::Value::List(
            v.iter()
                .map(|&x| crate::model::Value::Float(x as f64))
                .collect(),
        ),
    }
}
