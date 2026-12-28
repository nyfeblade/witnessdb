//! SQL Parser, Cost-Based Planner, and Executor for WitnessDB v3 (PostgreSQL-compatible core
//! + additive extensions for branching, time-travel, bidirectional lenses, DBSP IVM, epistemic
//! cell states, and transactional vector similarity).

pub mod ast;
pub mod exec;
pub mod lexer;
pub mod parser;

pub use exec::{execute_sql, SqlError, SqlResultSet};
pub use parser::parse_sql;
