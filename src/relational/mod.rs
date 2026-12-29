//! WitnessDB v2 General-Purpose Relational, IVM (DBSP), Schema Lens, and Vector Engine.

pub mod codec;
pub mod concurrent;
pub mod engine;
pub mod index;
pub mod ivm;
pub mod schema;

pub use codec::{
    decode_order_key_prefix, encode_order_key, BinaryRow, Cell, RowMeta, Scalar,
};
pub use concurrent::{
    ConcurrentRelationalDB, EngineMetrics, GroupCommitHandle, MetricsSnapshot, QueuedWriteOp,
    SessionState,
};
pub use engine::{
    MergeOutcome, OccError, RangeOp, RelationalDB, RelationalMergeReport, RowView, Transaction,
};
pub use index::{AutoIndexEvent, VectorHit};
pub use ivm::{
    GroupSemiringState, IvmAggKind, IvmDeltaEvent, IvmEngine, IvmInvariant, IvmViewKind,
    IvmViewStats, ZSet,
};
pub use schema::{
    ColType, ColumnDef, ColumnMergeLaw, LensOp, TableCatalogEntry, TableSchemaVersion, WorldMode,
};
