//! WitnessDB: A causal, epistemic, content-addressed Prolly-tree database engine.

pub mod backup;
pub mod bench;
pub mod crypto;
pub mod demo;
pub mod engine;
pub mod enterprise;
pub mod git_sync;
pub mod hash;
pub mod json;
pub mod mcp;
pub mod memory;
pub mod model;
pub mod pgwire;
pub mod query;
pub mod relational;
pub mod sql;
pub mod storage;
pub mod unified;

pub use backup::{
    export_wdb_file, import_wdb_file, restore_from_backup, sync_backup_mirror, BackupSyncStats,
    RestoreStats, WdbArchiveStats,
};
pub use crypto::{DecryptedPayload, EnvelopeCiphertext, ShredReceipt, SubjectKeyStore};
pub use engine::{
    AuditedEvidenceItem, CascadedStaleNode, EdgeKind, ForensicAuditCertificate, GraphEdge,
    GraphNode, GraphWalkOptions, GraphWalkResult, NeedsRecheckItem, ProposalInput, QueryContext,
    QuoteVerificationStatus, RecheckResolutionReport, WitnessDB, WorldHealthReport,
    WorldRippleReport,
};
pub use enterprise::{AuditEntry, AuditLog, AuthClaims, AuthPrincipal, ClaimMapper};
pub use git_sync::{
    install_git_hooks, sync_from_git, uninstall_git_hooks, GitGlobInvalidation, GitSyncOptions,
    GitSyncReport, GitSyncedSource, HookInstallReport,
};
pub use memory::{
    cosine_similarity, estimate_tokens, generate_harness_setup, glob_match, matches_any_glob,
    BucketStats, EdgeRelation, Embedder, InMemoryHttpsSyncRelay, MemoryClaimInput, MemoryError,
    MemoryMeta, MountInfo, OmittedReasons, OverriddenClaimRef, PromoteReport, RecallBuckets,
    RecallReceipt, RecallRequest, RecallResult, RecalledClaim, RecalledEdge, RecalledWarning,
    ScopeMount, ScopeMountSpec, ScopeMountStack, SelectionReason, SessionExitReport,
    SessionExitSkipped, SetupBundle, SetupOptions, StaleExcludedEntry, SyncEndpoint,
    SyncEndpointKind, SyncReceipt, SyncTransport,
};
pub use model::{
    classify_conflict, AgreementState, ClauseAnchor, ConflictClass, EpistemicState, EvidenceLevel,
    EvidenceType, FreshnessState, LifecycleState, MemoryTier, MountAccess, RecheckPending,
    RecheckVerdict, ResolvedSourceRef, ScopeKind, SourceRef,
};
pub use pgwire::{PgWireClient, PgWireServer};
pub use query::{execute_wql, parse_wql, QueryOutput};
pub use relational::{
    ConcurrentRelationalDB, EngineMetrics, GroupCommitHandle, MetricsSnapshot, QueuedWriteOp,
    RelationalDB, SessionState,
};
pub use sql::{execute_sql, SqlError, SqlResultSet};
pub use unified::{ProofBundle, WitnessHarness};
