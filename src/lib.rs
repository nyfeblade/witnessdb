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
    install_git_hooks, sync_from_git, uninstall_git_hooks, GitGlobInvalidation, GitRenamedSource,
    GitSyncBatchEvent, GitSyncOptions, GitSyncReport, GitSyncedSource, HookInstallReport,
};
pub use memory::{
    build_recall_packet_from_result, cosine_similarity, detect_git_branch_readonly,
    detect_git_repo_and_head_readonly, estimate_tokens, extract_session_candidates,
    gc_archive_stale_claims, generate_harness_setup, get_session_compliance, glob_match,
    ingest_session_into_db, list_session_compliance, matches_any_glob, record_session_compliance,
    redact_secrets, render_bootstrap_stub_md, render_lifecycle_hooks_json, resolve_default_agent,
    resolve_default_session_id, run_doctor, BucketStats, ComplianceDelta, DoctorCheck,
    DoctorReport, EdgeRelation, Embedder, IgnoreMatcher, InMemoryHttpsSyncRelay,
    IngestSessionOptions, IngestSessionReport, MemoryClaimInput, MemoryError, MemoryGcReport,
    MemoryMeta, MountInfo, OmittedReasons, OverriddenClaimRef, PromoteReport, RecallBuckets,
    RecallPacketOptions, RecallPacketResult, RecallReceipt, RecallRequest, RecallResult,
    RecalledClaim, RecalledEdge, RecalledWarning, RedactionResult, ScopeMount, ScopeMountSpec,
    ScopeMountStack, SelectionReason, SessionComplianceStats, SessionExitReport,
    SessionExitSkipped, SetupBundle, SetupOptions, StagedSessionCandidate, StaleExcludedEntry,
    SyncEndpoint, SyncEndpointKind, SyncReceipt, SyncTransport, DEFAULT_IGNORE_PATTERNS,
};
pub use model::{
    classify_conflict, AgreementState, ClauseAnchor, ConflictClass, EpistemicState, EvidenceLevel,
    EvidenceType, FreshnessState, LifecycleState, MemoryTier, MountAccess, RecheckPending,
    RecheckVerdict, ResolvedSourceRef, ScopeKind, SourceRef, SourceTrust,
};
pub use pgwire::{PgWireClient, PgWireServer};
pub use query::{execute_wql, parse_wql, QueryOutput};
pub use relational::{
    ConcurrentRelationalDB, EngineMetrics, GroupCommitHandle, MetricsSnapshot, QueuedWriteOp,
    RelationalDB, SessionState,
};
pub use sql::{execute_sql, SqlError, SqlResultSet};
pub use unified::{ProofBundle, WitnessHarness};
