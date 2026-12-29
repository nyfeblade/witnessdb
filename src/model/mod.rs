pub mod lattice;
pub mod record;
pub mod source_ref;
pub mod types;

pub use lattice::{Clearance, Confidentiality, Label};
pub use record::{
    classify_conflict, ApprovalRecord, Assertion, ClauseAnchor, CompletenessWitness, GapEvent,
    GapKind, KeySpec, PrecedenceRule, Procedure, ProcedureBranch, ProcedureStep, RecheckPending,
    RecheckVerdict, SourceArtifact, WatchEvent, WatchSpec,
};
pub use source_ref::{ResolvedSourceRef, SourceRef};
pub use types::{
    add_days_ymd, AgreementState, Clock4, CommitLane, ConflictClass, EpistemicState,
    EvidenceGrounding, EvidenceLevel, EvidenceType, FreshnessState, LifecycleState, MemoryTier,
    MergePolicy, MountAccess, NoReason, Polarity, Provenance, Role, ScopeKind, SourceTrust,
    SourceType, Status, TriState, ValidWindow, Value, Verdict, Warning,
};
