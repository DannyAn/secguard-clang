package db

import "encoding/json"

// applyStructuredFromProperties fills Summary/Reasoning/FixStrategy/ExceptionCheck
// from the free-form properties JSON when the dedicated fields are empty. This
// lets the agent carry multi-line reasoning and fix code inside a single-line
// JSON payload (newlines are escaped by JSON encoding), so it survives argument
// passing regardless of the invoking shell.
func (f *Finding) ApplyStructuredFromProperties() {
	if f.Properties == "" {
		return
	}
	var p struct {
		Summary        string `json:"summary"`
		Reasoning      string `json:"reasoning"`
		FixStrategy    string `json:"fix_strategy"`
		ExceptionCheck string `json:"exception_check"`
		Variable       string `json:"variable"`
	}
	if err := json.Unmarshal([]byte(f.Properties), &p); err != nil {
		return
	}
	if f.Summary == "" {
		f.Summary = p.Summary
	}
	if f.Reasoning == "" {
		f.Reasoning = p.Reasoning
	}
	if f.FixStrategy == "" {
		f.FixStrategy = p.FixStrategy
	}
	if f.ExceptionCheck == "" {
		f.ExceptionCheck = p.ExceptionCheck
	}
	if f.Variable == "" {
		f.Variable = p.Variable
	}
}

// StatusAutoConfirmed is the status of a finding the convergence pipeline wrote
// directly (suspicion_level "confirmed", proved by a flow filter or detector)
// without a first-round AI classification. The agent re-reviews it in the same
// classification loop (`report --list-auto-confirmed` + `report --review-json`)
// and records the verdict in review_status. It is a first-class verdict:
// EffectiveStatus/FinalStatus map it to "confirmed" so it reaches every export,
// but it is excluded from the
// per-type `written_count` (which counts AI-written verdicts only), so the
// orchestrator's resume check still detects "suspected/possible candidates the
// AI never classified" rather than being masked by the machine rows.
const StatusAutoConfirmed = "auto-confirmed"

// Independent finding validation verdicts (the "AI 研判兜底" stage). The
// validator re-checks EVERY confirmed finding — machine auto-confirmed and AI
// triage-confirmed alike — against the real source, and writes one of these:
//
//   - ValidationConfirmed: sufficient evidence; reaches the final confirmed
//     export under --output-mode strict/balanced.
//   - ValidationRejected: proven false positive; excluded from the confirmed
//     export but kept as an audit-trail dismissal.
//   - ValidationUncertain: cannot settle; deferred (never silently confirmed).
//   - ValidationNeedsEvidence: a named missing fact could settle it; deferred.
//   - ValidationReviewError: model/tool/infra failure; deferred (never treated
//     as confirmed).
const (
	ValidationConfirmed     = "confirmed"
	ValidationRejected      = "rejected"
	ValidationUncertain     = "uncertain"
	ValidationNeedsEvidence = "needs_evidence"
	ValidationReviewError   = "review_error"
)

// EffectiveStatus returns the BINARY post-review verdict for a finding:
// confirmed (a real defect) or dismissed (everything else, including a legacy
// `suspected`/`suspected-kept` spelling that predates the binary model). The
// second-round review (ReviewStatus) overrides the first-pass status. This is
// the single source of truth for developer-facing counts.
func (f *Finding) EffectiveStatus() string {
	switch f.ReviewStatus {
	case "confirmed", "ai_confirmed":
		return "confirmed"
	case "dismissed", "suspected-kept", "false_positive": // legacy: keep-suspected == not confirmed == dismissed
		return "dismissed"
	case "needs_more_evidence":
		// Conservative: the reviewer could neither confirm nor refute the
		// finding, so the first-pass (pipeline) verdict stands.
	}
	if f.Status == StatusAutoConfirmed {
		return "confirmed"
	}
	if f.Status == "suspected" { // legacy: unsettled == not confirmed == dismissed
		return "dismissed"
	}
	return f.Status
}

// FinalStatus returns the verdict that is allowed to reach the final export
// (result.sarif / result.xlsx / report.md / findings/). The AI verdict is
// BINARY: confirmed or dismissed. A legacy `suspected` / `suspected-kept`
// spelling maps to dismissed (it was never a proven defect), so a pre-binary
// database still reads cleanly without a third state.
//
// The returned value is "", "confirmed", or "dismissed". "" means "not part of
// the final result" (e.g. the DB default "open") and must be filtered out by
// every exporter.
func (f *Finding) FinalStatus() string {
	switch f.ReviewStatus {
	case "confirmed", "ai_confirmed":
		return "confirmed"
	case "dismissed", "suspected-kept", "false_positive":
		return "dismissed"
	case "needs_more_evidence":
		// Conservative: fall through to the first-pass status so an inconclusive
		// review never drops a potential real defect.
	}
	switch f.Status {
	case "confirmed", StatusAutoConfirmed:
		return "confirmed"
	case "dismissed", "suspected":
		return "dismissed"
	}
	return ""
}

type File struct {
	ID        int64
	Path      string
	Language  string
	Checksum  string
	LOC       int
	CreatedAt int64
}

type Function struct {
	ID         int64
	FileID     int64
	Name       string
	Signature  string
	ReturnType string
	IsStatic   bool
	StartLine  int
	EndLine    int
}

type FunctionDeclaration struct {
	ID         int64
	FileID     int64
	Name       string
	Signature  string
	ReturnType string
	StartLine  int
}

// InlineSuppression is one in-source suppression directive resolved to its
// target line (GAP-11). Line is the SUPPRESSED line; VulnType is a kebab-case
// type or "all".
type InlineSuppression struct {
	ID       int64
	FileID   int64
	Line     int
	VulnType string
	Reason   string
}

// FuncPtrWrite is one function-pointer slot -> target wiring (GAP-02): a slot
// (struct field or function-pointer variable) assigned a function name.
type FuncPtrWrite struct {
	ID         int64
	SlotName   string
	TypeName   string
	TargetName string
	File       string
	Line       int
}

// CandidateVerdict is one AI DISMISSED candidate (P0-1): the dismissed-only
// ledger that lets the orchestrator recover a breakpoint without re-reading
// every candidate index.
type CandidateVerdict struct {
	ID           int64
	ScanID       string
	VulnType     string
	RuleID       string
	FilePath     string
	LineNumber   int
	FunctionName string
	Variable     string
	Verdict      string
	Reason       string
}

// VerificationResult is one persisted Independent Verification Kernel verdict
// (Shadow Mode audit trail). It mirrors the verify package's Result plus the
// claim's identifying context, keyed by ClaimID so a re-verification is an
// idempotent update.
type VerificationResult struct {
	ID               int64
	ClaimID          string
	FindingID        int64
	ScanID           string
	VulnType         string
	Stance           string
	State            string
	Strength         string
	FindingDirection string
	Stale            bool
	ChecksJSON       string
	CreatedAt        int64
}

type Variable struct {
	ID              int64
	FunctionID      int64
	Name            string
	Type            string
	StorageClass    string
	DeclarationLine int
	IsPointer       bool
	IsNullable      bool
	SourceKind      string
}

// FileScopeVariable is a file-scope (global) variable declaration: `static T g`
// or `T g` / `extern T g` at translation-unit level. It is the symbol table the
// interprocedural alias graph consumes so `g = p` is recognized as a GLOBAL
// alias only when g is a real file-scope name, and so a `static` g (internal
// linkage, one object per file) is never conflated with an `extern` g (external
// linkage, one object program-wide).
type FileScopeVariable struct {
	ID     int64
	FileID int64
	Name   string
	Type   string
	// StorageClass is "static" (internal linkage) or "extern" (external linkage,
	// including the default for a non-static file-scope declaration).
	StorageClass    string
	DeclarationLine int
	IsPointer       bool
}

type Expression struct {
	ID         int64
	FunctionID int64
	Text       string
	Line       int
	ExprType   string
}

type Type struct {
	ID   int64
	Name string
	Kind string
}

type Location struct {
	ID     int64
	FileID int64
	Line   int
	Column int
}

type GraphNode struct {
	ID         int64
	EntityType string
	EntityID   int64
	Properties string
}

type GraphEdge struct {
	ID         int64
	SrcID      int64
	DstID      int64
	EdgeType   string
	Properties string
}

type SecurityEvent struct {
	ID         int64
	EventType  string
	EntityID   int64
	LocationID int64
	Properties string
}

// BatchEvent is one pending security event plus its own location, collected by
// a detector before a batched flush (see SecurityEventStore.InsertEventBatch).
type BatchEvent struct {
	EventType  string
	EntityID   int64
	FileID     int64
	Line       int
	Column     int
	Properties string
}

type Finding struct {
	ID     int64  `json:"id"`
	RuleID string `json:"rule_id"`
	// VulnType is the owning vulnerability type (kebab-case), the single
	// aggregation key for scan/status/audit. It is empty for legacy rows written
	// before the column existed; consumers fall back to TypeForCWE(RuleID).
	VulnType     string  `json:"vuln_type,omitempty"`
	Severity     string  `json:"severity"`
	Confidence   float64 `json:"confidence"`
	Evidence     string  `json:"evidence"`
	Status       string  `json:"status"`
	FilePath     string  `json:"file_path"`
	LineNumber   int     `json:"line_number"`
	FunctionName string  `json:"function_name"`
	// Variable is the sink/source variable the finding is about (e.g. the
	// dereferenced pointer, the leaked allocation). It is populated by the AI
	// classifier from the candidate index and by the auto-confirm path from the
	// candidate's target; it makes machine exports self-describing.
	Variable        string `json:"variable,omitempty"`
	Properties      string `json:"properties,omitempty"`
	Summary         string `json:"summary,omitempty"`
	Reasoning       string `json:"reasoning,omitempty"`
	FixStrategy     string `json:"fix_strategy,omitempty"`
	ExceptionCheck  string `json:"exception_check,omitempty"`
	ReviewStatus    string `json:"review_status,omitempty"`
	ReviewReasoning string `json:"review_reasoning,omitempty"`
	// ValidationStatus / ValidationReasoning hold the INDEPENDENT finding
	// validation verdict (the "AI 研判兜底" stage): confirmed, rejected,
	// uncertain, needs_evidence, review_error, or "" (unvalidated). It is
	// orthogonal to status (machine/triage) and review_status (machine
	// re-review), and gates the final export under --output-mode
	// strict/balanced. It applies to every confirmed finding, not just the
	// machine auto-confirmed ones the bounded Step 5.5 re-review covers.
	ValidationStatus    string `json:"validation_status,omitempty"`
	ValidationReasoning string `json:"validation_reasoning,omitempty"`
	ScanID              string `json:"scan_id,omitempty"`
	// Fingerprint is a content-addressed, scan-independent identity for a
	// finding (rule_id + file + function + sink-statement text). It lets the
	// incremental-review pipeline dedup a finding across scans and against a
	// full-scan baseline even when the line number drifts.
	Fingerprint string `json:"fingerprint,omitempty"`
	CreatedAt   int64  `json:"created_at"`
}

type ReviewSession struct {
	ID           int64  `json:"id"`
	ReviewID     string `json:"review_id"`
	Kind         string `json:"kind"`
	BaseRef      string `json:"base_ref"`
	HeadRef      string `json:"head_ref"`
	BaseSHA      string `json:"base_sha"`
	HeadSHA      string `json:"head_sha"`
	ChangedFiles string `json:"changed_files,omitempty"`
	Status       string `json:"status"`
	CreatedAt    int64  `json:"created_at"`
	UpdatedAt    int64  `json:"updated_at"`
}

type ScanStat struct {
	ID            int64  `json:"id"`
	ScanID        string `json:"scan_id"`
	VulnType      string `json:"vuln_type"`
	SeedCount     int    `json:"seed_count"`
	FinalCount    int    `json:"final_count"`
	FilterChain   string `json:"filter_chain"`
	AIStageStatus string `json:"ai_stage_status"`
	CreatedAt     int64  `json:"created_at"`
}

// ScanRun is the scan-level performance/convergence summary written once per
// `secguard scan` run. Durations are milliseconds; report_bytes is the combined
// byte size of report.md + candidates.sarif; evidence_bytes is the candidates/
// tree the AI classifier reads. seed_count/final_count aggregate the per-type
// scan_stats so the raw->converged reduction is queryable across scans without
// joining every type row.
type ScanRun struct {
	ID               int64  `json:"id"`
	ScanID           string `json:"scan_id"`
	SourceRevision   string `json:"source_revision,omitempty"`
	DurationMs       int64  `json:"duration_ms"`
	AIDurationMs     int64  `json:"ai_duration_ms"`
	AIDurationSource string `json:"ai_duration_source,omitempty"`
	IndexMs          int64  `json:"index_ms"`
	GraphMs          int64  `json:"graph_ms"`
	DetectorsMs      int64  `json:"detectors_ms"`
	PlanMs           int64  `json:"plan_ms"`
	ReportMs         int64  `json:"report_ms"`
	FilesIndexed     int    `json:"files_indexed"`
	FunctionsIndexed int    `json:"functions_indexed"`
	SeedCount        int    `json:"seed_count"`
	FinalCount       int    `json:"final_count"`
	ReportBytes      int64  `json:"report_bytes"`
	EvidenceBytes    int64  `json:"evidence_bytes"`
	CreatedAt        int64  `json:"created_at"`
	CompletionState  string `json:"completion_state,omitempty"`
	ScanMode         string `json:"scan_mode,omitempty"`
}

// ScanIncompleteTask is one task that could not complete during a scan — a
// planner type that crashed, a detector that errored, a function that timed
// out. It is the checkpoint ledger for the unified completion_state semantics:
// a scan marked 'incomplete' or 'failed' carries the set of phases that did not
// finish, so a resume re-runs only those instead of the whole pipeline.
type ScanIncompleteTask struct {
	ID         int64  `json:"id"`
	ScanID     string `json:"scan_id"`
	Phase      string `json:"phase"`
	FunctionID int64  `json:"function_id,omitempty"`
	FilePath   string `json:"file_path,omitempty"`
	Scale      int    `json:"scale,omitempty"`
	Reason     string `json:"reason"`
	Detail     string `json:"detail,omitempty"`
	CreatedAt  int64  `json:"created_at"`
}

// PerTypeStatus is the per-vulnerability-type progress record for the
// `secguard status --per-type` resume-scan view. CandidateCount comes from
// scan_stats.final_count (the convergence pipeline's candidate output);
// WrittenCount is the live COUNT over findings for that (scan_id, rule_id);
// TerminalState is derived: done / in-progress / pending / unknown. It is the
// authoritative resume state — the orchestrator queries it to decide which
// types still need classification after an interrupted scan.
type PerTypeStatus struct {
	VulnType string `json:"vuln_type"`
	CWE      string `json:"cwe"`
	// SeedCount is the raw detector-seed count for this type (scan_stats.seed_count),
	// before the convergence filter chain and location dedup. It is the raw
	// denominator the orchestrator reconciles candidate_count against.
	SeedCount      int `json:"seed_count"`
	CandidateCount int `json:"candidate_count"`
	WrittenCount   int `json:"written_count"`
	// AutoConfirmed is the count of findings the pipeline wrote straight to
	// findings/ as `auto-confirmed` (machine verdict) for this type.
	AutoConfirmed int `json:"auto_confirmed"`
	// UnreviewedAutoConfirmed is the subset of AutoConfirmed that has no AI
	// re-review verdict yet (review_status NULL/''). A nonzero value means this
	// type still needs a re-review subagent even when candidate_count == 0.
	UnreviewedAutoConfirmed int    `json:"unreviewed_auto_confirmed"`
	TerminalState           string `json:"terminal_state"`
	AIStageStatus           string `json:"ai_stage_status"`
}

type FunctionSummary struct {
	FunctionID        int64
	ReturnNullable    bool
	ParameterNullable string
	SideEffect        string
	SummaryJSON       string
}

// SettlementStat is one settled batch's self-reported accounting, persisted from
// the security-auditor subagent's O2 settlement file when `status --reports`
// parses it. It closes the r_type feedback loop (evidence_opens per classified
// candidate) and powers the already_covered_ranges idempotency check — both
// computed by the engine, never by the LLM orchestrator. wall_ms is the batch
// wall-clock when known (0 = not recorded: the settlement file carries no
// dispatch timestamp). queue_ms/work_ms are the dispatch→start and start→finish
// split when the report carries dispatched_at/started_at timestamps.
// finished_at is the settlement file's mtime (unix ms), the batch completion
// time the engine uses to self-measure the AI stage; 0 = not recorded (an older
// scan, or a claim row that has not settled).
type SettlementStat struct {
	ID            int64
	ScanID        string
	VulnType      string
	RangeStr      string
	SubagentID    string
	Written       int
	Dismissed     int
	EvidenceOpens int
	SourceReads   int
	RepoGreps     int
	NeedsContext  int
	Status        string
	RetryCount    int
	WallMS        int64
	QueueMS       int64
	WorkMS        int64
	FinishedAt    int64
	CreatedAt     int64
	// HeartbeatAt is the lease's last proof of life (unix MILLISECONDS, the
	// same epoch as created_at/finished_at, issue #253 P1-1): a fresh
	// settlement chunk/report renews it, so a slow-but-alive heavy batch is
	// never reclaimed at the claim TTL. Staleness is judged against
	// COALESCE(heartbeat_at, created_at) — never against creation time alone.
	HeartbeatAt int64
}

// SettlementClaim is the result of the pre-dispatch placeholder:
// ClaimSettlementRange atomically reserves one (scan_id, vuln_type, range_str)
// batch so two orchestrators racing on the same range cannot both spawn a
// worker. Claimed=false carries the current holder/status so the caller can
// report the reason without a second query.
type SettlementClaim struct {
	Claimed    bool   `json:"claimed"`
	Reason     string `json:"reason"`
	ScanID     string `json:"scan_id"`
	VulnType   string `json:"vuln_type"`
	Range      string `json:"range"`
	Holder     string `json:"holder"`
	Status     string `json:"status"`
	RetryCount int    `json:"retry_count"`
	AgeMS      int64  `json:"age_ms,omitempty"`
}
