package db

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

const SchemaDDL = `
-- Pragmas
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;

-- ============================================================
-- Layer 1: Program Facts (most stable, vulnerability-agnostic)
-- ============================================================

CREATE TABLE IF NOT EXISTS files (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    path        TEXT NOT NULL UNIQUE,
    language    TEXT DEFAULT 'c',
    checksum    TEXT,
    loc         INTEGER,
    created_at  INTEGER
);

CREATE TABLE IF NOT EXISTS functions (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id      INTEGER NOT NULL,
    name         TEXT,
    signature    TEXT,
    return_type  TEXT,
    is_static    BOOLEAN,
    start_line   INTEGER,
    end_line     INTEGER,
    FOREIGN KEY(file_id) REFERENCES files(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS function_declarations (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id      INTEGER NOT NULL,
    name         TEXT NOT NULL,
    signature    TEXT,
    return_type  TEXT,
    start_line   INTEGER,
    UNIQUE(file_id, name, signature, return_type),
    FOREIGN KEY(file_id) REFERENCES files(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS variables (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    function_id      INTEGER,
    name             TEXT,
    type             TEXT,
    storage_class    TEXT DEFAULT 'auto' CHECK (storage_class IN ('auto', 'static', 'register', 'heap')),
    declaration_line INTEGER,
    is_pointer       BOOLEAN,
    is_nullable      BOOLEAN,
    source_kind      TEXT,
    FOREIGN KEY(function_id) REFERENCES functions(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS file_scope_variables (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id          INTEGER NOT NULL,
    name             TEXT NOT NULL,
    type             TEXT,
    storage_class    TEXT NOT NULL DEFAULT 'extern' CHECK (storage_class IN ('static', 'extern')),
    declaration_line INTEGER,
    is_pointer       BOOLEAN,
    UNIQUE(file_id, name),
    FOREIGN KEY(file_id) REFERENCES files(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS expressions (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    function_id  INTEGER,
    text         TEXT,
    line         INTEGER,
    expr_type    TEXT,
    FOREIGN KEY(function_id) REFERENCES functions(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS types (
    id    INTEGER PRIMARY KEY AUTOINCREMENT,
    name  TEXT NOT NULL,
    kind  TEXT
);

CREATE TABLE IF NOT EXISTS locations (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id  INTEGER NOT NULL,
    line     INTEGER,
    column   INTEGER,
    FOREIGN KEY(file_id) REFERENCES files(id) ON DELETE CASCADE
);

-- ============================================================
-- Layer 2: Semantic Graph (unified graph model)
-- ============================================================

CREATE TABLE IF NOT EXISTS graph_nodes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    entity_type TEXT NOT NULL,
    entity_id   INTEGER NOT NULL,
    properties  TEXT,
    UNIQUE(entity_type, entity_id, properties)
);

CREATE TABLE IF NOT EXISTS graph_edges (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    src_id      INTEGER NOT NULL,
    dst_id      INTEGER NOT NULL,
    edge_type   TEXT NOT NULL CHECK (edge_type IN (
        'CALL', 'DATA_FLOW', 'OWNERSHIP_TRANSFER', 'RELEASE', 'ALIAS',
        'PARAM_BINDING', 'RETURN', 'LOCK_ORDER', 'GLOBAL_ACCESS', 'ADDR_TAKEN'
    )),
    properties  TEXT,
    FOREIGN KEY(src_id) REFERENCES graph_nodes(id) ON DELETE CASCADE,
    FOREIGN KEY(dst_id) REFERENCES graph_nodes(id) ON DELETE CASCADE
);

-- ============================================================
-- Layer 3: Security Evidence (unified event model)
-- ============================================================

CREATE TABLE IF NOT EXISTS security_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    -- No enumerated constraint on event_type: it is an internal vocabulary
    -- owned by the detector registry, and an enumerated constraint turns every
    -- newly registered event type into a hard write failure on large repos
    -- with anything unusual in them. The registry validates semantics, not
    -- the storage.
    event_type  TEXT NOT NULL,
    entity_id   INTEGER,
    location_id INTEGER,
    properties  TEXT,
    FOREIGN KEY(location_id) REFERENCES locations(id) ON DELETE SET NULL
);

-- ============================================================
-- Layer 4: Findings (AI Agent output, most variable)
-- ============================================================

CREATE TABLE IF NOT EXISTS findings (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id         TEXT NOT NULL,
    vuln_type       TEXT,
    severity        TEXT CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    confidence      REAL CHECK (confidence >= 0.0 AND confidence <= 1.0),
    evidence        TEXT,
    status          TEXT DEFAULT 'open' CHECK (status IN ('open', 'confirmed', 'suspected', 'dismissed', 'auto-confirmed')),
    file_path       TEXT,
    line_number     INTEGER,
    function_name   TEXT,
    variable        TEXT,
    properties      TEXT,
    summary         TEXT,
    reasoning       TEXT,
    fix_strategy    TEXT,
    exception_check TEXT,
    review_status   TEXT CHECK (review_status IS NULL OR review_status = '' OR review_status IN ('confirmed', 'dismissed', 'suspected-kept', 'ai_confirmed', 'false_positive', 'needs_more_evidence')),
    review_reasoning TEXT,
    -- validation_status / validation_reasoning hold the INDEPENDENT finding
    -- validation verdict (the "AI 研判兜底" stage), orthogonal to status
    -- (machine/triage first pass) and review_status (the bounded machine
    -- auto-confirm re-review). It applies to EVERY confirmed finding — both
    -- machine auto-confirmed and AI triage-confirmed — and its verdict gates the
    -- final export under --output-mode strict/balanced.
    validation_status   TEXT CHECK (validation_status IS NULL OR validation_status = '' OR validation_status IN ('confirmed', 'rejected', 'uncertain', 'needs_evidence', 'review_error')),
    validation_reasoning TEXT,
    scan_id         TEXT,
    fingerprint     TEXT,
    created_at      INTEGER
);

-- ============================================================
-- Scan Stats (pipeline statistics per scan per vulnerability type)
-- ============================================================

CREATE TABLE IF NOT EXISTS scan_stats (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id         TEXT NOT NULL,
    vuln_type       TEXT NOT NULL,
    seed_count      INTEGER NOT NULL,
    final_count     INTEGER NOT NULL,
    filter_chain    TEXT,
    ai_stage_status TEXT NOT NULL DEFAULT 'pending' CHECK (ai_stage_status IN ('pending', 'done', 'failed')),
    created_at      INTEGER
);

-- ============================================================
-- Scan Runs (scan-level performance/convergence metrics)
-- ============================================================

-- One row per "secguard scan" run. Unlike scan_stats (one row per vulnerability
-- type), this is the scan-level summary the team reads to track pipeline
-- performance over time: wall-clock and per-phase durations, the raw->converged
-- candidate reduction, and the report size. Plain counts and milliseconds — the
-- "convergence rate" is derived at read time from seed_count/final_count, never
-- stored as a pre-cooked percentage.
CREATE TABLE IF NOT EXISTS scan_runs (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id           TEXT NOT NULL UNIQUE,
    source_revision   TEXT,
    duration_ms       INTEGER,
    ai_duration_ms    INTEGER,
    index_ms          INTEGER,
    graph_ms          INTEGER,
    detectors_ms      INTEGER,
    plan_ms           INTEGER,
    report_ms         INTEGER,
    files_indexed     INTEGER,
    functions_indexed INTEGER,
    seed_count        INTEGER,
    final_count       INTEGER,
    report_bytes      INTEGER,
    evidence_bytes    INTEGER,
    created_at        INTEGER,
    completion_state  TEXT NOT NULL DEFAULT 'running' CHECK (completion_state IN ('running','complete','incomplete','limited','failed')),
    scan_mode         TEXT
);

-- ============================================================
-- Scan Incomplete Tasks (checkpoint ledger for interrupted scans)
-- ============================================================

-- One row per task that could not complete during a scan (a planner type that
-- crashed, a detector that errored, a function that timed out). It is the
-- checkpoint ledger that lets the orchestrator distinguish "scan finished
-- cleanly" from "scan was interrupted and these phases are missing", so a resume
-- re-runs only the incomplete work instead of the whole pipeline.
CREATE TABLE IF NOT EXISTS scan_incomplete_tasks (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id     TEXT NOT NULL,
    phase       TEXT NOT NULL,
    function_id INTEGER,
    file_path   TEXT,
    scale       INTEGER,
    reason      TEXT NOT NULL,
    detail      TEXT,
    created_at  INTEGER
);

CREATE INDEX IF NOT EXISTS idx_incomplete_scan ON scan_incomplete_tasks(scan_id);

-- ============================================================
-- Pipeline Meta (reuse gate for skipping graph+detectors rebuild)
-- ============================================================

-- Key-value store for pipeline-level metadata that gates the graph+detector
-- reuse optimization. Keys:
--   config_checksum   — SHA256 of the effective secguard.toml at last build
--   graph_build_complete — "true" if graph+detectors finished without error
-- A scan skips graph+detectors only when FilesChanged==0 AND the config
-- checksum is unchanged AND graph_build_complete=="true" AND the DB has
-- prior graph_edges + security_events.
CREATE TABLE IF NOT EXISTS pipeline_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- ============================================================
-- Review Sessions (incremental PR/MR review anchor)
-- ============================================================

-- A review session is the stable, content-addressed anchor for an incremental
-- review. review_id is derived deterministically from (kind, base_sha, head_sha)
-- so re-running the same diff is idempotent; a new head commit produces a new
-- review while the base stays fixed, so only lines newly changed since base are
-- reported as new findings.
CREATE TABLE IF NOT EXISTS review_sessions (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    review_id     TEXT NOT NULL UNIQUE,
    kind          TEXT NOT NULL CHECK (kind IN ('diff', 'pr', 'mr')),
    base_ref      TEXT NOT NULL,
    head_ref      TEXT NOT NULL,
    base_sha      TEXT NOT NULL,
    head_sha      TEXT NOT NULL,
    changed_files TEXT,
    status        TEXT NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'done', 'failed')),
    created_at    INTEGER,
    updated_at    INTEGER
);

-- ============================================================
-- Function Summary (AI Agent key input)
-- ============================================================

-- In-source suppressions (GAP-11): a "secguard-disable-next-line: <type>"
-- comment (or its "-line:" same-line / block-comment form) suppresses the
-- candidate on the target line. "line" is the SUPPRESSED (target) line; a
-- vuln_type of "all" is the wildcard. Rebuilt per index (DB is ephemeral, no
-- migration), so line drift is the user's maintenance responsibility.
CREATE TABLE IF NOT EXISTS inline_suppressions (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id    INTEGER NOT NULL,
    line       INTEGER NOT NULL,
    vuln_type  TEXT NOT NULL,
    reason     TEXT,
    FOREIGN KEY(file_id) REFERENCES files(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_inline_suppressions_file_line ON inline_suppressions(file_id, line);

-- Function-pointer slot -> target writes (GAP-02): "ops->open = my_open" and
-- ".open = my_open" record which function a slot (a struct field or a function
-- pointer variable) is wired to, so an indirect call "ops->open(p)" can resolve
-- to a real CALL edge. slot_name is the field name (or variable name); type_name
-- is the host type when resolvable (empty = opaque fallback).
CREATE TABLE IF NOT EXISTS func_ptr_writes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    slot_name   TEXT NOT NULL,
    type_name   TEXT,
    target_name TEXT NOT NULL,
    file        TEXT,
    line        INTEGER
);

CREATE INDEX IF NOT EXISTS idx_func_ptr_writes_slot ON func_ptr_writes(slot_name);

-- Candidate verdicts (P0-1): one row per AI DISMISSED candidate so the
-- orchestrator can distinguish "classified and dismissed" from "never
-- classified" on breakpoint recovery. Confirmed verdicts live in findings (the
-- existing UPSERT path); this table is the dismissed-only ledger. Keyed by the
-- same finding-location identity, so a re-write is idempotent.
CREATE TABLE IF NOT EXISTS candidate_verdicts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id       TEXT NOT NULL,
    vuln_type     TEXT NOT NULL,
    rule_id       TEXT,
    file_path     TEXT NOT NULL,
    line_number   INTEGER NOT NULL,
    function_name TEXT,
    variable      TEXT,
    verdict       TEXT NOT NULL CHECK (verdict IN ('dismissed')),
    reason        TEXT,
    UNIQUE(scan_id, vuln_type, rule_id, file_path, line_number, variable)
);

CREATE INDEX IF NOT EXISTS idx_candidate_verdicts_scan_type ON candidate_verdicts(scan_id, vuln_type);

-- ============================================================
-- Verification Results (Independent Verification Kernel, Shadow Mode)
-- ============================================================

-- One row per verified claim, keyed by claim_id (issue #356 §10.6 "Claim and
-- Verification Result are stored independently"). It is the audit trail of
-- "secguard verify": re-running the same claim is an idempotent UPSERT
-- (last-write-wins), it never touches findings.validation_status or the
-- strict export gate, and finding_direction records the stance-oriented
-- reading (supports_finding / against_finding / inconclusive) so a later
-- consumer never has to reinterpret State against Stance.
CREATE TABLE IF NOT EXISTS verification_results (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    claim_id          TEXT NOT NULL,
    finding_id        INTEGER,
    scan_id           TEXT,
    vuln_type         TEXT NOT NULL,
    stance            TEXT NOT NULL DEFAULT 'defect_present',
    state             TEXT NOT NULL,
    strength          TEXT NOT NULL,
    finding_direction TEXT NOT NULL,
    stale             BOOLEAN NOT NULL DEFAULT 0,
    checks_json       TEXT NOT NULL,
    created_at        INTEGER,
    UNIQUE(claim_id)
);

CREATE INDEX IF NOT EXISTS idx_verification_results_finding ON verification_results(finding_id);
CREATE INDEX IF NOT EXISTS idx_verification_results_scan ON verification_results(scan_id);

CREATE TABLE IF NOT EXISTS function_summary (
    function_id        INTEGER PRIMARY KEY,
    return_nullable    BOOLEAN,
    parameter_nullable TEXT,
    side_effect        TEXT,
    summary_json       TEXT,
    FOREIGN KEY(function_id) REFERENCES functions(id) ON DELETE CASCADE
);

-- ============================================================
-- Settlement Stats (AI-stage batch settlements, engine-side data closure)
-- ============================================================

-- One row per settled batch (per type/range) parsed from the
-- security-auditor subagent's O2 settlement file. It is the data source that
-- closes the r_type feedback loop (evidence_opens per classified candidate) and
-- powers the already_covered_ranges idempotency check — both computed by the
-- engine in 'status --per-type', never by the LLM orchestrator. One row per
-- (scan_id, vuln_type, range_str): a duplicate dispatch of the same range is
-- last-write-wins (the newer subagent's accounting overwrites), enforced by the
-- uq_settlement_stat_scan_type_range unique index created in InitSchema.
CREATE TABLE IF NOT EXISTS settlement_stats (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id         TEXT NOT NULL,
    vuln_type       TEXT NOT NULL,
    range_str       TEXT NOT NULL DEFAULT 'all',
    subagent_id     TEXT NOT NULL,
    written         INTEGER NOT NULL DEFAULT 0,
    dismissed       INTEGER NOT NULL DEFAULT 0,
    evidence_opens  INTEGER NOT NULL DEFAULT 0,
    source_reads    INTEGER NOT NULL DEFAULT 0,
    repo_greps      INTEGER NOT NULL DEFAULT 0,
    needs_context   INTEGER NOT NULL DEFAULT 0,
    status          TEXT NOT NULL DEFAULT 'done',
    heartbeat_at    INTEGER,
    retry_count     INTEGER NOT NULL DEFAULT 0,
    wall_ms         INTEGER,
    queue_ms        INTEGER,
    work_ms         INTEGER,
    finished_at     INTEGER,
    created_at      INTEGER
);

CREATE INDEX IF NOT EXISTS idx_settlement_stats_scan_type ON settlement_stats(scan_id, vuln_type);
CREATE INDEX IF NOT EXISTS idx_settlement_stats_type ON settlement_stats(vuln_type);

-- ============================================================
-- Performance Indexes
-- ============================================================

CREATE INDEX IF NOT EXISTS idx_files_path ON files(path);
CREATE INDEX IF NOT EXISTS idx_files_checksum ON files(checksum);

CREATE INDEX IF NOT EXISTS idx_functions_file_id ON functions(file_id);
CREATE INDEX IF NOT EXISTS idx_functions_name ON functions(name);
CREATE INDEX IF NOT EXISTS idx_function_declarations_name ON function_declarations(name);

CREATE INDEX IF NOT EXISTS idx_variables_function_id ON variables(function_id);
CREATE INDEX IF NOT EXISTS idx_variables_is_pointer ON variables(is_pointer);
CREATE INDEX IF NOT EXISTS idx_variables_storage_class ON variables(storage_class);

CREATE INDEX IF NOT EXISTS idx_file_scope_variables_file ON file_scope_variables(file_id);

CREATE INDEX IF NOT EXISTS idx_expressions_function_id ON expressions(function_id);

CREATE INDEX IF NOT EXISTS idx_locations_file_id ON locations(file_id);

CREATE INDEX IF NOT EXISTS idx_graph_nodes_entity ON graph_nodes(entity_type, entity_id);

CREATE INDEX IF NOT EXISTS idx_graph_edges_src ON graph_edges(src_id);
CREATE INDEX IF NOT EXISTS idx_graph_edges_dst ON graph_edges(dst_id);
CREATE INDEX IF NOT EXISTS idx_graph_edges_type ON graph_edges(edge_type);
CREATE INDEX IF NOT EXISTS idx_graph_edges_src_type ON graph_edges(src_id, edge_type);
CREATE INDEX IF NOT EXISTS idx_graph_edges_dst_type ON graph_edges(dst_id, edge_type);

CREATE INDEX IF NOT EXISTS idx_scan_stats_scan_id ON scan_stats(scan_id);
CREATE INDEX IF NOT EXISTS idx_scan_stats_vuln_type ON scan_stats(vuln_type);
CREATE INDEX IF NOT EXISTS idx_scan_runs_created_at ON scan_runs(created_at);
`

func InitSchema(ctx context.Context, db *sql.DB) error {

	if _, err := db.ExecContext(ctx, SchemaDDL); err != nil {
		return fmt.Errorf("db: init schema: exec ddl: %w", err)
	}
	// Migrate pre-existing databases that predate the incremental-review schema:
	// findings.fingerprint is additive, so an old sgre.db (whose findings table
	// was created without the column) needs the column back-filled as NULL before
	// any fingerprint-aware query can run. IF NOT EXISTS-style guards are not
	// available for ADD COLUMN in SQLite, so check pragma table_info first.
	if err := ensureColumn(ctx, db, "findings", "fingerprint", "TEXT"); err != nil {
		return fmt.Errorf("db: init schema: ensure findings.fingerprint: %w", err)
	}
	// findings.variable is additive: it names the sink/source variable so the
	// SARIF/markdown exports read as "dereference of 'p'", not "something in f".
	if err := ensureColumn(ctx, db, "findings", "variable", "TEXT"); err != nil {
		return fmt.Errorf("db: init schema: ensure findings.variable: %w", err)
	}
	// findings.vuln_type is the single type-attribution key (P0-1): scan/status/
	// audit all aggregate by it, while rule_id stays the SARIF rule mapping. A
	// multi-CWE type (divide-by-zero's int_min_div → CWE-190) must not drift to
	// the type that owns that CWE (integer-overflow) when grouped by rule_id.
	if err := ensureColumn(ctx, db, "findings", "vuln_type", "TEXT"); err != nil {
		return fmt.Errorf("db: init schema: ensure findings.vuln_type: %w", err)
	}
	// findings.validation_status / validation_reasoning are additive (the
	// independent finding validation stage verdict). Nullable so pre-existing
	// rows read as "unvalidated" and the legacy export path is unchanged.
	if err := ensureColumn(ctx, db, "findings", "validation_status", "TEXT"); err != nil {
		return fmt.Errorf("db: init schema: ensure findings.validation_status: %w", err)
	}
	if err := ensureColumn(ctx, db, "findings", "validation_reasoning", "TEXT"); err != nil {
		return fmt.Errorf("db: init schema: ensure findings.validation_reasoning: %w", err)
	}
	// scan_runs.ai_duration_ms is additive (the AI-classification wall-clock the
	// orchestrator reports at audit time, after the pipeline phase).
	if err := ensureColumn(ctx, db, "scan_runs", "ai_duration_ms", "INTEGER"); err != nil {
		return fmt.Errorf("db: init schema: ensure scan_runs.ai_duration_ms: %w", err)
	}
	if err := ensureColumn(ctx, db, "scan_runs", "ai_duration_source", "TEXT"); err != nil {
		return fmt.Errorf("db: init schema: ensure scan_runs.ai_duration_source: %w", err)
	}
	if err := ensureColumn(ctx, db, "scan_runs", "source_revision", "TEXT"); err != nil {
		return fmt.Errorf("db: init schema: ensure scan_runs.source_revision: %w", err)
	}
	if err := ensureColumn(ctx, db, "scan_runs", "scan_mode", "TEXT"); err != nil {
		return fmt.Errorf("db: init schema: ensure scan_runs.scan_mode: %w", err)
	}
	// A pre-completion_state database must NOT get DEFAULT 'running': SQLite
	// backfills every existing row with the column default, and the next scan's
	// stale-running sweep would then mark all historical scans failed. Add the
	// column nullable, backfill old rows as complete (they finished before the
	// column existed), and let new scans write running/complete explicitly.
	if err := ensureColumn(ctx, db, "scan_runs", "completion_state", "TEXT CHECK (completion_state IN ('running','complete','incomplete','limited','failed'))"); err != nil {
		return fmt.Errorf("db: init schema: ensure scan_runs.completion_state: %w", err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE scan_runs SET completion_state='complete' WHERE completion_state IS NULL`); err != nil {
		return fmt.Errorf("db: init schema: backfill scan_runs.completion_state: %w", err)
	}
	// scan_stats.ai_stage_status is additive (the AI-classification completion
	// marker set by `report --complete-type`). A pre-v0.7.4 database lacks the
	// column; CREATE TABLE IF NOT EXISTS is a no-op on the existing table, so
	// back-fill it here or ListScanStats/MarkAIStageDone/ListPerTypeStatus fail
	// with "no such column" on upgrade.
	if err := ensureColumn(ctx, db, "scan_stats", "ai_stage_status", "TEXT NOT NULL DEFAULT 'pending' CHECK (ai_stage_status IN ('pending', 'done', 'failed'))"); err != nil {
		return fmt.Errorf("db: init schema: ensure scan_stats.ai_stage_status: %w", err)
	}
	if err := ensureScanStatUnique(ctx, db); err != nil {
		return fmt.Errorf("db: init schema: ensure scan_stats uniqueness: %w", err)
	}
	// settlement_stats.queue_ms / work_ms are additive: the settlement report
	// began carrying dispatched_at/started_at to split wall_ms into queue+work.
	if err := ensureColumn(ctx, db, "settlement_stats", "queue_ms", "INTEGER"); err != nil {
		return fmt.Errorf("db: init schema: ensure settlement_stats.queue_ms: %w", err)
	}
	if err := ensureColumn(ctx, db, "settlement_stats", "work_ms", "INTEGER"); err != nil {
		return fmt.Errorf("db: init schema: ensure settlement_stats.work_ms: %w", err)
	}
	// settlement_stats.finished_at is additive: the settlement report file's
	// mtime (unix ms) is when the batch actually finished. Persisting it lets the
	// engine self-measure the AI stage from settlement timestamps instead of a
	// human-supplied --ai-duration-ms estimate.
	if err := ensureColumn(ctx, db, "settlement_stats", "finished_at", "INTEGER"); err != nil {
		return fmt.Errorf("db: init schema: ensure settlement_stats.finished_at: %w", err)
	}
	if err := ensureSettlementStatUnique(ctx, db); err != nil {
		return fmt.Errorf("db: init schema: ensure settlement_stats uniqueness: %w", err)
	}
	// Secondary indexes must run after ensureColumn (idx_findings_fingerprint
	// references the back-filled fingerprint column).
	if _, err := db.ExecContext(ctx, secondaryIndexesDDL); err != nil {
		return fmt.Errorf("db: init schema: create secondary indexes: %w", err)
	}
	// The finding-location uniqueness key is (scan, rule, file, line, variable):
	// two distinct variables at one location are two findings, while
	// function_name is not part of the identity (a retry that omits it updates
	// the existing row). Only recreate the index when it is missing or stale —
	// the previous unconditional DROP+CREATE on every Open wasted a full index
	// rebuild per scan and raced concurrent writers.
	if err := ensureFindingLocIndex(ctx, db); err != nil {
		return err
	}
	return nil
}

// ensureScanStatUnique enforces the one-row-per-(scan_id, vuln_type) invariant
// that InsertScanStat's UPSERT depends on. Older databases could accumulate
// duplicate rows from repeated scan runs, so duplicates are collapsed before the
// unique index is created (keeping the lowest id row).
func ensureScanStatUnique(ctx context.Context, db *sql.DB) error {
	var name string
	err := db.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'uq_scan_stat_scan_type'`).Scan(&name)
	if err == nil && name != "" {
		return nil
	}
	if _, derr := db.ExecContext(ctx, `
		DELETE FROM scan_stats
		WHERE id NOT IN (
			SELECT MIN(id) FROM scan_stats GROUP BY scan_id, vuln_type
		)`); derr != nil {
		return fmt.Errorf("db: init schema: dedupe scan_stats: %w", derr)
	}
	if _, cerr := db.ExecContext(ctx, `CREATE UNIQUE INDEX IF NOT EXISTS uq_scan_stat_scan_type ON scan_stats(scan_id, vuln_type)`); cerr != nil {
		return fmt.Errorf("db: init schema: create scan_stats unique index: %w", cerr)
	}
	return nil
}

// ensureSettlementStatUnique enforces the one-row-per-(scan_id, vuln_type,
// range_str) invariant that UpsertSettlementStat's ON CONFLICT depends on. A
// duplicate dispatch of the same range (two subagents settling the same
// type/range) previously wrote two rows under the (…, subagent_id) key with
// conflicting counts; the newer settlement now overwrites. Duplicates are
// collapsed before the unique index is created (keeping the highest id, i.e. the
// latest-written row). The old per-subagent table autoindex is left in place — it
// is satisfied by the stricter new key.
func ensureSettlementStatUnique(ctx context.Context, db *sql.DB) error {
	var name string
	err := db.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'uq_settlement_stat_scan_type_range'`).Scan(&name)
	if err == nil && name != "" {
		return nil
	}
	if _, derr := db.ExecContext(ctx, `
		DELETE FROM settlement_stats
		WHERE id NOT IN (
			SELECT MAX(id) FROM settlement_stats GROUP BY scan_id, vuln_type, range_str
		)`); derr != nil {
		return fmt.Errorf("db: init schema: dedupe settlement_stats: %w", derr)
	}
	if _, cerr := db.ExecContext(ctx, `CREATE UNIQUE INDEX IF NOT EXISTS uq_settlement_stat_scan_type_range ON settlement_stats(scan_id, vuln_type, range_str)`); cerr != nil {
		return fmt.Errorf("db: init schema: create settlement_stats unique index: %w", cerr)
	}
	return nil
}

// ensureColumn adds a column to a table when it is missing. It is the idempotent
// migration primitive for additive columns that CREATE TABLE IF NOT EXISTS
// cannot back-fill on an already-existing table.
func ensureColumn(ctx context.Context, db *sql.DB, table, column, decl string) error {
	rows, err := db.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
	if err != nil {
		return fmt.Errorf("db: ensure column: pragma table_info(%s): %w", table, err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			cid       int
			name      string
			ctype     string
			notnull   int
			dfltValue sql.NullString
			pk        int
		)
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dfltValue, &pk); err != nil {
			return fmt.Errorf("db: ensure column: scan pragma row: %w", err)
		}
		if name == column {
			return nil
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("db: ensure column: pragma rows: %w", err)
	}
	if _, err := db.ExecContext(ctx, `ALTER TABLE `+table+` ADD COLUMN `+column+` `+decl); err != nil {
		return fmt.Errorf("db: ensure column: alter table %s add %s: %w", table, column, err)
	}
	return nil
}

// secondaryIndexesDDL creates the findings + security_events secondary indexes.
// They live OUTSIDE SchemaDDL because idx_findings_fingerprint references the
// fingerprint column that ensureColumn back-fills on older databases, so it must
// run after ensureColumn, never inside the initial DDL.
const secondaryIndexesDDL = `
CREATE INDEX IF NOT EXISTS idx_security_events_type ON security_events(event_type);
CREATE INDEX IF NOT EXISTS idx_security_events_entity ON security_events(entity_id);
CREATE INDEX IF NOT EXISTS idx_security_events_location ON security_events(location_id);
CREATE INDEX IF NOT EXISTS idx_security_events_type_entity ON security_events(event_type, entity_id);

CREATE INDEX IF NOT EXISTS idx_findings_rule_id ON findings(rule_id);
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_file ON findings(file_path);
CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(fingerprint);
`

// ensureFindingLocIndex recreates the findings location-uniqueness index only
// when it is missing or not the current form. The identity key is
// (scan_id, rule_id, file_path, line_number, variable): function_name was part
// of the pre-#217 key, so a retry that omitted it inserted a second row for the
// same defect (same file/line/variable, same fingerprint) instead of updating
// the existing one. Near-duplicates are collapsed before the index is rebuilt
// (keeping the highest id, i.e. the latest-written row) and NULL variables are
// normalized to the empty string so SQLite's "NULLs are distinct" rule cannot
// defeat the key.
// The index is only rebuilt when it is missing or stale — the previous
// unconditional DROP+CREATE rebuilt it on every Open and raced concurrent
// writers.
func ensureFindingLocIndex(ctx context.Context, db *sql.DB) error {
	var sqlText string
	err := db.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'uq_finding_loc'`).Scan(&sqlText)
	if err == nil && strings.Contains(sqlText, "variable") && !strings.Contains(sqlText, "function_name") {
		return nil
	}
	if _, derr := db.ExecContext(ctx, `UPDATE findings SET variable = '' WHERE variable IS NULL`); derr != nil {
		return fmt.Errorf("db: init schema: normalize finding variable: %w", derr)
	}
	if _, derr := db.ExecContext(ctx, `
		DELETE FROM findings
		WHERE id NOT IN (
			SELECT MAX(id) FROM findings GROUP BY scan_id, rule_id, file_path, line_number, variable
		)`); derr != nil {
		return fmt.Errorf("db: init schema: dedupe findings: %w", derr)
	}
	if _, derr := db.ExecContext(ctx, `DROP INDEX IF EXISTS uq_finding_loc`); derr != nil {
		return fmt.Errorf("db: init schema: drop old finding-loc index: %w", derr)
	}
	if _, cerr := db.ExecContext(ctx, `CREATE UNIQUE INDEX IF NOT EXISTS uq_finding_loc ON findings(scan_id, rule_id, file_path, line_number, variable)`); cerr != nil {
		return fmt.Errorf("db: init schema: recreate finding-loc index: %w", cerr)
	}
	return nil
}
