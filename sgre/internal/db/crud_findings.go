package db

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
)

// SupportedFindingCWEs is the set of CWE rule_ids the pipeline can detect and
// therefore persist as findings. It is seeded with a built-in default for
// standalone db-package tests; cli/root.go overrides it at startup with
// planner.AllCWEs() so the set always matches the live registry — never edit
// this default map by hand when adding a vuln type, only add the CWE to the
// VulnTypeSpec in planner/registry.go.
var SupportedFindingCWEs = map[string]bool{
	"CWE-476": true, // null-deref
	"CWE-787": true, // buffer-overflow
	"CWE-125": true, // out-of-bounds
	"CWE-401": true, // memory-leak
	"CWE-78":  true, // injection (command)
	"CWE-89":  true, // injection (SQL, legacy)
	"CWE-404": true, // resource-leak
	"CWE-457": true, // uninit
	"CWE-416": true, // use-after-free
	"CWE-415": true, // double-free
	"CWE-134": true, // format-string
	"CWE-190": true, // integer-overflow
	"CWE-362": true, // race-condition
	"CWE-798": true, // hardcoded-secret
	"CWE-667": true, // deadlock
	"CWE-327": true, // crypto-misuse
	"CWE-326": true, // crypto-misuse (legacy: weak algorithm)
	"CWE-338": true, // crypto-misuse (legacy: weak PRNG)
	"CWE-369": true, // divide-by-zero
	"CWE-252": true, // unchecked-return
	"CWE-22":  true, // path-traversal
	"CWE-681": true, // signed-compare
	"CWE-467": true, // sizeof-misuse
}

// SetSupportedCWEs replaces the supported-CWE set at CLI startup with the
// planner-derived set, so the db layer never drifts from the registry. Must
// be called exactly once before any InsertFinding call, from the main goroutine
// (not concurrently with finding writes).
func SetSupportedCWEs(cwes map[string]bool) {
	SupportedFindingCWEs = cwes
}

// SupportedCWEsList returns the sorted, comma-joined list of supported CWEs for
// error messages. Single source of truth, so it can never drift from the map.
func SupportedCWEsList() string {
	list := make([]string, 0, len(SupportedFindingCWEs))
	for cwe := range SupportedFindingCWEs {
		list = append(list, cwe)
	}
	sort.Strings(list)
	return strings.Join(list, ", ")
}

func (s *store) InsertFinding(ctx context.Context, f *Finding) (int64, error) {
	cweNorm := strings.ToUpper(strings.TrimSpace(f.RuleID))
	if cweNorm == "" || !SupportedFindingCWEs[cweNorm] {
		return 0, fmt.Errorf("db: insert finding: empty or unsupported rule_id %q (not a pipeline-detected vulnerability type)", f.RuleID)
	}
	if f.Status == "" {
		f.Status = "open"
	}
	if f.CreatedAt == 0 {
		f.CreatedAt = now()
	}
	return withBusyRetryID(ctx, 3, func() (int64, error) {
		res, err := s.exec.ExecContext(ctx,
			`INSERT INTO findings (rule_id, vuln_type, severity, confidence, evidence, status, file_path, line_number, function_name, variable, properties, summary, reasoning, fix_strategy, exception_check, review_status, review_reasoning, validation_status, validation_reasoning, scan_id, fingerprint, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			f.RuleID, f.VulnType, f.Severity, f.Confidence, f.Evidence, f.Status, f.FilePath, f.LineNumber, f.FunctionName, f.Variable, f.Properties, f.Summary, f.Reasoning, f.FixStrategy, f.ExceptionCheck, f.ReviewStatus, f.ReviewReasoning, f.ValidationStatus, f.ValidationReasoning, f.ScanID, f.Fingerprint, f.CreatedAt)
		if err != nil {
			return 0, fmt.Errorf("db: insert finding: %w", err)
		}
		id, err := res.LastInsertId()
		if err != nil {
			return 0, fmt.Errorf("db: insert finding: last insert id: %w", err)
		}
		return id, nil
	})
}

// FindingIDByLocationKey returns the id of the finding with the same
// (scan_id, rule_id, file_path, line_number, variable) identity, or found=false
// when none exists. It is the CLI write path's duplicate probe: a re-write that
// hits this key updates the existing row and is reported as a duplicate instead
// of silently adding a second finding. function_name is deliberately NOT part of
// the key — a file:line belongs to one function, and a retry that omits the name
// must not mint a second row with the same fingerprint.
func (s *store) FindingIDByLocationKey(ctx context.Context, scanID, ruleID, filePath string, line int, variable string) (int64, bool, error) {
	var id int64
	err := s.exec.QueryRowContext(ctx,
		`SELECT id FROM findings WHERE scan_id = ? AND rule_id = ? AND file_path = ? AND line_number = ? AND variable = ? ORDER BY id LIMIT 1`,
		scanID, ruleID, filePath, line, variable).Scan(&id)
	if err == sql.ErrNoRows {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("db: find finding by location key: %w", err)
	}
	return id, true, nil
}

// UpsertFinding writes a finding idempotently: if a finding with the same
// (scan_id, rule_id, file_path, line_number, variable) already exists, it is
// updated in place and its id returned; otherwise a new row is inserted. This
// makes re-running a write batch safe, while preserving the second-round (A5)
// review fields, which only `--review` mutates. function_name is updatable on the
// conflict path (it is no longer part of the identity key), so a retry with the
// correct function name repairs the row instead of creating another.
func (s *store) UpsertFinding(ctx context.Context, f *Finding) (int64, error) {
	cweNorm := strings.ToUpper(strings.TrimSpace(f.RuleID))
	if cweNorm == "" || !SupportedFindingCWEs[cweNorm] {
		return 0, fmt.Errorf("db: upsert finding: empty or unsupported rule_id %q (not a pipeline-detected vulnerability type)", f.RuleID)
	}
	// The identity key uses the NORMALIZED rule id: persisting the raw spelling
	// would mint a second row for "cwe-476" next to "CWE-476".
	f.RuleID = cweNorm
	if f.Status == "" {
		f.Status = "open"
	}
	if f.CreatedAt == 0 {
		f.CreatedAt = now()
	}

	// Single-statement upsert keyed on the uq_finding_loc unique index. It is
	// atomic: concurrent writers of the same (scan_id, rule_id, file, line,
	// variable) converge on one row instead of racing the previous
	// SELECT-then-INSERT (which had a TOCTOU window that could duplicate).
	// review_status / review_reasoning are deliberately NOT in DO UPDATE SET —
	// those only change via UpdateFindingReview, and a re-write must not wipe an
	// A5 verdict. RETURNING id reports the actual row id for both insert and
	// update (LastInsertId is ambiguous on the update path).
	return withBusyRetryID(ctx, 3, func() (int64, error) {
		var id int64
		err := s.exec.QueryRowContext(ctx,
			`INSERT INTO findings (rule_id, vuln_type, severity, confidence, evidence, status, file_path, line_number, function_name, variable, properties, summary, reasoning, fix_strategy, exception_check, review_status, review_reasoning, validation_status, validation_reasoning, scan_id, fingerprint, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(scan_id, rule_id, file_path, line_number, variable) DO UPDATE SET
			   vuln_type = excluded.vuln_type,
			   severity = excluded.severity,
			   confidence = excluded.confidence,
			   evidence = excluded.evidence,
			   status = excluded.status,
			   function_name = CASE WHEN excluded.function_name = '' THEN findings.function_name ELSE excluded.function_name END,
			   variable = excluded.variable,
			   summary = excluded.summary,
			   reasoning = excluded.reasoning,
			   fix_strategy = excluded.fix_strategy,
			   exception_check = excluded.exception_check,
			   properties = excluded.properties,
			   fingerprint = excluded.fingerprint
			 RETURNING id`,
			f.RuleID, f.VulnType, f.Severity, f.Confidence, f.Evidence, f.Status, f.FilePath, f.LineNumber, f.FunctionName, f.Variable, f.Properties, f.Summary, f.Reasoning, f.FixStrategy, f.ExceptionCheck, f.ReviewStatus, f.ReviewReasoning, f.ValidationStatus, f.ValidationReasoning, f.ScanID, f.Fingerprint, f.CreatedAt).Scan(&id)
		if err != nil {
			return 0, fmt.Errorf("db: upsert finding: %w", err)
		}
		return id, nil
	})
}

func (s *store) ListFindings(ctx context.Context) ([]*Finding, error) {
	rows, err := s.exec.QueryContext(ctx,
		`SELECT id, rule_id, vuln_type, severity, confidence, evidence, status, file_path, line_number, function_name, variable, properties, summary, reasoning, fix_strategy, exception_check, review_status, review_reasoning, validation_status, validation_reasoning, scan_id, fingerprint, created_at FROM findings ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("db: list findings: %w", err)
	}
	defer rows.Close()
	return scanFindings(rows)
}

func (s *store) ListFindingsByStatus(ctx context.Context, status string) ([]*Finding, error) {
	rows, err := s.exec.QueryContext(ctx,
		`SELECT id, rule_id, vuln_type, severity, confidence, evidence, status, file_path, line_number, function_name, variable, properties, summary, reasoning, fix_strategy, exception_check, review_status, review_reasoning, validation_status, validation_reasoning, scan_id, fingerprint, created_at FROM findings WHERE status = ? ORDER BY id`, status)
	if err != nil {
		return nil, fmt.Errorf("db: list findings by status: %w", err)
	}
	defer rows.Close()
	return scanFindings(rows)
}

func scanFindings(rows *sql.Rows) ([]*Finding, error) {
	var findings []*Finding
	for rows.Next() {
		f := &Finding{}
		var scanID, fingerprint, vulnType, validationStatus, validationReasoning sql.NullString
		if err := rows.Scan(&f.ID, &f.RuleID, &vulnType, &f.Severity, &f.Confidence, &f.Evidence, &f.Status, &f.FilePath, &f.LineNumber, &f.FunctionName, &f.Variable, &f.Properties, &f.Summary, &f.Reasoning, &f.FixStrategy, &f.ExceptionCheck, &f.ReviewStatus, &f.ReviewReasoning, &validationStatus, &validationReasoning, &scanID, &fingerprint, &f.CreatedAt); err != nil {
			return nil, fmt.Errorf("db: scan finding: %w", err)
		}
		f.ScanID = scanID.String
		f.Fingerprint = fingerprint.String
		f.VulnType = vulnType.String
		f.ValidationStatus = validationStatus.String
		f.ValidationReasoning = validationReasoning.String
		findings = append(findings, f)
	}
	return findings, rows.Err()
}

func (s *store) GetFindingByID(ctx context.Context, id int64) (*Finding, error) {
	row := s.exec.QueryRowContext(ctx,
		`SELECT id, rule_id, vuln_type, severity, confidence, evidence, status, file_path, line_number, function_name, variable, properties, summary, reasoning, fix_strategy, exception_check, review_status, review_reasoning, validation_status, validation_reasoning, scan_id, fingerprint, created_at FROM findings WHERE id = ?`, id)
	f := &Finding{}
	var scanID, fingerprint, vulnType, validationStatus, validationReasoning sql.NullString
	if err := row.Scan(&f.ID, &f.RuleID, &vulnType, &f.Severity, &f.Confidence, &f.Evidence, &f.Status, &f.FilePath, &f.LineNumber, &f.FunctionName, &f.Variable, &f.Properties, &f.Summary, &f.Reasoning, &f.FixStrategy, &f.ExceptionCheck, &f.ReviewStatus, &f.ReviewReasoning, &validationStatus, &validationReasoning, &scanID, &fingerprint, &f.CreatedAt); err != nil {
		return nil, fmt.Errorf("db: get finding by id: %w", err)
	}
	f.ScanID = scanID.String
	f.Fingerprint = fingerprint.String
	f.VulnType = vulnType.String
	f.ValidationStatus = validationStatus.String
	f.ValidationReasoning = validationReasoning.String
	return f, nil
}

// ListFingerprintsExcludingScanID returns the set of distinct non-empty finding
// fingerprints across every scan except excludeScanID, in a single query. It is
// the incremental-review baseline: a candidate whose fingerprint is already
// present (from a full scan or a prior review) is not new.
func (s *store) ListFingerprintsExcludingScanID(ctx context.Context, excludeScanID string) (map[string]bool, error) {
	rows, err := s.exec.QueryContext(ctx,
		`SELECT DISTINCT fingerprint FROM findings WHERE fingerprint IS NOT NULL AND fingerprint != '' AND (scan_id IS NULL OR scan_id != ?)`, excludeScanID)
	if err != nil {
		return nil, fmt.Errorf("db: list fingerprints excluding scan: %w", err)
	}
	defer rows.Close()
	set := make(map[string]bool)
	for rows.Next() {
		var fp string
		if err := rows.Scan(&fp); err != nil {
			return nil, fmt.Errorf("db: list fingerprints excluding scan: scan: %w", err)
		}
		set[fp] = true
	}
	return set, rows.Err()
}

// UpdateFindingReview records the second-round confirmation result for a
// finding: review_status is confirmed/dismissed (binary), review_reasoning is
// the justification for the second-round call.
func (s *store) UpdateFindingReview(ctx context.Context, id int64, reviewStatus, reviewReasoning string) error {
	res, err := s.exec.ExecContext(ctx,
		`UPDATE findings SET review_status = ?, review_reasoning = ? WHERE id = ?`,
		reviewStatus, reviewReasoning, id)
	if err != nil {
		return fmt.Errorf("db: update finding review: %w", err)
	}
	n, rerr := res.RowsAffected()
	if rerr != nil {
		return fmt.Errorf("db: update finding review: rows affected: %w", rerr)
	}
	if n == 0 {
		return fmt.Errorf("db: update finding review: no finding with id %d", id)
	}
	return nil
}

// UpdateFindingReviewWithProperties records the AI re-review verdict and merges
// the structured review audit into properties. It is the auto-confirmed
// re-review persist path: the verdict lands in review_status (mapped by
// EffectiveStatus/FinalStatus, so false_positive → dismissed) while the full
// audit (evidence arrays, model/prompt, revision identity) is kept in the
// properties JSON blob under the "review" key.
func (s *store) UpdateFindingReviewWithProperties(ctx context.Context, id int64, reviewStatus, reviewReasoning, properties string) error {
	res, err := s.exec.ExecContext(ctx,
		`UPDATE findings SET review_status = ?, review_reasoning = ?, properties = ? WHERE id = ?`,
		reviewStatus, reviewReasoning, properties, id)
	if err != nil {
		return fmt.Errorf("db: update finding review with properties: %w", err)
	}
	n, rerr := res.RowsAffected()
	if rerr != nil {
		return fmt.Errorf("db: update finding review with properties: rows affected: %w", rerr)
	}
	if n == 0 {
		return fmt.Errorf("db: update finding review with properties: no finding with id %d", id)
	}
	return nil
}

// ListAutoConfirmedForReview returns auto-confirmed findings that have no review
// verdict yet (review_status NULL or empty). It is the re-review selection set.
// A review that errored writes no verdict, so the finding stays in this set and
// is naturally retried on the next run — review_error is a log event, not a
// persisted state.
func (s *store) ListAutoConfirmedForReview(ctx context.Context, scanID string, ruleIDs []string, limit int) ([]*Finding, error) {
	return s.listAutoConfirmed(ctx, scanID, ruleIDs, limit, ` AND (review_status IS NULL OR review_status = '')`)
}

func (s *store) listAutoConfirmed(ctx context.Context, scanID string, ruleIDs []string, limit int, extraWhere string) ([]*Finding, error) {
	var sb strings.Builder
	sb.WriteString(`SELECT id, rule_id, vuln_type, severity, confidence, evidence, status, file_path, line_number, function_name, variable, properties, summary, reasoning, fix_strategy, exception_check, review_status, review_reasoning, validation_status, validation_reasoning, scan_id, fingerprint, created_at FROM findings WHERE status = 'auto-confirmed'`)
	var args []interface{}
	if scanID != "" {
		sb.WriteString(` AND scan_id = ?`)
		args = append(args, scanID)
	}
	if len(ruleIDs) > 0 {
		sb.WriteString(` AND rule_id IN (`)
		for i, r := range ruleIDs {
			if i > 0 {
				sb.WriteString(`,`)
			}
			sb.WriteString(`?`)
			args = append(args, r)
		}
		sb.WriteString(`)`)
	}
	sb.WriteString(extraWhere)
	sb.WriteString(` ORDER BY id`)
	if limit > 0 {
		sb.WriteString(` LIMIT ?`)
		args = append(args, limit)
	}
	rows, err := s.exec.QueryContext(ctx, sb.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("db: list auto-confirmed for review: %w", err)
	}
	defer rows.Close()
	return scanFindings(rows)
}

// UpdateFindingValidation records the independent validation verdict for a
// finding. It mutates validation_status/validation_reasoning ONLY — the first
// pass (status) and the machine re-review (review_status) are never overwritten,
// so the three stage verdicts stay independently auditable.
func (s *store) UpdateFindingValidation(ctx context.Context, id int64, validationStatus, validationReasoning string) error {
	res, err := s.exec.ExecContext(ctx,
		`UPDATE findings SET validation_status = ?, validation_reasoning = ? WHERE id = ?`,
		validationStatus, validationReasoning, id)
	if err != nil {
		return fmt.Errorf("db: update finding validation: %w", err)
	}
	n, rerr := res.RowsAffected()
	if rerr != nil {
		return fmt.Errorf("db: update finding validation: rows affected: %w", rerr)
	}
	if n == 0 {
		return fmt.Errorf("db: update finding validation: no finding with id %d", id)
	}
	return nil
}

// ListConfirmedForValidation returns a stable severity-ordered page of findings
// whose post-review verdict is "confirmed" (machine auto-confirmed OR AI
// triage-confirmed, surviving the Step 5.5 machine re-review). includeValidated
// false preserves the independent-validation selection set (no validation
// verdict yet); true returns the full confirmed set so parallel validators can
// claim disjoint offset pages while writes are in flight. The second return is
// the selected-set total before limit/offset.
func (s *store) ListConfirmedForValidation(ctx context.Context, scanID string, limit, offset int, includeValidated bool) ([]*Finding, int, error) {
	if offset < 0 {
		offset = 0
	}
	var where strings.Builder
	where.WriteString(` WHERE 1 = 1`)
	var args []interface{}
	if !includeValidated {
		where.WriteString(` AND (validation_status IS NULL OR validation_status = '')`)
	}
	// The SQL mirror of FinalStatus()=="confirmed": the review verdict wins
	// when it is a confirmation; otherwise the first-pass status decides and
	// only auto-confirmed / confirmed count as "confirmed".
	where.WriteString(` AND (`)
	where.WriteString(` review_status IN ('confirmed', 'ai_confirmed')`)
	where.WriteString(` OR ((review_status IS NULL OR review_status = '' OR review_status = 'needs_more_evidence') AND status IN ('auto-confirmed', 'confirmed'))`)
	where.WriteString(`)`)
	if scanID != "" {
		where.WriteString(` AND scan_id = ?`)
		args = append(args, scanID)
	}

	var total int
	if err := s.exec.QueryRowContext(ctx, `SELECT COUNT(*) FROM findings`+where.String(), args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("db: count confirmed for validation: %w", err)
	}

	query := `SELECT id, rule_id, vuln_type, severity, confidence, evidence, status, file_path, line_number, function_name, variable, properties, summary, reasoning, fix_strategy, exception_check, review_status, review_reasoning, validation_status, validation_reasoning, scan_id, fingerprint, created_at FROM findings` + where.String() + ` ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 WHEN 'info' THEN 4 ELSE 5 END, id`
	if limit > 0 {
		query += ` LIMIT ? OFFSET ?`
		args = append(args, limit, offset)
	} else if offset > 0 {
		query += ` LIMIT -1 OFFSET ?`
		args = append(args, offset)
	}
	rows, err := s.exec.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("db: list confirmed for validation: %w", err)
	}
	defer rows.Close()
	findings, err := scanFindings(rows)
	if err != nil {
		return nil, 0, err
	}
	return findings, total, nil
}
