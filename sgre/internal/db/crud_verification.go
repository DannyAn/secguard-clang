package db

import (
	"context"
	"fmt"
)

// UpsertVerificationResult persists one Independent Verification Kernel
// verdict (Shadow Mode). The identity key is claim_id: re-verifying the same
// claim updates the row in place (last-write-wins) instead of minting a
// duplicate, so the audit trail stays one-row-per-claim. It never touches
// findings.validation_status or the export gate.
func (s *store) UpsertVerificationResult(ctx context.Context, r *VerificationResult) (int64, error) {
	if r.CreatedAt == 0 {
		r.CreatedAt = now()
	}
	var id int64
	err := s.exec.QueryRowContext(ctx, `
		INSERT INTO verification_results
			(claim_id, finding_id, scan_id, vuln_type, stance, state, strength, finding_direction, stale, checks_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(claim_id)
		DO UPDATE SET finding_id = excluded.finding_id, scan_id = excluded.scan_id,
			vuln_type = excluded.vuln_type, stance = excluded.stance, state = excluded.state,
			strength = excluded.strength, finding_direction = excluded.finding_direction,
			stale = excluded.stale, checks_json = excluded.checks_json, created_at = excluded.created_at
		RETURNING id`,
		r.ClaimID, r.FindingID, r.ScanID, r.VulnType, r.Stance, r.State, r.Strength, r.FindingDirection, r.Stale, r.ChecksJSON, r.CreatedAt).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("db: upsert verification result: %w", err)
	}
	return id, nil
}

// ListVerificationResults returns every persisted verification verdict for a
// scan (empty scanID: all rows), in id order — the `verify` audit trail.
func (s *store) ListVerificationResults(ctx context.Context, scanID string) ([]VerificationResult, error) {
	q := `SELECT id, claim_id, finding_id, scan_id, vuln_type, stance, state, strength, finding_direction, stale, checks_json, created_at
		FROM verification_results`
	args := []interface{}{}
	if scanID != "" {
		q += ` WHERE scan_id = ?`
		args = append(args, scanID)
	}
	q += ` ORDER BY id`
	rows, err := s.exec.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("db: list verification results: %w", err)
	}
	defer rows.Close()
	var out []VerificationResult
	for rows.Next() {
		r := VerificationResult{}
		if err := rows.Scan(&r.ID, &r.ClaimID, &r.FindingID, &r.ScanID, &r.VulnType, &r.Stance, &r.State, &r.Strength, &r.FindingDirection, &r.Stale, &r.ChecksJSON, &r.CreatedAt); err != nil {
			return nil, fmt.Errorf("db: scan verification result: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
