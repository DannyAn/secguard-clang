//go:build !nosqlite

package db

import (
	"context"
	"path/filepath"
	"testing"
)

func newVerificationTestStore(t *testing.T) Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "test.db")
	d, err := Open(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	s := NewStore(d)
	t.Cleanup(func() { s.Close() })
	return s
}

// TestUpsertVerificationResultIdempotent verifies the claim_id identity key: a
// re-verification of the same claim updates the existing row in place instead
// of minting a duplicate, and the newest verdict wins.
func TestUpsertVerificationResultIdempotent(t *testing.T) {
	s := newVerificationTestStore(t)
	ctx := context.Background()

	r1 := &VerificationResult{
		ClaimID:          "claim-1",
		FindingID:        42,
		ScanID:           "scan-9",
		VulnType:         "null-deref",
		Stance:           "defect_present",
		State:            "UNKNOWN",
		Strength:         "FACT_CHECKED",
		FindingDirection: "inconclusive",
		ChecksJSON:       `[{"kind":"schema","status":"pass"}]`,
	}
	id1, err := s.UpsertVerificationResult(ctx, r1)
	if err != nil {
		t.Fatalf("first upsert: %v", err)
	}

	r2 := &VerificationResult{
		ClaimID:          "claim-1",
		FindingID:        42,
		ScanID:           "scan-9",
		VulnType:         "null-deref",
		Stance:           "defect_present",
		State:            "REFUTED",
		Strength:         "CONSTRAINT_CHECKED",
		FindingDirection: "against_finding",
		ChecksJSON:       `[{"kind":"null_reachability","status":"fail"}]`,
	}
	id2, err := s.UpsertVerificationResult(ctx, r2)
	if err != nil {
		t.Fatalf("second upsert: %v", err)
	}
	if id1 != id2 {
		t.Fatalf("re-verification minted a second row: id %d != %d", id1, id2)
	}

	rows, err := s.ListVerificationResults(ctx, "scan-9")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("want exactly 1 row after re-verification, got %d", len(rows))
	}
	got := rows[0]
	if got.State != "REFUTED" || got.FindingDirection != "against_finding" || got.Strength != "CONSTRAINT_CHECKED" {
		t.Fatalf("last write did not win: %+v", got)
	}
	if got.Stale || got.Stance != "defect_present" || got.ClaimID != "claim-1" {
		t.Fatalf("unexpected row fields: %+v", got)
	}
}

// TestListVerificationResultsFilterByScan verifies the scan_id filter and the
// all-rows listing (empty scanID).
func TestListVerificationResultsFilterByScan(t *testing.T) {
	s := newVerificationTestStore(t)
	ctx := context.Background()
	for _, c := range []struct {
		claim, scan string
	}{
		{"claim-a", "scan-1"},
		{"claim-b", "scan-2"},
		{"claim-c", ""},
	} {
		if _, err := s.UpsertVerificationResult(ctx, &VerificationResult{
			ClaimID: c.claim, ScanID: c.scan, VulnType: "null-deref",
			State: "VERIFIED", Strength: "FACT_CHECKED", FindingDirection: "supports_finding",
			ChecksJSON: "[]",
		}); err != nil {
			t.Fatalf("upsert %s: %v", c.claim, err)
		}
	}

	one, err := s.ListVerificationResults(ctx, "scan-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(one) != 1 || one[0].ClaimID != "claim-a" {
		t.Fatalf("scan filter: want only claim-a, got %+v", one)
	}
	all, err := s.ListVerificationResults(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 3 {
		t.Fatalf("all rows: want 3, got %d", len(all))
	}
}
