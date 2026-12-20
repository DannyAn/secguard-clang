//go:build !nosqlite

package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/DannyAn/secguard-clang/internal/db"
)

func checksumHex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// TestVerifyCmdEndToEnd drives `secguard verify` from a claim file to a
// deterministic result envelope, proving the Shadow Mode entry point works
// without touching findings.validation_status or the export gate.
func TestVerifyCmdEndToEnd(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	src := "int f(int *p) {\n    if (p == NULL) return -1;\n    return *p;\n}\n"
	srcPath := filepath.Join(root, "a.c")
	if err := os.WriteFile(srcPath, []byte(src), 0644); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(root, "test.db")
	d, err := db.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	s := db.NewStore(d)
	fileID, _ := s.InsertFile(ctx, &db.File{Path: srcPath, Checksum: checksumHex([]byte(src)), LOC: 4})
	_, _ = s.InsertFunction(ctx, &db.Function{FileID: fileID, Name: "f", StartLine: 1, EndLine: 4})
	s.Close()

	claimFile := filepath.Join(root, "claim.json")
	claim := map[string]interface{}{
		"claim_id":  "c1",
		"vuln_type": "null-deref",
		"target": map[string]interface{}{
			"file":      srcPath,
			"function":  "f",
			"line":      3,
			"variable":  "p",
			"statement": "return *p;",
		},
	}
	data, _ := json.Marshal(claim)
	if err := os.WriteFile(claimFile, data, 0644); err != nil {
		t.Fatal(err)
	}

	stdout, _, exitCode := captureOutput(func() int {
		return runVerifyCmd(ctx, []string{"--db", dbPath, "--claim", claimFile})
	})
	if exitCode != 0 {
		t.Fatalf("verify failed: %s", stdout)
	}
	var out struct {
		Count     int `json:"count"`
		Persisted int `json:"persisted"`
		Results   []struct {
			State            string `json:"state"`
			Stance           string `json:"stance"`
			FindingDirection string `json:"finding_direction"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("verify response is not JSON: %s", stdout)
	}
	if out.Count != 1 || len(out.Results) != 1 || out.Results[0].State != "VERIFIED" {
		t.Fatalf("unexpected verify result: %s", stdout)
	}
	if out.Results[0].Stance != "defect_present" || out.Results[0].FindingDirection != "supports_finding" {
		t.Fatalf("stance/direction missing from result: %s", stdout)
	}
	if out.Persisted != 1 {
		t.Fatalf("expected persisted=1 by default, got %d: %s", out.Persisted, stdout)
	}

	// The verdict must be durably in the DB (idempotent on claim_id): a
	// read-only re-open sees exactly one row for the claim.
	ro, err := db.OpenReadOnly(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	s2 := db.NewStore(ro)
	defer s2.Close()
	rows, err := s2.ListVerificationResults(ctx, "")
	if err != nil {
		t.Fatalf("list verification results: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("want 1 persisted verification row, got %d", len(rows))
	}
	if rows[0].ClaimID != "c1" || rows[0].State != "VERIFIED" || rows[0].FindingDirection != "supports_finding" {
		t.Fatalf("unexpected persisted row: %+v", rows[0])
	}
}

// TestVerifyCmdNoWriteSkipsPersist proves --no-write keeps the stdout-only
// behaviour: nothing lands in verification_results.
func TestVerifyCmdNoWriteSkipsPersist(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	src := "int f(int *p) {\n    return *p;\n}\n"
	srcPath := filepath.Join(root, "a.c")
	if err := os.WriteFile(srcPath, []byte(src), 0644); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(root, "test.db")
	d, err := db.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	s := db.NewStore(d)
	fileID, _ := s.InsertFile(ctx, &db.File{Path: srcPath, Checksum: checksumHex([]byte(src)), LOC: 3})
	_, _ = s.InsertFunction(ctx, &db.Function{FileID: fileID, Name: "f", StartLine: 1, EndLine: 3})
	s.Close()

	claimFile := filepath.Join(root, "claim.json")
	claim := map[string]interface{}{
		"claim_id":  "c2",
		"vuln_type": "null-deref",
		"target": map[string]interface{}{
			"file":      srcPath,
			"function":  "f",
			"line":      2,
			"variable":  "p",
			"statement": "return *p;",
		},
	}
	data, _ := json.Marshal(claim)
	if err := os.WriteFile(claimFile, data, 0644); err != nil {
		t.Fatal(err)
	}

	stdout, _, exitCode := captureOutput(func() int {
		return runVerifyCmd(ctx, []string{"--db", dbPath, "--claim", claimFile, "--no-write"})
	})
	if exitCode != 0 {
		t.Fatalf("verify --no-write failed: %s", stdout)
	}
	var out struct {
		Persisted int `json:"persisted"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("verify response is not JSON: %s", stdout)
	}
	if out.Persisted != 0 {
		t.Fatalf("--no-write must not report persisted rows: %s", stdout)
	}

	ro, err := db.OpenReadOnly(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	s2 := db.NewStore(ro)
	defer s2.Close()
	rows, err := s2.ListVerificationResults(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("--no-write must not persist anything, got %d rows", len(rows))
	}
}
