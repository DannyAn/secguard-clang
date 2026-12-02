//go:build !nosqlite

package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DannyAn/secguard-clang/internal/db"
)

// gateFindingsForExport is the output-mode gate: in legacy mode the pre-validation
// confirmed set is unchanged; in strict/balanced mode only validation-confirmed
// findings pass and the rest are tallied rejected or deferred.
func TestGateFindingsForExport(t *testing.T) {
	aiConfirmed := &db.Finding{Status: "confirmed", ValidationStatus: ""}
	aiValidated := &db.Finding{Status: "confirmed", ValidationStatus: "confirmed"}
	aiRejected := &db.Finding{Status: "confirmed", ValidationStatus: "rejected"}
	aiUncertain := &db.Finding{Status: "confirmed", ValidationStatus: "uncertain"}
	machineValidated := &db.Finding{Status: db.StatusAutoConfirmed, ValidationStatus: "confirmed"}
	machineUnvalidated := &db.Finding{Status: db.StatusAutoConfirmed, ValidationStatus: ""}
	dismissed := &db.Finding{Status: "dismissed", ValidationStatus: ""}

	all := []*db.Finding{aiConfirmed, aiValidated, aiRejected, aiUncertain, machineValidated, machineUnvalidated, dismissed}

	// Legacy: unchanged (7 findings pass through).
	if got, vc := gateFindingsForExport(all, "legacy"); len(got) != 7 || vc != (validationCounts{}) {
		t.Fatalf("legacy gate = %d findings, %+v; want 7 unchanged, zero counts", len(got), vc)
	}

	// Strict/balanced: only validation-confirmed (2) pass; 1 rejected, 3 deferred.
	got, vc := gateFindingsForExport(all, "strict")
	if len(got) != 2 {
		t.Fatalf("strict gate exported %d findings, want 2", len(got))
	}
	if vc.ValidatedConfirmed != 2 || vc.ValidatedRejected != 1 || vc.Deferred != 3 {
		t.Fatalf("strict gate counts = %+v; want confirmed=2 rejected=1 deferred=3", vc)
	}
	for _, f := range got {
		if f.ValidationStatus != db.ValidationConfirmed {
			t.Errorf("strict gate exported a non-validation-confirmed finding: %+v", f)
		}
	}
}

// A validation verdict applies to BOTH machine auto-confirmed and AI
// triage-confirmed findings, and persists to validation_status independently of
// status/review_status.
func TestReportCmd_ValidateJSONFlow(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	dbPath := filepath.Join(root, "test.db")
	const scanID = "sc_2026-01-01_000000_aaaaaa"

	d, err := db.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	s := db.NewStore(d)
	if _, err = s.InsertScanStat(ctx, &db.ScanStat{ScanID: scanID, VulnType: "null-deref", SeedCount: 2, FinalCount: 2}); err != nil {
		t.Fatal(err)
	}
	machineID, err := s.InsertFinding(ctx, &db.Finding{RuleID: "CWE-476", VulnType: "null-deref", Severity: "high", Status: db.StatusAutoConfirmed, FilePath: "a.c", LineNumber: 1, ScanID: scanID, Variable: "p"})
	if err != nil {
		t.Fatal(err)
	}
	aiID, err := s.InsertFinding(ctx, &db.Finding{RuleID: "CWE-476", VulnType: "null-deref", Severity: "high", Status: "confirmed", FilePath: "b.c", LineNumber: 2, ScanID: scanID, Variable: "q"})
	if err != nil {
		t.Fatal(err)
	}
	s.Close()

	file := filepath.Join(root, "validate.json")
	payload := []map[string]interface{}{
		{"id": machineID, "validation_status": "confirmed", "validation_reasoning": "premise holds"},
		{"id": aiID, "validation_status": "rejected", "validation_reasoning": "guarded at caller"},
	}
	data, _ := json.Marshal(payload)
	if err := os.WriteFile(file, data, 0644); err != nil {
		t.Fatal(err)
	}

	stdout, _, exitCode := captureOutput(func() int {
		return runReportCmd(ctx, []string{"--db", dbPath, "--validate-json", file})
	})
	if exitCode != 0 {
		t.Fatalf("validate-json failed: %s", stdout)
	}

	d2, err := db.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	s2 := db.NewStore(d2)
	defer s2.Close()
	mf, _ := s2.GetFindingByID(ctx, machineID)
	af, _ := s2.GetFindingByID(ctx, aiID)
	if mf.ValidationStatus != "confirmed" || af.ValidationStatus != "rejected" {
		t.Fatalf("validation_status = machine:%q ai:%q; want confirmed/rejected", mf.ValidationStatus, af.ValidationStatus)
	}
	// The first pass and machine re-review fields must be untouched.
	if mf.Status != db.StatusAutoConfirmed || af.Status != "confirmed" {
		t.Fatalf("status overwritten by validation: machine:%q ai:%q", mf.Status, af.Status)
	}
}

// A validation verdict for a finding whose post-review verdict is not confirmed
// must be rejected, never silently overwrite validation_status.
func TestReportCmd_ValidateJSONRejectsNonConfirmed(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	dbPath := filepath.Join(root, "test.db")
	const scanID = "sc_2026-01-01_000000_aaaaaa"

	d, err := db.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	s := db.NewStore(d)
	if _, err = s.InsertScanStat(ctx, &db.ScanStat{ScanID: scanID, VulnType: "null-deref", SeedCount: 1, FinalCount: 1}); err != nil {
		t.Fatal(err)
	}
	id, err := s.InsertFinding(ctx, &db.Finding{RuleID: "CWE-476", VulnType: "null-deref", Severity: "high", Status: "dismissed", FilePath: "a.c", LineNumber: 1, ScanID: scanID, Variable: "p"})
	if err != nil {
		t.Fatal(err)
	}
	s.Close()

	file := filepath.Join(root, "validate.json")
	data, _ := json.Marshal([]map[string]interface{}{{"id": id, "validation_status": "confirmed", "validation_reasoning": "x"}})
	if err := os.WriteFile(file, data, 0644); err != nil {
		t.Fatal(err)
	}

	stdout, _, exitCode := captureOutput(func() int {
		return runReportCmd(ctx, []string{"--db", dbPath, "--validate-json", file})
	})
	if exitCode == 0 {
		t.Fatalf("validate-json on a dismissed finding should exit non-zero, got %s", stdout)
	}
}

// An invalid validation_status spelling must be rejected with a named entry, not
// persisted as a corrupt verdict.
func TestReportCmd_ValidateJSONRejectsBadVocab(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	dbPath := filepath.Join(root, "test.db")
	const scanID = "sc_2026-01-01_000000_aaaaaa"

	d, err := db.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	s := db.NewStore(d)
	if _, err = s.InsertScanStat(ctx, &db.ScanStat{ScanID: scanID, VulnType: "null-deref", SeedCount: 1, FinalCount: 1}); err != nil {
		t.Fatal(err)
	}
	id, err := s.InsertFinding(ctx, &db.Finding{RuleID: "CWE-476", VulnType: "null-deref", Severity: "high", Status: "confirmed", FilePath: "a.c", LineNumber: 1, ScanID: scanID, Variable: "p"})
	if err != nil {
		t.Fatal(err)
	}
	s.Close()

	file := filepath.Join(root, "validate.json")
	data, _ := json.Marshal([]map[string]interface{}{{"id": id, "validation_status": "definitely-real", "validation_reasoning": "x"}})
	if err := os.WriteFile(file, data, 0644); err != nil {
		t.Fatal(err)
	}

	stdout, _, exitCode := captureOutput(func() int {
		return runReportCmd(ctx, []string{"--db", dbPath, "--validate-json", file})
	})
	if exitCode == 0 {
		t.Fatalf("validate-json with bad vocab should exit non-zero, got %s", stdout)
	}
	if !strings.Contains(stdout, "invalid validation_status") {
		t.Fatalf("expected invalid-vocab error, got %s", stdout)
	}
}

// --list-validation emits the machine + AI confirmed findings awaiting
// validation, with the AI rows blinded and the machine rows carrying their
// auto-confirm basis.
func TestReportCmd_ListValidationBlind(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	dbPath := filepath.Join(root, "test.db")
	const scanID = "sc_2026-01-01_000000_aaaaaa"

	d, err := db.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	s := db.NewStore(d)
	if _, err = s.InsertScanStat(ctx, &db.ScanStat{ScanID: scanID, VulnType: "null-deref", SeedCount: 2, FinalCount: 2}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.InsertFinding(ctx, &db.Finding{RuleID: "CWE-476", VulnType: "null-deref", Severity: "high", Status: db.StatusAutoConfirmed, Summary: "machine summary", FilePath: "a.c", LineNumber: 1, ScanID: scanID, Variable: "p"}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.InsertFinding(ctx, &db.Finding{RuleID: "CWE-476", VulnType: "null-deref", Severity: "high", Status: "confirmed", Summary: "ai summary", Reasoning: "ai reasoning", FilePath: "b.c", LineNumber: 2, ScanID: scanID, Variable: "q"}); err != nil {
		t.Fatal(err)
	}
	s.Close()

	stdout, _, exitCode := captureOutput(func() int {
		return runReportCmd(ctx, []string{"--db", dbPath, "--list-validation", "--scan-id", scanID})
	})
	if exitCode != 0 {
		t.Fatalf("list-validation failed: %s", stdout)
	}
	var out struct {
		Count    int `json:"count"`
		Findings []struct {
			Origin  string `json:"origin"`
			Blind   bool   `json:"blind"`
			Summary string `json:"summary"`
			ID      int64  `json:"id"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("list-validation response is not JSON: %s", stdout)
	}
	if out.Count != 2 {
		t.Fatalf("list-validation count = %d, want 2 (%s)", out.Count, stdout)
	}
	byOrigin := map[string]struct {
		blind   bool
		summary string
	}{}
	for _, f := range out.Findings {
		byOrigin[f.Origin] = struct {
			blind   bool
			summary string
		}{f.Blind, f.Summary}
	}
	if m := byOrigin["machine"]; m.blind || m.summary == "" {
		t.Errorf("machine row should carry blind=false + summary, got %+v", byOrigin["machine"])
	}
	if a := byOrigin["ai"]; !a.blind || a.summary != "" {
		t.Errorf("ai row should be blind (no summary), got %+v", byOrigin["ai"])
	}
}

// --output-mode strict exports only validation-confirmed findings; the rest are
// reported as deferred/rejected and do not reach result.sarif as confirmed.
func TestReportCmd_AuditStrictMode(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	dbPath := filepath.Join(root, "test.db")
	scanDir := filepath.Join(root, "scan")
	if err := os.MkdirAll(scanDir, 0755); err != nil {
		t.Fatal(err)
	}
	const scanID = "sc_2026-01-01_000000_aaaaaa"

	d, err := db.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	s := db.NewStore(d)
	if _, err = s.InsertScanStat(ctx, &db.ScanStat{ScanID: scanID, VulnType: "null-deref", SeedCount: 3, FinalCount: 3}); err != nil {
		t.Fatal(err)
	}
	if err = s.MarkAIStageDone(ctx, scanID, "null-deref"); err != nil {
		t.Fatal(err)
	}
	_, err = s.InsertFinding(ctx, &db.Finding{RuleID: "CWE-476", VulnType: "null-deref", Severity: "high", Status: "confirmed", ValidationStatus: "confirmed", FilePath: "a.c", LineNumber: 1, ScanID: scanID, Variable: "p"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.InsertFinding(ctx, &db.Finding{RuleID: "CWE-476", VulnType: "null-deref", Severity: "high", Status: "confirmed", ValidationStatus: "", FilePath: "b.c", LineNumber: 2, ScanID: scanID, Variable: "q"}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.InsertFinding(ctx, &db.Finding{RuleID: "CWE-476", VulnType: "null-deref", Severity: "high", Status: "confirmed", ValidationStatus: "rejected", FilePath: "c.c", LineNumber: 3, ScanID: scanID, Variable: "r"}); err != nil {
		t.Fatal(err)
	}
	s.Close()

	stdout, _, exitCode := captureOutput(func() int {
		return runReportCmd(ctx, []string{"--db", dbPath, "--audit", "--scan-id", scanID, "--output-dir", scanDir, "--output-mode", "strict"})
	})
	if exitCode != 0 {
		t.Fatalf("strict audit failed: %s", stdout)
	}
	var out struct {
		OutputMode string `json:"output_mode"`
		Validation struct {
			ValidatedConfirmed int `json:"validated_confirmed"`
			ValidationRejected int `json:"validation_rejected"`
			Deferred           int `json:"deferred"`
		} `json:"validation"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("audit response is not JSON: %s", stdout)
	}
	if out.OutputMode != "strict" {
		t.Fatalf("output_mode = %q, want strict", out.OutputMode)
	}
	if out.Validation.ValidatedConfirmed != 1 || out.Validation.ValidationRejected != 1 || out.Validation.Deferred != 1 {
		t.Fatalf("validation counts = %+v; want confirmed=1 rejected=1 deferred=1", out.Validation)
	}
	// result.sarif must contain the validation-confirmed finding's file but not
	// the deferred or rejected findings' files.
	sarifBytes, err := os.ReadFile(filepath.Join(scanDir, "result.sarif"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sarifBytes), "a.c") {
		t.Errorf("result.sarif should reference the validation-confirmed finding's file")
	}
	if strings.Contains(string(sarifBytes), "b.c") || strings.Contains(string(sarifBytes), "c.c") {
		t.Errorf("result.sarif leaked a deferred/rejected finding's file")
	}
}
