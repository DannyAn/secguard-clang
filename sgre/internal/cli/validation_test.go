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
	aiConfirmed := &db.Finding{Status: "confirmed", Severity: "high", ValidationStatus: ""}
	aiValidated := &db.Finding{Status: "confirmed", Severity: "high", ValidationStatus: "confirmed"}
	aiRejected := &db.Finding{Status: "confirmed", Severity: "medium", ValidationStatus: "rejected"}
	aiUncertain := &db.Finding{Status: "confirmed", Severity: "low", ValidationStatus: "uncertain"}
	machineValidated := &db.Finding{Status: db.StatusAutoConfirmed, Severity: "critical", ValidationStatus: "confirmed"}
	machineUnvalidated := &db.Finding{Status: db.StatusAutoConfirmed, Severity: "critical", ValidationStatus: ""}
	dismissed := &db.Finding{Status: "dismissed", Severity: "high", ValidationStatus: ""}

	all := []*db.Finding{aiConfirmed, aiValidated, aiRejected, aiUncertain, machineValidated, machineUnvalidated, dismissed}

	// Legacy: unchanged (7 findings pass through).
	if got, vc := gateFindingsForExport(all, "legacy"); len(got) != 7 || vc.ValidatedConfirmed != 0 || vc.ValidatedRejected != 0 || vc.Deferred != 0 {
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
	if vc.ValidatedBySeverity["critical"] != 1 || vc.ValidatedBySeverity["high"] != 1 ||
		vc.RejectedBySeverity["medium"] != 1 ||
		vc.DeferredBySeverity["critical"] != 1 || vc.DeferredBySeverity["high"] != 1 || vc.DeferredBySeverity["low"] != 1 {
		t.Fatalf("strict gate severity maps = validated=%v rejected=%v deferred=%v", vc.ValidatedBySeverity, vc.RejectedBySeverity, vc.DeferredBySeverity)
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
// validation. Independence is STRUCTURAL: every entry carries ONLY location
// identity + raw source — no first-round summary/reasoning, no auto-confirm
// hint/facts, no suspicion/evidence — so the validator cannot re-walk the
// pipeline's distilled evidence (the GLM5.3 failure mode).
func TestReportCmd_ListValidationIndependent(t *testing.T) {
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
	if _, err = s.InsertFinding(ctx, &db.Finding{RuleID: "CWE-476", VulnType: "null-deref", Severity: "high", Status: db.StatusAutoConfirmed, Summary: "machine summary", Reasoning: "machine reasoning", FilePath: "a.c", LineNumber: 1, ScanID: scanID, Variable: "p"}); err != nil {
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
		Count    int                      `json:"count"`
		Findings []map[string]interface{} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("list-validation response is not JSON: %s", stdout)
	}
	if out.Count != 2 {
		t.Fatalf("list-validation count = %d, want 2 (%s)", out.Count, stdout)
	}
	// No pipeline conclusion may leak into any row, for EITHER origin.
	forbidden := []string{"summary", "reasoning", "hint", "facts", "blind", "evidence", "suspicion", "confidence"}
	for i, row := range out.Findings {
		for _, key := range forbidden {
			if _, ok := row[key]; ok {
				t.Errorf("row %d leaks pipeline conclusion field %q — the validator would re-walk the evidence", i, key)
			}
		}
		if _, ok := row["source"]; !ok {
			t.Errorf("row %d missing the raw `source` field", i)
		}
		if _, ok := row["origin"]; !ok {
			t.Errorf("row %d missing the `origin` field", i)
		}
	}
}

// The Step 5.5 budget trusts the listing order: when the caller asks for a
// limited batch, it must be the highest-severity findings first, not the lowest
// finding id. Severity is part of the blind location identity so the validator
// does not need a raw DB query to apply the budget.
func TestReportCmd_ListValidationSeverityOrder(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	dbPath := filepath.Join(root, "test.db")
	const scanID = "sc_2026-01-01_000000_aaaaaa"

	d, err := db.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	s := db.NewStore(d)
	if _, err = s.InsertScanStat(ctx, &db.ScanStat{ScanID: scanID, VulnType: "null-deref", SeedCount: 3, FinalCount: 3}); err != nil {
		t.Fatal(err)
	}
	want := make(map[int64]string)
	for i, sev := range []string{"low", "high", "critical"} {
		id, err := s.InsertFinding(ctx, &db.Finding{
			RuleID: "CWE-476", VulnType: "null-deref", Severity: sev, Status: "confirmed",
			FilePath: "s.c", LineNumber: i + 1, ScanID: scanID, Variable: "p",
		})
		if err != nil {
			t.Fatal(err)
		}
		want[id] = sev
	}
	s.Close()

	type listOut struct {
		Count    int `json:"count"`
		Findings []struct {
			ID       int64  `json:"id"`
			Severity string `json:"severity"`
		} `json:"findings"`
	}
	read := func(extra ...string) listOut {
		args := append([]string{"--db", dbPath, "--list-validation", "--scan-id", scanID}, extra...)
		stdout, _, exitCode := captureOutput(func() int { return runReportCmd(ctx, args) })
		if exitCode != 0 {
			t.Fatalf("list-validation failed: %s", stdout)
		}
		var out listOut
		if err := json.Unmarshal([]byte(stdout), &out); err != nil {
			t.Fatalf("list-validation response is not JSON: %s", stdout)
		}
		return out
	}

	first := read("--limit", "1")
	if first.Count != 1 || len(first.Findings) != 1 {
		t.Fatalf("limited list = %+v, want exactly one finding", first)
	}
	if first.Findings[0].Severity != "critical" {
		t.Fatalf("limited list first severity = %q (id %d), want critical; order was not severity-first",
			first.Findings[0].Severity, first.Findings[0].ID)
	}
	all := read()
	if all.Count != 3 || len(all.Findings) != 3 {
		t.Fatalf("full list = %+v, want 3 findings", all)
	}
	wantOrder := []string{"critical", "high", "low"}
	for i, row := range all.Findings {
		if row.Severity != wantOrder[i] {
			t.Fatalf("full list order = %v, want %v", all.Findings, wantOrder)
		}
		if want[row.ID] != row.Severity {
			t.Fatalf("row id %d severity %q does not match inserted severity %q", row.ID, row.Severity, want[row.ID])
		}
	}
}

// Parallel validators page through the all-confirmed list by offset. That list
// must not shrink as validation verdicts are written, or two validators would
// see different rows at the same offset and the parent's disjoint slices would
// overlap/skip. --include-validated is that stable view; the default view keeps
// the historical "awaiting validation" selection.
func TestReportCmd_ListValidationStablePaging(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	dbPath := filepath.Join(root, "test.db")
	const scanID = "sc_2026-01-01_000000_cccccc"

	d, err := db.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	s := db.NewStore(d)
	if _, err = s.InsertScanStat(ctx, &db.ScanStat{ScanID: scanID, VulnType: "null-deref", SeedCount: 5, FinalCount: 5}); err != nil {
		t.Fatal(err)
	}
	ids := map[string]int64{}
	for i, sev := range []string{"low", "high", "critical", "medium", "high"} {
		id, err := s.InsertFinding(ctx, &db.Finding{
			RuleID: "CWE-476", VulnType: "null-deref", Severity: sev, Status: "confirmed",
			FilePath: "p.c", LineNumber: i + 1, ScanID: scanID, Variable: "p",
		})
		if err != nil {
			t.Fatal(err)
		}
		ids[sev] = id
	}
	// Validate the low row: the default view now has 4 rows, the stable view 5.
	if err := s.UpdateFindingValidation(ctx, ids["low"], db.ValidationConfirmed, "validator confirmed"); err != nil {
		t.Fatal(err)
	}
	s.Close()

	type listOut struct {
		Count    int                      `json:"count"`
		Total    int                      `json:"total"`
		Offset   int                      `json:"offset"`
		Limit    int                      `json:"limit"`
		Findings []map[string]interface{} `json:"findings"`
	}
	read := func(extra ...string) listOut {
		args := append([]string{"--db", dbPath, "--list-validation", "--scan-id", scanID}, extra...)
		stdout, _, exitCode := captureOutput(func() int { return runReportCmd(ctx, args) })
		if exitCode != 0 {
			t.Fatalf("list-validation failed: %s", stdout)
		}
		var out listOut
		if err := json.Unmarshal([]byte(stdout), &out); err != nil {
			t.Fatalf("list-validation response is not JSON: %s", stdout)
		}
		return out
	}
	rowIDs := func(out listOut) []int64 {
		got := make([]int64, 0, len(out.Findings))
		for _, row := range out.Findings {
			got = append(got, int64(row["id"].(float64)))
		}
		return got
	}

	awaiting := read()
	if awaiting.Total != 4 || awaiting.Count != 4 {
		t.Fatalf("awaiting total/count = %d/%d, want 4/4", awaiting.Total, awaiting.Count)
	}
	for _, id := range rowIDs(awaiting) {
		if id == ids["low"] {
			t.Fatalf("default list unexpectedly includes the validated low row")
		}
	}

	first := read("--include-validated", "--offset", "1", "--limit", "2")
	if first.Total != 5 || first.Count != 2 || first.Offset != 1 || first.Limit != 2 {
		t.Fatalf("stable page total/count/offset/limit = %d/%d/%d/%d, want 5/2/1/2", first.Total, first.Count, first.Offset, first.Limit)
	}
	// severity order is critical, high, high, medium, low; offset 1 is the two highs.
	before := rowIDs(first)
	if len(before) != 2 || first.Findings[0]["severity"] != "high" || first.Findings[1]["severity"] != "high" {
		t.Fatalf("offset 1 page = %v, want the two high findings", before)
	}

	// A concurrent validator validates one of the rows on this page; the same
	// offset page must still contain the same ids.
	d2, err := db.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	s2 := db.NewStore(d2)
	if err := s2.UpdateFindingValidation(ctx, before[0], db.ValidationConfirmed, "parallel validator"); err != nil {
		s2.Close()
		t.Fatal(err)
	}
	s2.Close()
	after := rowIDs(read("--include-validated", "--offset", "1", "--limit", "2"))
	if len(after) != 2 || after[0] != before[0] || after[1] != before[1] {
		t.Fatalf("stable offset page shifted after a validation write: before=%v after=%v", before, after)
	}
}

// Closed-loop proof (mechanism side): a machine auto-confirmed finding that is
// actually an FP (the dereference is guarded) must still carry the full
// enclosing-function source in its validation bundle, so the validator can SEE
// the guard and reject it. This proves the fallback bundle exposes the
// counter-evidence the first two stages ignored, not just the finding line.
func TestReportCmd_ListValidationSourceExposesGuard(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	srcPath := filepath.Join(root, "a.c")
	// The guard on line 2 makes the dereference on line 3 safe — a finding
	// machine-auto-confirmed at line 3 is a false positive the validator must
	// be able to overturn from the source.
	src := "int f(int *p) {\n    if (p == NULL) return -1;\n    return *p;\n}\n"
	if err := os.WriteFile(srcPath, []byte(src), 0644); err != nil {
		t.Fatal(err)
	}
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
	fileID, err := s.InsertFile(ctx, &db.File{Path: srcPath, LOC: 4})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.InsertFunction(ctx, &db.Function{FileID: fileID, Name: "f", StartLine: 1, EndLine: 4}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.InsertFinding(ctx, &db.Finding{RuleID: "CWE-476", VulnType: "null-deref", Severity: "high", Status: db.StatusAutoConfirmed, FilePath: srcPath, LineNumber: 3, FunctionName: "f", ScanID: scanID, Variable: "p"}); err != nil {
		t.Fatal(err)
	}
	s.Close()

	t.Chdir(root)
	stdout, _, exitCode := captureOutput(func() int {
		return runReportCmd(ctx, []string{"--db", dbPath, "--list-validation", "--scan-id", scanID})
	})
	if exitCode != 0 {
		t.Fatalf("list-validation failed: %s", stdout)
	}
	var out struct {
		Findings []struct {
			Source string `json:"source"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("list-validation response is not JSON: %s", stdout)
	}
	if len(out.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d (%s)", len(out.Findings), stdout)
	}
	// The guard must be visible in the embedded source so the validator can
	// reject the FP without a separate source READ.
	if !strings.Contains(out.Findings[0].Source, "if (p == NULL)") {
		t.Errorf("validation bundle source does not expose the guard that overturns the FP:\n%s", out.Findings[0].Source)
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

// Closed-loop proof (mechanism end-to-end): a machine auto-confirmed finding
// that is actually an FP (the dereference is guarded) goes through the WHOLE
// fallback loop — the validation bundle exposes the guard, the validator writes
// `rejected`, and the strict audit then excludes it from result.sarif. The only
// non-deterministic step is the LLM judgment itself (here written as a literal
// `rejected` verdict); everything around it is proven deterministic.
func TestReportCmd_ValidationClosedLoop(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	srcPath := filepath.Join(root, "a.c")
	src := "int f(int *p) {\n    if (p == NULL) return -1;\n    return *p;\n}\n"
	if err := os.WriteFile(srcPath, []byte(src), 0644); err != nil {
		t.Fatal(err)
	}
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
	if _, err = s.InsertScanStat(ctx, &db.ScanStat{ScanID: scanID, VulnType: "null-deref", SeedCount: 1, FinalCount: 1}); err != nil {
		t.Fatal(err)
	}
	if err = s.MarkAIStageDone(ctx, scanID, "null-deref"); err != nil {
		t.Fatal(err)
	}
	fileID, err := s.InsertFile(ctx, &db.File{Path: srcPath, LOC: 4})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.InsertFunction(ctx, &db.Function{FileID: fileID, Name: "f", StartLine: 1, EndLine: 4}); err != nil {
		t.Fatal(err)
	}
	findingID, err := s.InsertFinding(ctx, &db.Finding{RuleID: "CWE-476", VulnType: "null-deref", Severity: "high", Status: db.StatusAutoConfirmed, FilePath: srcPath, LineNumber: 3, FunctionName: "f", ScanID: scanID, Variable: "p"})
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	t.Chdir(root)

	// Step 1: the validation bundle exposes the counter-evidence (the guard).
	stdout, _, exitCode := captureOutput(func() int {
		return runReportCmd(ctx, []string{"--db", dbPath, "--list-validation", "--scan-id", scanID})
	})
	if exitCode != 0 {
		t.Fatalf("list-validation failed: %s", stdout)
	}
	var listOut struct {
		Findings []struct {
			ID     int64  `json:"id"`
			Source string `json:"source"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(stdout), &listOut); err != nil {
		t.Fatalf("list-validation response is not JSON: %s", stdout)
	}
	if len(listOut.Findings) != 1 || !strings.Contains(listOut.Findings[0].Source, "if (p == NULL)") {
		t.Fatalf("validation bundle must expose the guard for the FP:\n%s", stdout)
	}

	// Step 2: the validator (here simulated) writes `rejected`.
	vfile := filepath.Join(root, "v.json")
	data, _ := json.Marshal([]map[string]interface{}{{"id": findingID, "validation_status": "rejected", "validation_reasoning": "guarded at a.c:2"}})
	if err := os.WriteFile(vfile, data, 0644); err != nil {
		t.Fatal(err)
	}
	stdout, _, exitCode = captureOutput(func() int {
		return runReportCmd(ctx, []string{"--db", dbPath, "--validate-json", vfile})
	})
	if exitCode != 0 {
		t.Fatalf("validate-json failed: %s", stdout)
	}

	// Step 3: the strict audit excludes the rejected FP.
	stdout, _, exitCode = captureOutput(func() int {
		return runReportCmd(ctx, []string{"--db", dbPath, "--audit", "--scan-id", scanID, "--output-dir", scanDir, "--output-mode", "strict"})
	})
	if exitCode != 0 {
		t.Fatalf("strict audit failed: %s", stdout)
	}
	sarifBytes, err := os.ReadFile(filepath.Join(scanDir, "result.sarif"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(sarifBytes), "a.c") {
		t.Errorf("result.sarif still contains the rejected FP — the fallback did not gate it out:\n%s", stdout)
	}
}

// A huge function must NOT be dumped whole into the validation bundle: the
// cheap-full-function budget (≤ report.MaxFunctionContextLines) falls back to
// the ±CandidateContextLines local window, so a large finding stays bounded and
// the validator reads the local context directly (speed) instead of a function
// dump.
func TestReportCmd_ListValidationLargeFunctionFallsBack(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	srcPath := filepath.Join(root, "big.c")
	var b strings.Builder
	b.WriteString("int big(void) {\n")
	for i := 0; i < 80; i++ {
		b.WriteString("    int v = 1;\n")
	}
	b.WriteString("    return *((int*)0);\n}\n") // finding at line 82 (inside a >60-line function)
	if err := os.WriteFile(srcPath, []byte(b.String()), 0644); err != nil {
		t.Fatal(err)
	}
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
	fileID, err := s.InsertFile(ctx, &db.File{Path: srcPath, LOC: 83})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.InsertFunction(ctx, &db.Function{FileID: fileID, Name: "big", StartLine: 1, EndLine: 83}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.InsertFinding(ctx, &db.Finding{RuleID: "CWE-476", VulnType: "null-deref", Severity: "high", Status: db.StatusAutoConfirmed, FilePath: srcPath, LineNumber: 82, FunctionName: "big", ScanID: scanID, Variable: "p"}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	t.Chdir(root)

	stdout, _, exitCode := captureOutput(func() int {
		return runReportCmd(ctx, []string{"--db", dbPath, "--list-validation", "--scan-id", scanID})
	})
	if exitCode != 0 {
		t.Fatalf("list-validation failed: %s", stdout)
	}
	var out struct {
		Findings []struct {
			Source string `json:"source"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("list-validation response is not JSON: %s", stdout)
	}
	if len(out.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d (%s)", len(out.Findings), stdout)
	}
	// The bundle must fall back to the local window, NOT the whole 83-line function.
	if strings.Contains(out.Findings[0].Source, "int big(void)") {
		t.Errorf("large function was dumped whole into the bundle (should fall back to the local window):\n%s", out.Findings[0].Source)
	}
	if !strings.Contains(out.Findings[0].Source, "return *((int*)0)") {
		t.Errorf("bundle must still carry the finding line:\n%s", out.Findings[0].Source)
	}
}
