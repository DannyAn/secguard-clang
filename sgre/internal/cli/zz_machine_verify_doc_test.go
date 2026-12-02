package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Step 5.5 (the independent finding validation pass, "AI 研判兜底") is the
// safety net that lets `result.sarif` be filed without a human pass: production
// measured a ~50%+ false-positive rate on the AI triage tier, and the machine
// auto-confirm tier had a 75% false-positive rate on `uninit`. The validation
// re-reads the real source for EVERY confirmed finding (machine + AI) and gates
// the final export. This guard keeps the step from silently disappearing and
// keeps its referenced surfaces real:
//
//   - the listing selects every confirmed finding via `--list-validation`
//     (machine auto-confirmed + AI triage-confirmed, unvalidated);
//   - verdicts are written with `--validate-json` (confirmed | rejected |
//     uncertain | needs_evidence | review_error);
//   - the final audit is gated with `--output-mode strict|balanced|legacy`.
func TestValidationStepDocumented(t *testing.T) {
	repoRoot := filepath.Join("..", "..", "..")
	read := func(rel string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(repoRoot, rel))
		if err != nil {
			t.Fatalf("read %s: %v (the guard must run inside the repo)", rel, err)
		}
		return string(data)
	}

	instructions := read(filepath.Join("extension", "shared", "command-instructions.md"))
	body := read(filepath.Join("extension", "shared", "agent-body.md"))

	for _, want := range []string{
		"Step 5.5",
		"status='auto-confirmed'",
		"--list-validation",
		"--validate-json",
		"--output-mode",
		"validation_status",
		"blind",
	} {
		if !strings.Contains(instructions, want) {
			t.Errorf("command-instructions.md: independent validation step is missing %q", want)
		}
	}
	if !strings.Contains(body, "verified ONCE") {
		t.Errorf("agent-body.md must state that machine verdicts are verified once before delivery")
	}

	// The listing surface must match the implementation: the scan writes
	// auto-confirmed rows with review_status NULL (see autoConfirmFindings), and
	// `report --list-validation` returns every confirmed finding (machine + AI)
	// with no validation verdict. A doc that claims the list returns 0 (or that
	// scan marks the rows reviewed) sends the agent to raw SQL and conflates a
	// machine verdict with a reviewed one.
	for _, stale := range []string{
		"returns `count: 0`",
		"恒返回",
		"`review_status='confirmed'` at scan time",
		"marked reviewed at scan",
	} {
		if strings.Contains(instructions, stale) {
			t.Errorf("command-instructions.md still claims %q — auto-confirmed rows are written review_status NULL", stale)
		}
	}
	if !strings.Contains(instructions, "--list-validation") {
		t.Errorf("command-instructions.md Step 5.5 must name the listing command that selects the unvalidated confirmed rows")
	}

	// The proof basis the machine rows carry into validation must actually be
	// persisted by autoConfirmFindings; a rename here would make the machine
	// origin unverifiable.
	sources, err := filepath.Glob("*.go")
	if err != nil || len(sources) == 0 {
		t.Fatalf("no Go sources in the cli package: %v", err)
	}
	var cliSrc strings.Builder
	for _, f := range sources {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		data, rerr := os.ReadFile(f)
		if rerr != nil {
			t.Fatalf("read %s: %v", f, rerr)
		}
		cliSrc.Write(data)
	}
	for _, key := range []string{"auto_confirm_evidence", "auto_confirm_hint_tokens", "auto_confirm_verdict_facts"} {
		if !strings.Contains(cliSrc.String(), key) {
			t.Errorf("auto-confirm properties key %q is no longer written by the cli package — update the machine-origin basis", key)
		}
		if !strings.Contains(instructions, key) {
			t.Errorf("command-instructions.md: Step 5.5 must name the %q property the machine rows carry", key)
		}
	}
}
