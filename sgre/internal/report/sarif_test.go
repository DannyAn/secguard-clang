package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DannyAn/secguard-clang/internal/db"
	"github.com/DannyAn/secguard-clang/internal/planner"
)

func TestSarifLevel(t *testing.T) {
	cases := []struct {
		severity, status, want string
	}{
		{"critical", "confirmed", "error"},
		{"high", "confirmed", "error"},
		{"critical", "suspected", "warning"},
		{"high", "suspected", "warning"},
		{"medium", "confirmed", "warning"},
		{"medium", "suspected", "warning"},
		{"low", "confirmed", "note"},
		{"low", "suspected", "note"},
		{"", "confirmed", "error"}, // unknown severity → status-only fallback
		{"", "suspected", "warning"},
		{"HIGH", "confirmed", "error"}, // case-insensitive
	}
	for _, c := range cases {
		if got := sarifLevel(c.severity, c.status); got != c.want {
			t.Errorf("sarifLevel(%q, %q) = %q, want %q", c.severity, c.status, got, c.want)
		}
	}
}

// result.sarif is the user-facing export: CONFIRMED only. Suspected and
// dismissed must never reach it.
func TestWriteSarifFromFindings(t *testing.T) {
	dir := t.TempDir()
	sarifPath := filepath.Join(dir, "result.sarif")

	findings := sarifVerdictFindings()

	if err := WriteSarifFromFindings(sarifPath, "", findings); err != nil {
		t.Fatalf("WriteSarifFromFindings: %v", err)
	}

	data, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatalf("read result.sarif: %v", err)
	}
	var rep sarifReport
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatalf("unmarshal sarif: %v", err)
	}

	results := rep.Runs[0].Results
	if len(results) != 1 {
		t.Fatalf("expected 1 result (confirmed only; suspected + dismissed excluded), got %d", len(results))
	}
	if rep.Runs[0].Properties["stage"] != "findings" {
		t.Errorf("result.sarif stage = %q, want findings", rep.Runs[0].Properties["stage"])
	}

	if results[0].Level != "error" {
		t.Errorf("confirmed finding level = %q, want error", results[0].Level)
	}
	// A textual fix strategy is a suggestion, not a structured SARIF patch: it
	// must not appear in `fixes` (which would promise a concrete patch), but in
	// the secguard custom property.
	if results[0].Properties["fix_strategy"] != "if (p == NULL) return -1;" {
		t.Errorf("properties.fix_strategy not carried, got %+v", results[0].Properties)
	}
	if results[0].Properties["reasoning"] != "分配后立即解引用" {
		t.Errorf("properties.reasoning not carried, got %+v", results[0].Properties)
	}
	if results[0].Properties["evidence"] != "分配器可能返回 NULL" {
		t.Errorf("properties.evidence not carried, got %+v", results[0].Properties)
	}
	if results[0].Message.Markdown != "" {
		t.Errorf("message.markdown must not duplicate properties.reasoning/evidence, got %q", results[0].Message.Markdown)
	}
	if results[0].Properties["variable"] != "p" {
		t.Errorf("properties.variable = %q, want p", results[0].Properties["variable"])
	}
	if results[0].Properties["function"] != "f" {
		t.Errorf("properties.function = %q, want f", results[0].Properties["function"])
	}
	if results[0].Properties["severity"] != "high" {
		t.Errorf("properties.severity = %q, want high", results[0].Properties["severity"])
	}
	if results[0].Properties["status"] != "confirmed" {
		t.Errorf("properties.status = %q, want confirmed", results[0].Properties["status"])
	}
	if results[0].Properties["vuln_type"] != "unchecked-return" {
		t.Errorf("properties.vuln_type = %q, want unchecked-return", results[0].Properties["vuln_type"])
	}
	// `status` is "confirmed" for a pipeline proof AND an AI classification; the
	// source pin lets a ticket/CI policy tell them apart.
	if results[0].Properties["confirmation_source"] != "ai" {
		t.Errorf("properties.confirmation_source = %q, want ai (this finding is AI-classified)", results[0].Properties["confirmation_source"])
	}
	// message.text is the concise one-line defect description (the AI summary),
	// not a severity/status/reasoning dump.
	if got := results[0].Message.Text; got != "malloc 未判空即解引用" {
		t.Errorf("message.text = %q, want the concise AI summary", got)
	}
	if results[0].Fingerprints["secguard/v1"] != "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" {
		t.Errorf("fingerprints[secguard/v1] must carry the DB's content fingerprint, got %q", results[0].Fingerprints["secguard/v1"])
	}
	// confidence is a 0.0–1.0 number, not a "90%" string.
	if got, ok := results[0].Properties["confidence"].(float64); !ok || got != 0.9 {
		t.Errorf("properties.confidence = %v (%T), want numeric 0.9", results[0].Properties["confidence"], results[0].Properties["confidence"])
	}
}

// A sub-category CWE (e.g. injection's sql_injection → CWE-89) must surface its
// readable kebab name in the rule name and message text, not a bare "CWE-89".
func TestWriteSarifFromFindings_SubCWEReadableName(t *testing.T) {
	dir := t.TempDir()
	sarifPath := filepath.Join(dir, "result.sarif")

	findings := []*db.Finding{
		{ // sub-CWE: SQL injection under the injection type.
			RuleID: "CWE-89", Severity: "high", Confidence: 0.9,
			Status: "confirmed", FilePath: "src/a.c", LineNumber: 13, FunctionName: "f",
			Variable: "q",
		},
		{ // canonical CWE: keeps the type name.
			RuleID: "CWE-476", Severity: "high", Confidence: 0.9,
			Status: "confirmed", FilePath: "src/b.c", LineNumber: 20, FunctionName: "g",
			Variable: "p",
		},
	}

	if err := WriteSarifFromFindings(sarifPath, "", findings); err != nil {
		t.Fatalf("WriteSarifFromFindings: %v", err)
	}
	data, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatal(err)
	}
	var rep sarifReport
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	byID := map[string]string{}
	for _, r := range rep.Runs[0].Tool.Driver.Rules {
		byID[r.ID] = r.Name
	}
	if byID["CWE-89"] != "sql-injection" {
		t.Errorf("rule name for CWE-89 = %q, want sql-injection", byID["CWE-89"])
	}
	if byID["CWE-476"] != "null-deref" {
		t.Errorf("rule name for CWE-476 = %q, want null-deref", byID["CWE-476"])
	}

	for _, r := range rep.Runs[0].Results {
		switch r.RuleID {
		case "CWE-89":
			if !strings.HasPrefix(r.Message.Text, "sql-injection") {
				t.Errorf("CWE-89 message text = %q, want sql-injection prefix", r.Message.Text)
			}
		case "CWE-476":
			if !strings.HasPrefix(r.Message.Text, "null-deref") {
				t.Errorf("CWE-476 message text = %q, want null-deref prefix", r.Message.Text)
			}
		}
	}
}

// sarifVerdictFindings is the shared fixture: one confirmed, one legacy
// suspected-kept, one suspected-then-dismissed, and one legacy plain suspected.
// Under the binary verdict model only the confirmed row is user-facing; the rest
// are dismissed (dropped).
func sarifVerdictFindings() []*db.Finding {
	return []*db.Finding{
		{
			RuleID: "CWE-252", Severity: "high", Confidence: 0.9,
			Status: "confirmed", ReviewStatus: "",
			FilePath: "src/a.c", LineNumber: 13, FunctionName: "f",
			Variable: "p",
			Summary:  "malloc 未判空即解引用", Reasoning: "分配后立即解引用",
			Evidence:       "分配器可能返回 NULL",
			ExceptionCheck: "无 safe wrapper", FixStrategy: "if (p == NULL) return -1;",
			Fingerprint: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		},
		{
			RuleID: "CWE-190", Severity: "medium", Confidence: 0.6,
			Status: "suspected", ReviewStatus: "suspected-kept",
			FilePath: "src/b.c", LineNumber: 35, FunctionName: "g",
			Summary: "n+1 可溢出", Reasoning: "仅 n==SIZE_MAX 时回绕",
		},
		{
			RuleID: "CWE-476", Severity: "high", Confidence: 0.5,
			Status: "suspected", ReviewStatus: "dismissed",
			FilePath: "src/c.c", LineNumber: 7, FunctionName: "h",
			Summary: "误报", Reasoning: "已有 NULL 守卫",
		},
		{
			RuleID: "CWE-476", Severity: "medium", Confidence: 0.5,
			Status: "suspected", ReviewStatus: "",
			FilePath: "src/d.c", LineNumber: 9, FunctionName: "k",
			Summary: "未 A5 复核的疑似项", Reasoning: "never reviewed",
		},
	}
}

// The candidate stage and the verdict stage must never share a file: a CI gate
// reading result.sarif must be unable to see unclassified candidates, and the
// candidate report must not present leads as errors.
func TestSarifStages_SeparateFilesAndSeverity(t *testing.T) {
	dir := t.TempDir()
	o := &ScanOutput{
		ScanDir:             dir,
		ScanID:              "sc_test",
		SarifPath:           filepath.Join(dir, SarifFile),
		CandidatesSarifPath: filepath.Join(dir, CandidatesSarifFile),
		ReportPath:          filepath.Join(dir, ReportFile),
	}
	pkgs := []*planner.PlanResult{{
		VulnerabilityType: "null-deref",
		Candidates: []planner.EvidenceItem{{
			SuspicionLevel: "confirmed",
			Target:         planner.TargetInfo{File: "/repo/src/a.c", Function: "f", Line: 13, Variable: "p"},
			Evidence:       []planner.EvidenceFragment{{Role: "source", Detail: "p may be null"}},
		}},
	}}
	if err := o.Write(pkgs, IndexSummary{}); err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(o.SarifPath); !os.IsNotExist(err) {
		t.Errorf("%s must not exist before classification (err=%v)", SarifFile, err)
	}
	data, err := os.ReadFile(o.CandidatesSarifPath)
	if err != nil {
		t.Fatalf("read %s: %v", CandidatesSarifFile, err)
	}
	var candidateReport struct {
		Runs []struct {
			Properties map[string]string `json:"properties"`
			Results    []struct {
				Level      string            `json:"level"`
				Properties map[string]string `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &candidateReport); err != nil {
		t.Fatal(err)
	}
	run := candidateReport.Runs[0]
	if run.Properties["stage"] != "candidates" {
		t.Errorf("run stage = %q, want candidates", run.Properties["stage"])
	}
	if len(run.Results) != 1 {
		t.Fatalf("results = %d, want 1", len(run.Results))
	}
	if run.Results[0].Level != "note" {
		t.Errorf("candidate level = %q, want note (an unclassified lead is not an error)", run.Results[0].Level)
	}
	// The pipeline prior stays available, but only as a labelled property.
	if run.Results[0].Properties["suspicion_level"] != "confirmed" {
		t.Errorf("suspicion_level property = %q, want confirmed", run.Results[0].Properties["suspicion_level"])
	}

	// The verdict stage writes its own file, at real severities.
	findings := []*db.Finding{{
		RuleID: "CWE-476", FilePath: "/repo/src/a.c", LineNumber: 13, FunctionName: "f",
		Status: "confirmed", Severity: "high", Confidence: 0.9, Summary: "real",
	}}
	if err := WriteSarifFromFindings(o.SarifPath, "", findings); err != nil {
		t.Fatal(err)
	}
	vdata, err := os.ReadFile(o.SarifPath)
	if err != nil {
		t.Fatal(err)
	}
	var verdictReport struct {
		Runs []struct {
			Properties map[string]string `json:"properties"`
			Results    []struct {
				Level string `json:"level"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(vdata, &verdictReport); err != nil {
		t.Fatal(err)
	}
	if verdictReport.Runs[0].Properties["stage"] != "findings" {
		t.Errorf("verdict run stage = %q, want findings", verdictReport.Runs[0].Properties["stage"])
	}
	if verdictReport.Runs[0].Results[0].Level != "error" {
		t.Errorf("confirmed verdict level = %q, want error", verdictReport.Runs[0].Results[0].Level)
	}
}

// sarifURI must turn absolute filesystem paths into file:// URIs: a bare
// absolute POSIX path is not a valid URI, so SARIF viewers that resolve `uri`
// as a relative reference report "Unable to find <file>".
func TestSarifURI(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"src/a.c", "src/a.c"},
		{"/repo/src/a.c", "file:///repo/src/a.c"},
		{"/repo/src/a b.c", "file:///repo/src/a%20b.c"},
	}
	for _, c := range cases {
		if got := sarifURI(c.in); got != c.want {
			t.Errorf("sarifURI(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// Both SARIF stages must emit a resolvable artifactLocation.uri, not a bare
// absolute path.
func TestSarifStages_EmitFileURI(t *testing.T) {
	dir := t.TempDir()
	o := &ScanOutput{
		ScanDir:             dir,
		ScanID:              "sc_test",
		SarifPath:           filepath.Join(dir, SarifFile),
		CandidatesSarifPath: filepath.Join(dir, CandidatesSarifFile),
		ReportPath:          filepath.Join(dir, ReportFile),
	}
	pkgs := []*planner.PlanResult{{
		VulnerabilityType: "null-deref",
		Candidates: []planner.EvidenceItem{{
			Target: planner.TargetInfo{File: "/repo/src/a.c", Function: "f", Line: 13, Variable: "p"},
		}},
	}}
	if err := o.Write(pkgs, IndexSummary{}); err != nil {
		t.Fatal(err)
	}

	cdata, err := os.ReadFile(o.CandidatesSarifPath)
	if err != nil {
		t.Fatal(err)
	}
	var candidateReport struct {
		Runs []struct {
			Results []struct {
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(cdata, &candidateReport); err != nil {
		t.Fatal(err)
	}
	if got := candidateReport.Runs[0].Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI; got != "file:///repo/src/a.c" {
		t.Errorf("candidates.sarif uri = %q, want file:///repo/src/a.c", got)
	}

	findings := []*db.Finding{{
		RuleID: "CWE-476", FilePath: "/repo/src/a.c", LineNumber: 13, FunctionName: "f",
		Status: "confirmed", Severity: "high", Confidence: 0.9, Summary: "real",
	}}
	if err := WriteSarifFromFindings(o.SarifPath, "", findings); err != nil {
		t.Fatal(err)
	}
	vdata, err := os.ReadFile(o.SarifPath)
	if err != nil {
		t.Fatal(err)
	}
	var verdictReport struct {
		Runs []struct {
			Results []struct {
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(vdata, &verdictReport); err != nil {
		t.Fatal(err)
	}
	if got := verdictReport.Runs[0].Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI; got != "file:///repo/src/a.c" {
		t.Errorf("result.sarif uri = %q, want file:///repo/src/a.c", got)
	}
}

// The conservative re-review tiers (needs_more_evidence / review_error) stay
// "confirmed" in result.sarif but carry a review_status marker so the user can
// observe them; false_positive is dismissed and must not reach result.sarif.
func TestWriteSarifFromFindings_ReviewStatusMarker(t *testing.T) {
	dir := t.TempDir()
	sarifPath := filepath.Join(dir, "result.sarif")

	findings := []*db.Finding{
		{ // AI agrees → confirmed, marker ai_confirmed
			RuleID: "CWE-476", Severity: "high", Confidence: 1.0,
			Status: "auto-confirmed", ReviewStatus: "ai_confirmed",
			FilePath: "src/a.c", LineNumber: 10, FunctionName: "f", Summary: "null deref",
		},
		{ // inconclusive → still confirmed, marker needs_more_evidence
			RuleID: "CWE-476", Severity: "high", Confidence: 1.0,
			Status: "auto-confirmed", ReviewStatus: "needs_more_evidence",
			FilePath: "src/b.c", LineNumber: 20, FunctionName: "g", Summary: "null deref",
		},
		{ // AI refutes → dismissed, must NOT reach result.sarif
			RuleID: "CWE-476", Severity: "high", Confidence: 1.0,
			Status: "auto-confirmed", ReviewStatus: "false_positive",
			FilePath: "src/d.c", LineNumber: 40, FunctionName: "k", Summary: "false positive",
		},
	}

	if err := WriteSarifFromFindings(sarifPath, "", findings); err != nil {
		t.Fatalf("WriteSarifFromFindings: %v", err)
	}
	data, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatalf("read result.sarif: %v", err)
	}
	var rep sarifReport
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatalf("unmarshal sarif: %v", err)
	}
	results := rep.Runs[0].Results
	if len(results) != 2 {
		t.Fatalf("expected 2 results (false_positive excluded), got %d", len(results))
	}

	byStatus := map[string]sarifResult{}
	for _, r := range results {
		rs, _ := r.Properties["review_status"].(string)
		byStatus[rs] = r
		if r.Properties["status"] != "confirmed" {
			t.Errorf("tier %q: status = %v, want confirmed", r.Properties["review_status"], r.Properties["status"])
		}
	}
	if _, ok := byStatus["ai_confirmed"]; !ok {
		t.Error("ai_confirmed marker missing from result.sarif")
	}
	if _, ok := byStatus["needs_more_evidence"]; !ok {
		t.Error("needs_more_evidence marker missing from result.sarif")
	}
	// review_error is not a persisted verdict, so it must never reach result.sarif.
	if _, ok := byStatus["review_error"]; ok {
		t.Error("review_error must not appear in result.sarif")
	}
}

// A pipeline-proved finding carries confirmation_source=auto in result.sarif.
func TestSarifConfirmationSourceAuto(t *testing.T) {
	dir := t.TempDir()
	sarifPath := filepath.Join(dir, "result.sarif")
	findings := []*db.Finding{{
		RuleID: "CWE-676", Severity: "high", Confidence: 1.0,
		Status: db.StatusAutoConfirmed, FilePath: "src/a.c", LineNumber: 9, FunctionName: "f",
		Summary: "call to banned sprintf()", Reasoning: "policy rule: unsafe_format",
	}}
	if err := WriteSarifFromFindings(sarifPath, "", findings); err != nil {
		t.Fatalf("WriteSarifFromFindings: %v", err)
	}
	data, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatal(err)
	}
	var rep sarifReport
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	results := rep.Runs[0].Results
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if got := results[0].Properties["confirmation_source"]; got != "auto" {
		t.Errorf("properties.confirmation_source = %q, want auto", got)
	}
}

// result.sarif is a machine-consumed JSON field, so a fix_strategy the AI wrote
// as Markdown (bold subsection headers) must be rendered as plain text there:
// bold markers are stripped, while backtick code spans and the identifiers /
// pointers inside them are preserved.
func TestWriteSarifFromFindings_StripsMarkdownFromFixStrategy(t *testing.T) {
	dir := t.TempDir()
	sarifPath := filepath.Join(dir, "result.sarif")

	const raw = "**Recommended Fix** — In ddos_cfg_udp_sess_rlt_sess_get_para, guard `if (cfg->ipNum >= <node dimension, 4>) return DDOS_ERR;` before the IPV4VAL/IPV6VAL/mask branches.\n" +
		"**Required Conditions** — Bound must equal the declared size of DDoSUdpSessRltCfg.node; confirm from the struct definition.\n" +
		"**Implementation Guidance** — keep sess_set_add (line 476 loop) consistent; dereference `char **argv` only after a NULL check.\n" +
		"**Validation** — re-scan confirms the site clean."

	findings := []*db.Finding{{
		RuleID: "CWE-119", Severity: "high", Confidence: 1.0,
		Status: "confirmed", FilePath: "src/a.c", LineNumber: 5, FunctionName: "f",
		Summary: "OOB", FixStrategy: raw,
	}}
	if err := WriteSarifFromFindings(sarifPath, "", findings); err != nil {
		t.Fatalf("WriteSarifFromFindings: %v", err)
	}
	data, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatal(err)
	}
	var rep sarifReport
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatal(err)
	}
	got := rep.Runs[0].Results[0].Properties["fix_strategy"].(string)
	if strings.Contains(got, "**Recommended Fix**") || strings.Contains(got, "**Validation**") {
		t.Errorf("fix_strategy still carries bold subsection headers: %q", got)
	}
	if !strings.Contains(got, "Recommended Fix —") {
		t.Errorf("fix_strategy lost its header text: %q", got)
	}
	if !strings.Contains(got, "sess_set_add") {
		t.Errorf("fix_strategy corrupted an underscore identifier: %q", got)
	}
	if !strings.Contains(got, "`char **argv`") {
		t.Errorf("fix_strategy corrupted a backtick code span with a double pointer: %q", got)
	}
}

func TestStripMarkdownEmphasis(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"**Recommended Fix** — guard the dereference.", "Recommended Fix — guard the dereference."},
		{"__Required Conditions__ — capacity obtainable.", "Required Conditions — capacity obtainable."},
		{"guard `if (*p == NULL) return;` before use.", "guard `if (*p == NULL) return;` before use."},
		{"dereference `char **argv` only after a NULL check.", "dereference `char **argv` only after a NULL check."},
		{"keep sess_set_add consistent.", "keep sess_set_add consistent."},
		{"check *p for NULL.", "check *p for NULL."},
		{"no emphasis here.", "no emphasis here."},
		{"", ""},
	}
	for _, c := range cases {
		if got := stripMarkdownEmphasis(c.in); got != c.want {
			t.Errorf("stripMarkdownEmphasis(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
