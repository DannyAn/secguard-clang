package report

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/DannyAn/secguard-clang/internal/db"
	"github.com/DannyAn/secguard-clang/internal/planner"
	"github.com/DannyAn/secguard-clang/internal/symbols"
)

func candidatePackages() []*planner.PlanResult {
	return []*planner.PlanResult{{
		VulnerabilityType: "null-deref",
		Candidates: []planner.EvidenceItem{{
			SuspicionLevel: "confirmed",
			Target: planner.TargetInfo{
				File: "/repo/src/a.c", Function: "f", Line: 13, Variable: "p",
			},
			Evidence: []planner.EvidenceFragment{
				{Role: "source", Detail: "p assigned a possibly-null value"},
			},
		}},
	}}
}

// The candidate stage must not look like a verdict: a file that says
// "Suspicion Level: confirmed" next to "Status: pending" made reviewers read a
// pipeline prior as an AI conclusion.
func TestWriteCandidates_NoVerdictLanguage(t *testing.T) {
	dir := t.TempDir()
	o := &ScanOutput{ScanDir: dir, ScanID: "sc_test"}
	if err := o.writeCandidates(candidatePackages()); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(dir, CandidatesDir, "null-deref", "001_src_a_c_13.md")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("candidate evidence should live under %s/: %v", CandidatesDir, err)
	}
	content := string(data)

	if strings.Contains(content, "**Status:**") {
		t.Errorf("candidate file must not carry a Status line (it has no verdict):\n%s", content)
	}
	if strings.Contains(content, "_pending_") {
		t.Errorf("candidate file must not claim a pending verdict:\n%s", content)
	}
	if !strings.Contains(content, "pipeline prior, not a verdict") {
		t.Errorf("suspicion level must be labelled as a pipeline prior:\n%s", content)
	}
	if !strings.Contains(content, "- **AI Verdict:** _unclassified_") {
		t.Errorf("candidate file should state that no AI verdict exists yet:\n%s", content)
	}
	if _, err := os.Stat(filepath.Join(dir, FindingsDir)); !os.IsNotExist(err) {
		t.Errorf("%s/ must stay empty until the AI classifies (err=%v)", FindingsDir, err)
	}
}

func TestWriteReport_DocumentsBothDirs(t *testing.T) {
	dir := t.TempDir()
	o := &ScanOutput{
		ScanDir:    dir,
		ScanID:     "sc_test",
		ReportPath: filepath.Join(dir, ReportFile),
		SarifPath:  filepath.Join(dir, SarifFile),
	}
	if err := o.writeReport(candidatePackages(), IndexSummary{}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(o.ReportPath)
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	for _, want := range []string{CandidatesDir + "/<vuln-type>/", FindingsDir + "/<vuln-type>/", "Dismissed"} {
		if !strings.Contains(content, want) {
			t.Errorf("report.md should explain %q:\n%s", want, content)
		}
	}
}

func verdictFindings() []*db.Finding {
	return []*db.Finding{
		{
			RuleID: "CWE-787", Severity: "high", Confidence: 0.9,
			Status: "confirmed", ReviewStatus: "",
			FilePath: "src/overflow.c", LineNumber: 42, FunctionName: "vuln_write",
			Summary: "栈缓冲区溢出", Reasoning: "memcpy 长度超过缓冲区容量",
		},
		{
			RuleID: "CWE-787", Severity: "medium", Confidence: 0.6,
			Status: "suspected", ReviewStatus: "suspected-kept",
			FilePath: "src/maybe.c", LineNumber: 17, FunctionName: "risky_copy",
			Summary: "可能溢出", Reasoning: "长度依赖外部输入",
		},
		{
			RuleID: "CWE-787", Severity: "low", Confidence: 0.3,
			Status: "suspected", ReviewStatus: "dismissed",
			FilePath: "src/false.c", LineNumber: 8, FunctionName: "safe_check",
			Summary: "误报", Reasoning: "已有边界检查",
		},
		{
			RuleID: "CWE-416", Severity: "high", Confidence: 0.85,
			Status: "confirmed", ReviewStatus: "",
			FilePath: "src/uaf.c", LineNumber: 99, FunctionName: "dangling",
			Summary: "释放后使用", Reasoning: "free 后仍访问指针",
		},
	}
}

// WriteReportFromFindings must show only CONFIRMED findings and must never
// include dismissed or suspected entries — mirroring result.sarif and the
// findings/ directory (suspected live in suspected.sarif).
func TestWriteReportFromFindings_ExcludesDismissed(t *testing.T) {
	dir := t.TempDir()
	reportPath := filepath.Join(dir, ReportFile)

	if err := WriteReportFromFindings(reportPath, "", verdictFindings(), ScanOverview{}); err != nil {
		t.Fatalf("WriteReportFromFindings: %v", err)
	}

	data, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)

	if strings.Contains(content, "safe_check") {
		t.Errorf("dismissed finding must not appear in report.md:\n%s", content)
	}
	if strings.Contains(content, "误报") {
		t.Errorf("dismissed finding summary must not appear in report.md:\n%s", content)
	}
}

func TestWriteReportFromFindings_ShowsActionable(t *testing.T) {
	dir := t.TempDir()
	reportPath := filepath.Join(dir, ReportFile)

	if err := WriteReportFromFindings(reportPath, "", verdictFindings(), ScanOverview{}); err != nil {
		t.Fatalf("WriteReportFromFindings: %v", err)
	}

	content := string(mustReadFile(t, reportPath))

	for _, want := range []string{"vuln_write", "dangling"} {
		if !strings.Contains(content, want) {
			t.Errorf("confirmed finding %q should appear in report.md:\n%s", want, content)
		}
	}
	if strings.Contains(content, "risky_copy") {
		t.Errorf("suspected finding must NOT appear in report.md (not a confirmed defect):\n%s", content)
	}
	if !strings.Contains(content, "AI-classified confirmed findings") {
		t.Errorf("report should declare it shows AI-classified confirmed findings:\n%s", content)
	}
	if !strings.Contains(content, "| Confirmed findings | 2 |") {
		t.Errorf("summary should count 2 confirmed:\n%s", content)
	}
	if strings.Contains(content, "Suspected findings") {
		t.Errorf("summary must not render a Suspected findings row (binary verdict):\n%s", content)
	}
	if strings.Contains(content, "| Dismissed |") {
		t.Errorf("summary must not render a Dismissed row (dismissed not persisted):\n%s", content)
	}
}

// A suspected finding (plain or suspected-kept) is not a confirmed defect: it
// must NOT appear in the user-facing report.md.
func TestWriteReportFromFindings_IncludesPlainSuspected(t *testing.T) {
	dir := t.TempDir()
	reportPath := filepath.Join(dir, ReportFile)

	findings := []*db.Finding{
		{
			RuleID: "CWE-787", Severity: "medium", Confidence: 0.6,
			Status: "suspected", ReviewStatus: "",
			FilePath: "src/maybe.c", LineNumber: 17, FunctionName: "risky_copy",
			Summary: "可能溢出", Reasoning: "长度依赖外部输入",
		},
		{
			RuleID: "CWE-787", Severity: "medium", Confidence: 0.6,
			Status: "suspected", ReviewStatus: "suspected-kept",
			FilePath: "src/kept.c", LineNumber: 20, FunctionName: "kept_risky",
			Summary: "A5 保留的疑似", Reasoning: "外部输入无界",
		},
	}

	if err := WriteReportFromFindings(reportPath, "", findings, ScanOverview{}); err != nil {
		t.Fatalf("WriteReportFromFindings: %v", err)
	}

	content := string(mustReadFile(t, reportPath))

	if strings.Contains(content, "risky_copy") || strings.Contains(content, "kept_risky") {
		t.Errorf("suspected findings must NOT appear in report.md (not confirmed defects):\n%s", content)
	}
	if strings.Contains(content, "Suspected findings") {
		t.Errorf("summary must not render a Suspected findings row (binary verdict):\n%s", content)
	}
}

func TestWriteReportFromFindings_GroupsByVulnType(t *testing.T) {
	dir := t.TempDir()
	reportPath := filepath.Join(dir, ReportFile)

	if err := WriteReportFromFindings(reportPath, "", verdictFindings(), ScanOverview{}); err != nil {
		t.Fatalf("WriteReportFromFindings: %v", err)
	}

	content := string(mustReadFile(t, reportPath))

	if !strings.Contains(content, "## buffer-overflow") {
		t.Errorf("should have a buffer-overflow section:\n%s", content)
	}
	if !strings.Contains(content, "## use-after-free") {
		t.Errorf("should have a use-after-free section:\n%s", content)
	}
}

func TestWriteReportFromFindings_EmptyFindings(t *testing.T) {
	dir := t.TempDir()
	reportPath := filepath.Join(dir, ReportFile)

	if err := WriteReportFromFindings(reportPath, "", nil, ScanOverview{}); err != nil {
		t.Fatalf("WriteReportFromFindings with nil findings: %v", err)
	}

	content := string(mustReadFile(t, reportPath))
	if !strings.Contains(content, "| Confirmed findings | 0 |") {
		t.Errorf("empty findings should produce zero counts:\n%s", content)
	}
}

func TestWriteReportFromFindings_OutputFiles(t *testing.T) {
	dir := t.TempDir()
	reportPath := filepath.Join(dir, ReportFile)

	// 0 confirmed: candidates.sarif is referenced, and findings/ is noted empty
	// rather than pointing at a directory that does not exist.
	if err := WriteReportFromFindings(reportPath, "", nil, ScanOverview{}); err != nil {
		t.Fatalf("WriteReportFromFindings with nil findings: %v", err)
	}
	content := string(mustReadFile(t, reportPath))
	if !strings.Contains(content, CandidatesSarifFile) {
		t.Errorf("Output Files must reference %s:\n%s", CandidatesSarifFile, content)
	}
	if !strings.Contains(content, "none — 0 confirmed") {
		t.Errorf("0-confirmed report must note findings/ is empty:\n%s", content)
	}
	if strings.Contains(content, FindingsDir+"/<vuln-type>/") {
		t.Errorf("0-confirmed report must not list a findings/ path:\n%s", content)
	}

	// With confirmed findings, the findings/ path is listed again.
	if err := WriteReportFromFindings(reportPath, "", verdictFindings(), ScanOverview{}); err != nil {
		t.Fatalf("WriteReportFromFindings with findings: %v", err)
	}
	content = string(mustReadFile(t, reportPath))
	if !strings.Contains(content, FindingsDir+"/<vuln-type>/") {
		t.Errorf("confirmed report must list findings/:\n%s", content)
	}
}

func TestWriteReportFromFindings_RespectsReviewStatus(t *testing.T) {
	dir := t.TempDir()
	reportPath := filepath.Join(dir, ReportFile)

	findings := []*db.Finding{
		{
			RuleID: "CWE-476", Severity: "high", Confidence: 0.8,
			Status: "confirmed", ReviewStatus: "dismissed",
			FilePath: "src/a.c", LineNumber: 5, FunctionName: "f",
			Summary: "A5 降级为误报",
		},
	}

	if err := WriteReportFromFindings(reportPath, "", findings, ScanOverview{}); err != nil {
		t.Fatalf("WriteReportFromFindings: %v", err)
	}

	content := string(mustReadFile(t, reportPath))
	if strings.Contains(content, "| Confirmed findings | 1 |") {
		t.Errorf("A5 review_status=dismissed must override first-pass confirmed:\n%s", content)
	}
	if strings.Contains(content, "| Dismissed |") {
		t.Errorf("summary must not render a Dismissed row (dismissed not persisted):\n%s", content)
	}
}

// The per-type _index.md must name the EXACT candidate evidence filename in its
// Evidence column, so a subagent can open a suspected/possible candidate's
// Code Context without guessing the <NNN>_<short-file>_<line>.md name.
func TestWriteTypeIndex_IncludesEvidenceFilename(t *testing.T) {
	dir := t.TempDir()
	o := &ScanOutput{ScanDir: dir, ScanID: "sc_test", RootDir: "/repo"}
	if err := o.writeCandidates(candidatePackages()); err != nil {
		t.Fatal(err)
	}

	idxPath := filepath.Join(dir, CandidatesDir, "null-deref", TypeIndexFile)
	content := string(mustReadFile(t, idxPath))

	for _, want := range []string{"| Evidence |", "001_src_a_c_13.md"} {
		if !strings.Contains(content, want) {
			t.Errorf("_index.md missing %q:\n%s", want, content)
		}
	}
	// The candidate file named by Evidence must actually exist on disk.
	if _, err := os.Stat(filepath.Join(dir, CandidatesDir, "null-deref", "001_src_a_c_13.md")); err != nil {
		t.Errorf("evidence file named by _index.md does not exist: %v", err)
	}
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// integer-overflow evidence files must carry the function signature (operand
// types) so the classifier can read them without a source READ, while keeping the
// same ±N Code Context window as every other type.
func TestWriteCandidates_IntegerOverflowSignature(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "buf.c")
	body := "uint32_t grow(uint32_t n);\n" +
		"uint32_t f(uint32_t buf_len, uint32_t x) {\n" +
		"    uint32_t length = 0;\n" +
		"    length += grow(1);\n" +
		"    use(buf_len - length);\n" +
		"    return length;\n" +
		"}\n"
	if err := os.WriteFile(src, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}

	o := &ScanOutput{ScanDir: dir, ScanID: "sc_test", RootDir: dir}
	pkgs := []*planner.PlanResult{{
		VulnerabilityType: "integer-overflow",
		Candidates: []planner.EvidenceItem{{
			SuspicionLevel: "suspected",
			Category:       "unsigned_sub_underflow",
			Hint:           "guard@none cat@unsigned_sub_underflow",
			Signature:      "f(uint32_t buf_len, uint32_t x)",
			Target: planner.TargetInfo{
				File: "buf.c", Function: "f", Line: 5, Variable: "buf_len - length",
			},
			Evidence: []planner.EvidenceFragment{
				{Role: "sink", Detail: "unsigned subtraction can underflow"},
			},
		}},
	}}
	if err := o.writeCandidates(pkgs); err != nil {
		t.Fatal(err)
	}

	content := string(mustReadFile(t, filepath.Join(dir, CandidatesDir, "integer-overflow", "001_buf_c_5.md")))
	if !strings.Contains(content, "- **Signature:** `f(uint32_t buf_len, uint32_t x)`") {
		t.Errorf("integer-overflow evidence should embed the function signature:\n%s", content)
	}
}

// E-01 regression: integer-overflow candidates embed the WHOLE function span
// (signature → candidate) in Code Context — the promise command-instructions.md
// makes to the classifier — instead of the local window. A candidate whose
// span is unknown (0) keeps the local window, so every other producer is unchanged.
func TestWriteCandidates_IntegerOverflowFunctionSpan(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "span.c")
	var lines []string
	lines = append(lines, "#include <stdlib.h>", "")
	lines = append(lines, "static unsigned int process(unsigned int r) { return r; }", "")
	funcStart := len(lines) + 1
	lines = append(lines, "int f(unsigned int total, unsigned int consumed) {")
	for i := 0; i < 14; i++ {
		lines = append(lines, fmt.Sprintf("    acc%d = %d;", i, i))
	}
	candLine := len(lines) + 1
	lines = append(lines, "    process(total - consumed);")
	lines = append(lines, "    return 0;", "}")
	funcEnd := len(lines)
	body := strings.Join(lines, "\n") + "\n"
	if err := os.WriteFile(src, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}

	o := &ScanOutput{ScanDir: dir, ScanID: "sc_test", RootDir: dir}
	spanPkg := &planner.PlanResult{
		VulnerabilityType: "integer-overflow",
		Candidates: []planner.EvidenceItem{{
			SuspicionLevel:    "suspected",
			Category:          "unsigned_sub_underflow",
			FunctionStartLine: funcStart,
			FunctionEndLine:   funcEnd,
			Target:            planner.TargetInfo{File: "span.c", Function: "f", Line: candLine},
		}},
	}
	if err := o.writeCandidates([]*planner.PlanResult{spanPkg}); err != nil {
		t.Fatal(err)
	}

	content := string(mustReadFile(t, filepath.Join(dir, CandidatesDir, "integer-overflow", "001_span_c_"+strconv.Itoa(candLine)+".md")))
	if !strings.Contains(content, fmt.Sprintf("`%s:%d-%d`", src, funcStart, funcEnd)) {
		t.Errorf("integer-overflow Code Context should embed the whole function span [%d,%d]:\n%s", funcStart, funcEnd, content)
	}
	if !strings.Contains(content, fmt.Sprintf("%d | int f(unsigned int total, unsigned int consumed) {", funcStart)) {
		t.Errorf("integer-overflow Code Context should include the signature line %d:\n%s", funcStart, content)
	}
	if !strings.Contains(content, fmt.Sprintf("> %d |     process(total - consumed);", candLine)) {
		t.Errorf("integer-overflow Code Context should mark the candidate line %d:\n%s", candLine, content)
	}
}

// E-01 regression, fallback half: a candidate whose line falls outside its
// recorded span (stale index) or whose span exceeds maxContextLines with the
// candidate beyond the truncated window keeps the local window, so the
// reported statement is always visible.
func TestWriteCandidates_IntegerOverflowSpanFallback(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "fallback.c")
	var lines []string
	lines = append(lines, "#include <stdlib.h>", "")
	lines = append(lines, "int g(unsigned int a, unsigned int b) {")
	candLine := len(lines) + 1
	lines = append(lines, "    process(a - b);")
	lines = append(lines, "    return 0;", "}")
	totalLines := len(lines)
	body := strings.Join(lines, "\n") + "\n"
	if err := os.WriteFile(src, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}

	// A >maxContextLines function span whose candidate sits at line 204: the
	// span truncates to [1,200] from the signature, so the candidate falls
	// outside and must fall back to the local window.
	srcLong := filepath.Join(dir, "overlong.c")
	var longLines []string
	longLines = append(longLines, "#include <stdlib.h>")
	for i := 0; i < 202; i++ {
		longLines = append(longLines, "    int pad;")
	}
	longCand := len(longLines) + 1
	longLines = append(longLines, "    process(a - b);")
	longLines = append(longLines, "    return 0;", "}")
	longTotal := len(longLines)
	if err := os.WriteFile(srcLong, []byte(strings.Join(longLines, "\n")+"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	o := &ScanOutput{ScanDir: dir, ScanID: "sc_test", RootDir: dir}
	mk := func(file string, line, spanStart, spanEnd int) planner.EvidenceItem {
		return planner.EvidenceItem{
			SuspicionLevel:    "suspected",
			Category:          "unsigned_sub_underflow",
			FunctionStartLine: spanStart,
			FunctionEndLine:   spanEnd,
			Target:            planner.TargetInfo{File: file, Function: "g", Line: line},
		}
	}
	// stale span: candidate line is outside [start,end] entirely
	stale := mk("fallback.c", candLine, candLine+50, candLine+60)
	// over-long span: candidate beyond the truncated [1,200] window
	overlong := mk("overlong.c", longCand, 1, 300)
	pkgs := []*planner.PlanResult{{
		VulnerabilityType: "integer-overflow",
		Candidates:        []planner.EvidenceItem{stale, overlong},
	}}
	if err := o.writeCandidates(pkgs); err != nil {
		t.Fatal(err)
	}

	checkWindow := func(name string, file string, line, total int) {
		t.Helper()
		content := string(mustReadFile(t, filepath.Join(dir, CandidatesDir, "integer-overflow", name)))
		wantStart, wantEnd := line-CandidateContextLines, line+CandidateContextLines
		if wantStart < 1 {
			wantStart = 1
		}
		if wantEnd > total {
			wantEnd = total
		}
		if !strings.Contains(content, fmt.Sprintf("`%s:%d-%d`", file, wantStart, wantEnd)) {
			t.Errorf("%s with unusable span should fall back to the local window [%d,%d]:\n%s", name, wantStart, wantEnd, content)
		}
	}
	checkWindow(fmt.Sprintf("001_fallback_c_%d.md", candLine), src, candLine, totalLines)
	checkWindow(fmt.Sprintf("002_overlong_c_%d.md", longCand), srcLong, longCand, longTotal)
}

// L2 (issue #330): a candidate whose enclosing function body is SMALL enough to
// embed whole renders the full function (signature → candidate) instead of the
// local window, and the header names the extraction reason ("enclosing
// function") so the choice is traceable. A function larger than
// maxFunctionContextLines falls back to the local window — it is never silently
// truncated and relabeled as a complete function.
func TestWriteCandidates_FullFunctionContextL2(t *testing.T) {
	dir := t.TempDir()

	// Small function (well under maxFunctionContextLines): full body shown.
	small := filepath.Join(dir, "small.c")
	smallBody := "int f(char *p) {\n    int n = 0;\n    p = get_ptr();\n    return p->x + n;\n}\n"
	if err := os.WriteFile(small, []byte(smallBody), 0644); err != nil {
		t.Fatal(err)
	}

	// Large function (> maxFunctionContextLines): local window only.
	large := filepath.Join(dir, "large.c")
	var lb strings.Builder
	lb.WriteString("int g(char *p) {\n")
	for i := 0; i < 70; i++ {
		lb.WriteString("    pad();\n")
	}
	candLine := 72
	lb.WriteString("    return p->x;\n}\n")
	if err := os.WriteFile(large, []byte(lb.String()), 0644); err != nil {
		t.Fatal(err)
	}

	o := &ScanOutput{ScanDir: dir, ScanID: "sc_test", RootDir: dir}
	pkgs := []*planner.PlanResult{{
		VulnerabilityType: "null-deref",
		Candidates: []planner.EvidenceItem{
			{
				SuspicionLevel:    "suspected",
				NullOriginTier:    "malloc-fail",
				FunctionStartLine: 1,
				FunctionEndLine:   5,
				Target:            planner.TargetInfo{File: "small.c", Function: "f", Line: 4, Variable: "p"},
			},
			{
				SuspicionLevel:    "suspected",
				NullOriginTier:    "malloc-fail",
				FunctionStartLine: 1,
				FunctionEndLine:   72,
				Target:            planner.TargetInfo{File: "large.c", Function: "g", Line: candLine, Variable: "p"},
			},
		},
	}}
	if err := o.writeCandidates(pkgs); err != nil {
		t.Fatal(err)
	}

	full := string(mustReadFile(t, filepath.Join(dir, CandidatesDir, "null-deref", "001_small_c_4.md")))
	if !strings.Contains(full, fmt.Sprintf("`%s:1-5`", small)) {
		t.Errorf("small function should embed the full span [1,5]:\n%s", full)
	}
	if !strings.Contains(full, "enclosing function") {
		t.Errorf("full-function Code Context header must name the extraction reason:\n%s", full)
	}
	if !strings.Contains(full, "1 | int f(char *p) {") {
		t.Errorf("full-function Code Context should include the signature line:\n%s", full)
	}

	local := string(mustReadFile(t, filepath.Join(dir, CandidatesDir, "null-deref", "002_large_c_"+strconv.Itoa(candLine)+".md")))
	wantLo := candLine - CandidateContextLines
	if wantLo < 1 {
		wantLo = 1
	}
	wantHi := candLine + CandidateContextLines
	if wantHi > 73 {
		wantHi = 73
	}
	if !strings.Contains(local, fmt.Sprintf("`%s:%d-%d`", large, wantLo, wantHi)) {
		t.Errorf("large function should fall back to the local window [%d,%d], not a truncated function:\n%s", wantLo, wantHi, local)
	}
	if strings.Contains(local, "1 | int g(char *p) {") {
		t.Errorf("large function must NOT embed its signature (not a complete function):\n%s", local)
	}
}

// E-03 regression: the Failure Contract section of a contract@unknown
// unchecked-return candidate file must carry the callee's definition location
// (the callee is typically defined in another file) or the explicit
// "none in scan" for external callees, so the classifier never burns source
// READs locating a body the index already knows about.
func TestWriteCandidates_UncheckedReturnCalleeDefinition(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "call.c")
	body := "int handle(void) {\n    obj_pool_new(1);\n    return 0;\n}\n\nint handle_ext(void) {\n    ext_buf_dup(s);\n    return 0;\n}\n"
	if err := os.WriteFile(src, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}
	// The callee body lives in ANOTHER file: the candidate must embed it so the
	// contract@unknown proof ("does it return a failure sentinel?") is an
	// in-file judgment, not a source READ.
	pool := filepath.Join(dir, "pool.c")
	poolBody := "/* pad */\n\nObj *obj_pool_new(int n) {\n    if (n <= 0) return NULL;\n    Obj *o = calloc(1, sizeof(*o));\n    if (!o) return NULL;\n    return o;\n}\n"
	if err := os.WriteFile(pool, []byte(poolBody), 0644); err != nil {
		t.Fatal(err)
	}

	o := &ScanOutput{ScanDir: dir, ScanID: "sc_test", RootDir: dir}
	pkgs := []*planner.PlanResult{{
		VulnerabilityType: "unchecked-return",
		Candidates: []planner.EvidenceItem{
			{
				SuspicionLevel:     "suspected",
				Category:           "unchecked_return",
				Contract:           "unknown",
				CalleeDefFile:      "pool.c",
				CalleeDefLine:      3,
				CalleeDefEndLine:   8,
				CalleeDefSignature: "Obj *obj_pool_new(int n)",
				Target:             planner.TargetInfo{File: "call.c", Function: "handle", Line: 2},
			},
			{
				SuspicionLevel: "suspected",
				Category:       "unchecked_return",
				Contract:       "unknown",
				Target:         planner.TargetInfo{File: "call.c", Function: "handle_ext", Line: 6},
			},
		},
	}}
	if err := o.writeCandidates(pkgs); err != nil {
		t.Fatal(err)
	}

	def := string(mustReadFile(t, filepath.Join(dir, CandidatesDir, "unchecked-return", "001_call_c_2.md")))
	if !strings.Contains(def, "- **Callee definition:** `pool.c:3` (`Obj *obj_pool_new(int n)`)") {
		t.Errorf("in-scan callee must render the definition location:\n%s", def)
	}
	if !strings.Contains(def, "## Callee Definition") || !strings.Contains(def, "if (n <= 0) return NULL;") {
		t.Errorf("in-scan callee body must be embedded:\n%s", def)
	}
	if strings.Contains(def, "read the definition") {
		t.Errorf("evidence must not send the classifier on a source READ once the body is embedded:\n%s", def)
	}
	ext := string(mustReadFile(t, filepath.Join(dir, CandidatesDir, "unchecked-return", "002_call_c_6.md")))
	if !strings.Contains(ext, "none in scan") {
		t.Errorf("external callee must render the explicit no-definition note:\n%s", ext)
	}
	if strings.Contains(ext, "## Callee Definition") {
		t.Errorf("an external callee has no body and must not get a Callee Definition section:\n%s", ext)
	}
}

// P1-5: the callee-body embedding is driven by CalleeDefFile, not a hardcoded
// type list — a type WITHOUT a dedicated intro (here data-representation, whose
// comparator body decides the verdict) still embeds the in-scan callee body as a
// related Code Context path segment.
func TestWriteCandidates_GenericCalleeDefinition(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "use.c")
	if err := os.WriteFile(src, []byte("int use(void) { return cmp_fn(1); }\n"), 0644); err != nil {
		t.Fatal(err)
	}
	cmp := filepath.Join(dir, "cmp.c")
	cmpBody := "/* pad */\nint cmp_fn(int a) {\n    return a > 0;\n}\n"
	if err := os.WriteFile(cmp, []byte(cmpBody), 0644); err != nil {
		t.Fatal(err)
	}

	o := &ScanOutput{ScanDir: dir, ScanID: "sc_test", RootDir: dir}
	pkgs := []*planner.PlanResult{{
		VulnerabilityType: "data-representation",
		Candidates: []planner.EvidenceItem{{
			SuspicionLevel:   "suspected",
			Category:         "data_representation_mismatch",
			CalleeDefFile:    "cmp.c",
			CalleeDefLine:    2,
			CalleeDefEndLine: 4,
			Target:           planner.TargetInfo{File: "use.c", Function: "use", Line: 1},
		}},
	}}
	if err := o.writeCandidates(pkgs); err != nil {
		t.Fatal(err)
	}

	def := string(mustReadFile(t, filepath.Join(dir, CandidatesDir, "data-representation", "001_use_c_1.md")))
	if !strings.Contains(def, "## Callee Definition") || !strings.Contains(def, "int cmp_fn(int a)") {
		t.Errorf("a non-hardcoded type with an in-scan callee must embed its body:\n%s", def)
	}
}

// NC-06: when the source→sink span exceeds maxContextLines the window falls
// back to local — but the decisive source line then sits OUTSIDE the shown
// window with no visible note. The classifier must be told the window was
// truncated and which line to read directly.
func TestWriteCandidates_SourceSinkSpanTruncationNote(t *testing.T) {
	dir := t.TempDir()
	// Build a 250-line function: malloc at line 5, deref at line 250.
	var sb strings.Builder
	sb.WriteString("#include <stdlib.h>\ntypedef struct { int x; } T;\n\nT *f(void) {\n    T *p = malloc(sizeof(T));\n")
	for i := 6; i < 250; i++ {
		sb.WriteString("    (void)0;\n")
	}
	sb.WriteString("    p->x = 1;\n    return p;\n}\n")
	src := filepath.Join(dir, "big.c")
	if err := os.WriteFile(src, []byte(sb.String()), 0644); err != nil {
		t.Fatal(err)
	}

	o := &ScanOutput{ScanDir: dir, ScanID: "sc_test", RootDir: dir}
	pkgs := []*planner.PlanResult{{
		VulnerabilityType: "null-deref",
		Candidates: []planner.EvidenceItem{{
			SuspicionLevel: "suspected",
			NullOriginTier: "malloc-fail",
			SourceLines:    []int{5},
			Target:         planner.TargetInfo{File: "big.c", Function: "f", Line: 250, Variable: "p"},
		}},
	}}
	if err := o.writeCandidates(pkgs); err != nil {
		t.Fatal(err)
	}
	def := string(mustReadFile(t, filepath.Join(dir, CandidatesDir, "null-deref", "001_big_c_250.md")))
	if !strings.Contains(def, "outside the window") && !strings.Contains(def, "targeted read") {
		t.Errorf("span-truncated candidate must note the window truncation and name the source line to read directly:\n%s", def)
	}
}

// NC-05: one candidate can cover SEVERAL dereference lines of the same
// variable (the variable-level converge). The fix suggestion must tell the
// developer to guard every sink, not just the reported line.
func TestFixSuggestion_NullDerefMultiSink(t *testing.T) {
	s := FixSuggestion("null-deref", "CWE-476", planner.EvidenceItem{
		Target:     planner.TargetInfo{Function: "traverse", Variable: "p", Line: 12},
		DerefLines: []int{12, 13},
	})
	if !strings.Contains(s, "12") || !strings.Contains(s, "13") {
		t.Errorf("multi-sink fix suggestion must name every dereference line (12 and 13), got:\n%s", s)
	}
	if !strings.Contains(s, "every") && !strings.Contains(s, "all") {
		t.Errorf("multi-sink fix suggestion must state the fix covers every sink, got:\n%s", s)
	}
}

// NC-05 sibling: a single-sink candidate keeps the plain suggestion (no
// phantom "other lines" note).
func TestFixSuggestion_NullDerefSingleSink(t *testing.T) {
	s := FixSuggestion("null-deref", "CWE-476", planner.EvidenceItem{
		Target:     planner.TargetInfo{Function: "f", Variable: "p", Line: 12},
		DerefLines: []int{12},
	})
	if strings.Contains(s, "other dereference line") || strings.Contains(s, "every sink") {
		t.Errorf("single-sink fix suggestion must not mention other lines, got:\n%s", s)
	}
}

// NC-02: an assumed-return VARIABLE-path candidate (`p = f(); p->field`, where
// f is a fail-open in-scan callee) carries callee@file:line in its Hint and a
// Verdict Fact promising "its body is embedded under ## Callee Definition".
// The markdown writer must keep that promise for the assumed-return tier too —
// previously only IsCallResultDeref and malloc-fail candidates embedded the
// body, so the AI opened the candidate file, read the promise, and found no
// such section.
func TestWriteCandidates_NullDerefAssumedReturnCalleeDefinition(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "use.c")
	if err := os.WriteFile(src, []byte("int use(void) {\n    T *p = get_obj();\n    return p->x;\n}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	callee := filepath.Join(dir, "obj.c")
	calleeBody := "/* pad */\nT *get_obj(void) {\n    return g_holder.field;\n}\n"
	if err := os.WriteFile(callee, []byte(calleeBody), 0644); err != nil {
		t.Fatal(err)
	}

	o := &ScanOutput{ScanDir: dir, ScanID: "sc_test", RootDir: dir}
	pkgs := []*planner.PlanResult{{
		VulnerabilityType: "null-deref",
		Candidates: []planner.EvidenceItem{
			{
				SuspicionLevel: "suspected",
				NullOriginTier: "assumed-return",

				CalleeDefFile:      "obj.c",
				CalleeDefLine:      2,
				CalleeDefEndLine:   4,
				CalleeDefSignature: "T *get_obj(void)",
				Target:             planner.TargetInfo{File: "use.c", Function: "use", Line: 3, Variable: "p"},
			},
		},
	}}
	if err := o.writeCandidates(pkgs); err != nil {
		t.Fatal(err)
	}

	def := string(mustReadFile(t, filepath.Join(dir, CandidatesDir, "null-deref", "001_use_c_3.md")))
	if !strings.Contains(def, "## Callee Definition") || !strings.Contains(def, "return g_holder.field;") {
		t.Errorf("assumed-return variable-path candidate must embed the callee body (Hint/VerdictFact/SKILL all promise it):\n%s", def)
	}
}

// A callee whose body cannot be read at report time (file moved/deleted since
// the scan) must degrade to an explicit "body unavailable" note, never a silent
// omission that leaves the classifier thinking the contract is settled.
func TestWriteCandidates_CalleeDefinitionUnreadable(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "call.c")
	if err := os.WriteFile(src, []byte("int handle(void) {\n    pool_new(1);\n    return 0;\n}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	o := &ScanOutput{ScanDir: dir, ScanID: "sc_test", RootDir: dir}
	pkgs := []*planner.PlanResult{{
		VulnerabilityType: "unchecked-return",
		Candidates: []planner.EvidenceItem{{
			SuspicionLevel: "suspected",
			Category:       "unchecked_return",
			Contract:       "unknown",
			CalleeDefFile:  "gone.c",
			CalleeDefLine:  7,
			Target:         planner.TargetInfo{File: "call.c", Function: "handle", Line: 2},
		}},
	}}
	if err := o.writeCandidates(pkgs); err != nil {
		t.Fatal(err)
	}
	out := string(mustReadFile(t, filepath.Join(dir, CandidatesDir, "unchecked-return", "001_call_c_2.md")))
	if !strings.Contains(out, "Body unavailable at report time") || !strings.Contains(out, "`gone.c:7`") {
		t.Errorf("unreadable callee body must be explicit, not silent:\n%s", out)
	}
}

// FixSuggestion must branch integer-overflow by category: the dominant
// unsigned_sub_underflow pattern is a subtraction guard, not a malloc product.
func TestFixSuggestion_IntegerOverflowPerCategory(t *testing.T) {
	underflow := FixSuggestion("integer-overflow", "CWE-190", planner.EvidenceItem{
		Category: "unsigned_sub_underflow",
		Target:   planner.TargetInfo{Variable: "buf_len - length", Function: "f"},
	})
	if strings.Contains(underflow, "SIZE_MAX / elem_size") || strings.Contains(underflow, "malloc(total)") {
		t.Errorf("unsigned_sub_underflow fix suggestion must not be the malloc template:\n%s", underflow)
	}
	if !strings.Contains(underflow, "consumed > total") {
		t.Errorf("unsigned_sub_underflow fix suggestion should show the subtraction guard:\n%s", underflow)
	}

	sizeCalc := FixSuggestion("integer-overflow", "CWE-190", planner.EvidenceItem{
		Category: "size_calc_overflow",
		Target:   planner.TargetInfo{Variable: "count * elem_size", Function: "g"},
	})
	if !strings.Contains(sizeCalc, "SIZE_MAX / elem_size") {
		t.Errorf("size_calc_overflow fix suggestion should show the multiply check:\n%s", sizeCalc)
	}
}

// E-05 regression: a taint candidate whose source is more than local lines from
// the sink gets the origin statement rendered in its own section — the Code
// Context window cannot contain it, so this section is the only in-file view
// of the taint origin the classifier needs.
func TestWriteCandidates_TaintSourceSection(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "taint.c")
	body := "int distant(void) {\n    char *env = getenv(\"USER\");\n    char *p = env;\n    FILE *f = fopen(p, \"r\");\n    return f != 0;\n}\n"
	if err := os.WriteFile(src, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}

	o := &ScanOutput{ScanDir: dir, ScanID: "sc_test", RootDir: dir}
	pkgs := []*planner.PlanResult{{
		VulnerabilityType: "path-traversal",
		Candidates: []planner.EvidenceItem{{
			SuspicionLevel: "suspected",
			Category:       "path_traversal",
			SourceLine:     2,
			Target:         planner.TargetInfo{File: "taint.c", Function: "distant", Line: 4},
		}},
	}}
	if err := o.writeCandidates(pkgs); err != nil {
		t.Fatal(err)
	}

	content := string(mustReadFile(t, filepath.Join(dir, CandidatesDir, "path-traversal", "001_taint_c_4.md")))
	if !strings.Contains(content, "## Taint Source") {
		t.Errorf("candidate file must carry a Taint Source section:\n%s", content)
	}
	if !strings.Contains(content, "`taint.c:2`") {
		t.Errorf("Taint Source section must locate the origin line:\n%s", content)
	}
	if !strings.Contains(content, "getenv(\"USER\")") {
		t.Errorf("Taint Source section must carry the origin statement text:\n%s", content)
	}
}

// E-06 regression: when a decisive source line (the free site of a UAF, the
// declaration of an uninit read, ...) sits outside the local window, the Code
// Context widens to cover the whole source→sink span so the fragment's
// "free(p) at line N" is checkable in view; a span longer than
// maxContextLines falls back to the plain window.
func TestWriteCandidates_SourceSinkSpanWindow(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "uaf.c")
	var lines []string
	lines = append(lines, "#include <stdlib.h>", "")
	freeLine := len(lines) + 1
	lines = append(lines, "    free(p);")
	for i := 0; i < 27; i++ {
		lines = append(lines, fmt.Sprintf("    pad%d = %d;", i, i))
	}
	useLine := len(lines) + 1
	lines = append(lines, "    x = p->field;")
	lines = append(lines, "}", "")
	for i := 0; i < 250; i++ {
		lines = append(lines, "    more_pad;")
	}
	farUseSink := len(lines) + 1
	lines = append(lines, "    y = p->field;", "}")
	total := len(lines)
	if err := os.WriteFile(src, []byte(strings.Join(lines, "\n")+"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	o := &ScanOutput{ScanDir: dir, ScanID: "sc_test", RootDir: dir}
	mk := func(line, freeLn int) planner.EvidenceItem {
		return planner.EvidenceItem{
			SuspicionLevel: "suspected",
			Category:       "use_after_free",
			SourceLines:    []int{freeLn},
			Target:         planner.TargetInfo{File: "uaf.c", Function: "f", Line: line},
		}
	}
	pkgs := []*planner.PlanResult{{
		VulnerabilityType: "use-after-free",
		Candidates: []planner.EvidenceItem{
			mk(useLine, freeLine),
			mk(farUseSink, freeLine),
		},
	}}
	if err := o.writeCandidates(pkgs); err != nil {
		t.Fatal(err)
	}

	widened := string(mustReadFile(t, filepath.Join(dir, CandidatesDir, "use-after-free", "001_uaf_c_"+strconv.Itoa(useLine)+".md")))
	// Symmetric around the sink: the standard local window is the floor, so the
	// end is useLine+CandidateContextLines (not the pre-B5 useLine+3 which
	// truncated the sink's post-context).
	wantLo, wantHi := freeLine-3, useLine+CandidateContextLines
	if wantLo < 1 {
		wantLo = 1
	}
	if !strings.Contains(widened, fmt.Sprintf("`%s:%d-%d`", src, wantLo, wantHi)) {
		t.Errorf("distant free: Code Context should span [%d,%d] (free→use), got:\n%s", wantLo, wantHi, widened)
	}
	if !strings.Contains(widened, fmt.Sprintf("%d |     free(p);", freeLine)) {
		t.Errorf("distant free: widened window must show the free site:\n%s", widened)
	}

	plain := string(mustReadFile(t, filepath.Join(dir, CandidatesDir, "use-after-free", "002_uaf_c_"+strconv.Itoa(farUseSink)+".md")))
	wantLo2, wantHi2 := farUseSink-CandidateContextLines, farUseSink+CandidateContextLines
	if wantHi2 > total {
		wantHi2 = total
	}
	if !strings.Contains(plain, fmt.Sprintf("`%s:%d-%d`", src, wantLo2, wantHi2)) {
		t.Errorf("overlong span: Code Context should fall back to the local window [%d,%d]:\n%s", wantLo2, wantHi2, plain)
	}

	near := mk(useLine, useLine-2)
	near.SourceLines = []int{useLine - 2}
	pkgs2 := []*planner.PlanResult{{VulnerabilityType: "use-after-free", Candidates: []planner.EvidenceItem{near}}}
	if err := o.writeCandidates(pkgs2); err != nil {
		t.Fatal(err)
	}
	nearMd := string(mustReadFile(t, filepath.Join(dir, CandidatesDir, "use-after-free", "001_uaf_c_"+strconv.Itoa(useLine)+".md")))
	nearLo, nearHi := useLine-CandidateContextLines, useLine+CandidateContextLines
	if !strings.Contains(nearMd, fmt.Sprintf("`%s:%d-%d`", src, nearLo, nearHi)) {
		t.Errorf("near source: Code Context should stay the local window [%d,%d]:\n%s", nearLo, nearHi, nearMd)
	}
}

// TestWriteCandidates_ExpressionAndContextFallback pins E-07 + E-09:
// a wrapped multi-line statement is rendered in full in the Location section
// (the single-line Source column would show only `memcpy(dst,`), and a
// candidate whose source cannot be read at report time gets an explicit
// degradation note instead of a silently missing Code Context section.
func TestWriteCandidates_ExpressionAndContextFallback(t *testing.T) {
	dir := t.TempDir()
	o := &ScanOutput{ScanDir: dir, ScanID: "sc_test"}
	pkgs := []*planner.PlanResult{{
		VulnerabilityType: "buffer-overflow",
		Candidates: []planner.EvidenceItem{{
			SuspicionLevel: "suspected",
			Target: planner.TargetInfo{
				File: "/repo/gone/wrap.c", Function: "copy", Line: 7, Variable: "dst_buf",
			},
			Expression: "memcpy(dst,\n  src,\n  n)",
			Evidence: []planner.EvidenceFragment{
				{Role: "sink", Detail: "buffer access in function copy at line 7"},
			},
		}},
	}}
	if err := o.writeCandidates(pkgs); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, CandidatesDir, "buffer-overflow", "001_gone_wrap_c_7.md"))
	if err != nil {
		t.Fatalf("candidate evidence file: %v", err)
	}
	content := string(data)
	if !strings.Contains(content, "**Expression:** `memcpy(dst,   src,   n)`") {
		t.Errorf("Location section should render the full wrapped statement on one line:\n%s", content)
	}
	if !strings.Contains(content, "Source unavailable") {
		t.Errorf("an unreadable source must render an explicit degradation note, not a silent gap:\n%s", content)
	}
	if strings.Contains(content, "is the reported location") {
		t.Errorf("no context window should be rendered when the source is unavailable:\n%s", content)
	}
}

// TestWriteCandidates_VariableExpressionFallbackCollapse pins the
// unchecked-return shape: the Variable column IS the expression fallback (no
// variable key in the event props), so it carries the detector's raw multi-line
// text. The Location section must collapse it to one line instead of rendering
// wrapped C, and must not duplicate it as a separate Expression row.
func TestWriteCandidates_VariableExpressionFallbackCollapse(t *testing.T) {
	dir := t.TempDir()
	o := &ScanOutput{ScanDir: dir, ScanID: "sc_test"}
	expr := "obj_pool_new(\n            n)"
	pkgs := []*planner.PlanResult{{
		VulnerabilityType: "unchecked-return",
		Candidates: []planner.EvidenceItem{{
			SuspicionLevel: "suspected",
			Target: planner.TargetInfo{
				File: "/repo/wrap.c", Function: "caller", Line: 5, Variable: expr,
			},
			Expression: expr,
			Evidence: []planner.EvidenceFragment{
				{Role: "sink", Detail: "return value of obj_pool_new is not checked in function caller at line 5"},
			},
		}},
	}}
	if err := o.writeCandidates(pkgs); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, CandidatesDir, "unchecked-return", "001_repo_wrap_c_5.md"))
	if err != nil {
		t.Fatalf("candidate evidence file: %v", err)
	}
	content := string(data)
	if !strings.Contains(content, "**Variable:** `obj_pool_new(             n)`") {
		t.Errorf("Variable fallback should be collapsed to one line:\n%s", content)
	}
	if strings.Contains(content, "**Expression:**") {
		t.Errorf("Variable==Expression must not render a duplicate Expression row:\n%s", content)
	}
	if strings.Contains(content, "\n            n)") {
		t.Errorf("no raw multi-line text should survive in the Location section:\n%s", content)
	}
}

// TestSourceWindowText pins the re-review window: the ±ctx block must expose
// the statements around a machine finding (the guard/return that settles it)
// and mark the finding line, while a disabled window (ctx<=0) yields "".
func TestSourceWindowText(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "w.c")
	lines := "int f(void) {\n    char *p = malloc(4);\n    if (p) {\n        p[0] = 0;\n        free(p);\n    }\n    return 0;\n}\n"
	if err := os.WriteFile(src, []byte(lines), 0644); err != nil {
		t.Fatal(err)
	}

	got := SourceWindowText(src, 4, 2, dir)
	for _, want := range []string{"  2 |     char *p = malloc(4);", "> 4 |         p[0] = 0;", "  6 |     }"} {
		if !strings.Contains(got, want) {
			t.Errorf("window missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "  1 |") || strings.Contains(got, "  7 |") {
		t.Errorf("window of ±2 must not include lines outside [2,6]:\n%s", got)
	}
	if disable := SourceWindowText(src, 4, 0, dir); disable != "" {
		t.Errorf("ctx<=0 must disable the window, got: %q", disable)
	}
	if missing := SourceWindowText(filepath.Join(dir, "nope.c"), 4, 2, dir); missing != "" {
		t.Errorf("unreadable file must degrade to the empty string, got: %q", missing)
	}
}

// TestSourceFunctionText pins the L2 "cheap full function" budget shared by the
// candidate evidence files and the independent validation bundle: a function at
// or under MaxFunctionContextLines embeds whole, a larger one returns "" so the
// caller falls back to the local window instead of a function dump.
func TestSourceFunctionText(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "f.c")
	var b strings.Builder
	b.WriteString("int f(int *p) {\n")
	for i := 0; i < MaxFunctionContextLines-2; i++ {
		b.WriteString("    (void)p;\n")
	}
	b.WriteString("    return *p;\n}\n")
	if err := os.WriteFile(src, []byte(b.String()), 0644); err != nil {
		t.Fatal(err)
	}

	// Exactly MaxFunctionContextLines lines (the loop + the 3 outer lines) embeds whole.
	if got := SourceFunctionText(src, 1, MaxFunctionContextLines, MaxFunctionContextLines, dir); got == "" {
		t.Errorf("a ≤%d-line function must embed whole, got empty", MaxFunctionContextLines)
	}
	// One line over the budget must NOT embed (fallback to the local window).
	if got := SourceFunctionText(src, 1, MaxFunctionContextLines+1, MaxFunctionContextLines, dir); got != "" {
		t.Errorf("a >%d-line function must return \"\", got:\n%s", MaxFunctionContextLines, got)
	}
}

// A project macro referenced by a candidate must be embedded, so a macro
// contract (GET_STR_LEN decides a truncation-return accumulator) never costs a
// repo-wide grep.
func TestWriteCandidates_MacroDefinition(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "buf.c")
	body := "void f(char *buf, unsigned n) {\n    consume(MAX_LEN - n);\n}\n"
	if err := os.WriteFile(src, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}

	o := &ScanOutput{ScanDir: dir, ScanID: "sc_test", RootDir: dir}
	pkgs := []*planner.PlanResult{{
		VulnerabilityType: "integer-overflow",
		Candidates: []planner.EvidenceItem{{
			SuspicionLevel: "suspected",
			Category:       "unsigned_sub_underflow",
			Hint:           "rhs@param guard@none macro@MAX_LEN",
			HintTokens:     []string{"rhs@param", "guard@none", "macro@MAX_LEN"},
			Target: planner.TargetInfo{
				File: "buf.c", Function: "f", Line: 2, Variable: "MAX_LEN - n",
			},
			MacroDefs: []symbols.MacroDef{{
				Name: "MAX_LEN", Signature: "#define MAX_LEN 16",
				Body: "#define MAX_LEN 16", File: "include/defs.h", Line: 1, EndLine: 1,
			}},
			Evidence: []planner.EvidenceFragment{{Role: "sink", Detail: "unsigned subtraction can underflow"}},
		}},
	}}
	if err := o.writeCandidates(pkgs); err != nil {
		t.Fatal(err)
	}

	content := string(mustReadFile(t, filepath.Join(dir, CandidatesDir, "integer-overflow", "001_buf_c_2.md")))
	for _, want := range []string{"## Macro Definition", "`include/defs.h:1`", "#define MAX_LEN 16"} {
		if !strings.Contains(content, want) {
			t.Errorf("candidate file missing %q:\n%s", want, content)
		}
	}
}

// When a type's _index.md exceeds typeIndexSplitBytes, it must shard into
// _index_1.md, _index_2.md, … (each self-contained and under the byte ceiling),
// with _index.md becoming a directory page. This prevents a subagent's single
// Read from exceeding the host's 25000-token Read cap — the production witness
// was a 43918-token null-deref _index.md that crashed every null-deref subagent.
func TestWriteTypeIndex_ShardsWhenOverByteCeiling(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "big.c")
	if err := os.WriteFile(src, []byte("void f(void){}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	o := &ScanOutput{ScanDir: dir, ScanID: "sc_test", RootDir: dir}
	const nCands = 1200
	cands := make([]planner.EvidenceItem, nCands)
	for i := range cands {
		cands[i] = planner.EvidenceItem{
			SuspicionLevel: "suspected",
			Hint:           "maybe-null null@malloc-fail",
			Target: planner.TargetInfo{
				File: "big.c", Function: "f", Line: i + 1, Variable: "p",
			},
			Evidence: []planner.EvidenceFragment{{Role: "source", Detail: "p maybe null"}},
		}
	}
	pkg := &planner.PlanResult{VulnerabilityType: "null-deref", Candidates: cands}
	idxDir := filepath.Join(dir, CandidatesDir, "null-deref")
	if err := os.MkdirAll(idxDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := o.writeTypeIndex(idxDir, pkg); err != nil {
		t.Fatal(err)
	}

	idxContent := string(mustReadFile(t, filepath.Join(idxDir, TypeIndexFile)))
	if !strings.Contains(idxContent, "split into") {
		t.Fatalf("_index.md should be a directory page when over the ceiling:\n%s", idxContent)
	}
	if strings.Contains(idxContent, "| 1 | f |") {
		t.Errorf("directory page _index.md should not contain candidate rows:\n%s", idxContent)
	}

	shard1 := string(mustReadFile(t, filepath.Join(idxDir, "_index_1.md")))
	if len(shard1) > typeIndexSplitBytes {
		t.Errorf("shard 1 exceeds byte ceiling: %d > %d", len(shard1), typeIndexSplitBytes)
	}
	for _, want := range []string{"| # | Function", "> Classify each candidate", "| 1 |"} {
		if !strings.Contains(shard1, want) {
			t.Errorf("shard 1 missing %q (must be self-contained):\n%s", want, shard1)
		}
	}

	shard2 := string(mustReadFile(t, filepath.Join(idxDir, "_index_2.md")))
	if len(shard2) > typeIndexSplitBytes {
		t.Errorf("shard 2 exceeds byte ceiling: %d > %d", len(shard2), typeIndexSplitBytes)
	}

	totalRows := 0
	for i := 1; ; i++ {
		path := filepath.Join(idxDir, fmt.Sprintf("_index_%d.md", i))
		data, err := os.ReadFile(path)
		if err != nil {
			break
		}
		totalRows += strings.Count(string(data), "| f |")
	}
	if totalRows != nCands {
		t.Errorf("shards lost candidates: got %d rows, want %d", totalRows, nCands)
	}

	// The range→shard map must mirror the shards exactly: same file names, and
	// first/last covering 1..nCands contiguously with no gap and no overlap, so
	// a dispatched range crossing a shard boundary resolves to BOTH shards
	// (issue #264 #9/#20) instead of being silently half-read.
	shardsRaw, err := os.ReadFile(filepath.Join(idxDir, TypeIndexShardsFile))
	if err != nil {
		t.Fatalf("sharded index must persist %s: %v", TypeIndexShardsFile, err)
	}
	var shards []TypeIndexShard
	if err := json.Unmarshal(shardsRaw, &shards); err != nil {
		t.Fatalf("unmarshal %s: %v\n%s", TypeIndexShardsFile, err, shardsRaw)
	}
	if len(shards) < 2 {
		t.Fatalf("shard map should list every shard, got %d entries", len(shards))
	}
	wantFirst := 1
	for i, s := range shards {
		wantFile := fmt.Sprintf("_index_%d.md", i+1)
		if s.File != wantFile {
			t.Errorf("shard %d: file = %q, want %q", i+1, s.File, wantFile)
		}
		if s.First != wantFirst {
			t.Errorf("shard %d: first = %d, want %d (contiguous, no overlap)", i+1, s.First, wantFirst)
		}
		if s.Last < s.First {
			t.Errorf("shard %d: last %d < first %d", i+1, s.Last, s.First)
		}
		wantFirst = s.Last + 1
	}
	if wantFirst != nCands+1 {
		t.Errorf("shard map covers up to #%d, want #%d (no gap)", wantFirst-1, nCands)
	}
}

// Below the ceiling, _index.md stays a single file (backward-compatible).
func TestWriteTypeIndex_SingleFileUnderCeiling(t *testing.T) {
	dir := t.TempDir()
	o := &ScanOutput{ScanDir: dir, ScanID: "sc_test", RootDir: "/repo"}
	if err := o.writeCandidates(candidatePackages()); err != nil {
		t.Fatal(err)
	}
	idxDir := filepath.Join(dir, CandidatesDir, "null-deref")
	idxContent := string(mustReadFile(t, filepath.Join(idxDir, TypeIndexFile)))
	if !strings.Contains(idxContent, "| 1 |") {
		t.Errorf("small _index.md should contain candidate rows (no sharding):\n%s", idxContent)
	}
	if _, err := os.Stat(filepath.Join(idxDir, "_index_1.md")); !os.IsNotExist(err) {
		t.Errorf("small _index.md should not produce shards")
	}
	// The un-split index persists the same range→shard map as a single entry,
	// so the orchestrator resolves ranges uniformly whether or not the type
	// was sharded (issue #264 #9/#20).
	shardsRaw, err := os.ReadFile(filepath.Join(idxDir, TypeIndexShardsFile))
	if err != nil {
		t.Fatalf("un-split index must persist %s too: %v", TypeIndexShardsFile, err)
	}
	var shards []TypeIndexShard
	if err := json.Unmarshal(shardsRaw, &shards); err != nil {
		t.Fatalf("unmarshal %s: %v\n%s", TypeIndexShardsFile, err, shardsRaw)
	}
	if len(shards) != 1 || shards[0].File != TypeIndexFile || shards[0].First != 1 || shards[0].Last < 1 {
		t.Errorf("un-split shard map = %+v, want one entry {file:%q first:1 last:>=1}", shards, TypeIndexFile)
	}
}

// TestWriteCandidates_ClusteredSites pins the shape-cluster rendering (issue
// #216): a candidate that folds a same-file family must name every folded
// function:line in-file, because the verdict covers all of them and the AI must
// not have to open each site's evidence file.
func TestWriteCandidates_ClusteredSites(t *testing.T) {
	dir := t.TempDir()
	o := &ScanOutput{ScanDir: dir, ScanID: "sc_test"}
	pkg := &planner.PlanResult{
		VulnerabilityType: "implicit-contract",
		Candidates: []planner.EvidenceItem{{
			SuspicionLevel: "suspected",
			Target: planner.TargetInfo{
				File: "/repo/src/cfg.c", Function: "fill_leaf_1", Line: 47, Variable: "n->child",
			},
			DerefLines:   []int{47, 54, 61},
			ClusterSites: []string{"fill_leaf_2:54", "fill_leaf_3:61"},
			Evidence: []planner.EvidenceFragment{
				{Type: "shape_cluster", Role: "scope", Detail: "the same unguarded field shape repeats at 2 other site(s)"},
			},
		}},
	}
	if err := o.writeCandidates([]*planner.PlanResult{pkg}); err != nil {
		t.Fatal(err)
	}
	content := string(mustReadFile(t, filepath.Join(dir, CandidatesDir, "implicit-contract", "001_src_cfg_c_47.md")))
	for _, want := range []string{"## Clustered Sites", "`fill_leaf_2:54`", "`fill_leaf_3:61`", "the same unguarded field shape repeats"} {
		if !strings.Contains(content, want) {
			t.Errorf("clustered candidate file missing %q:\n%s", want, content)
		}
	}
	if strings.Contains(content, "fill_leaf_4") {
		t.Errorf("clustered candidate file invented a site that was not folded:\n%s", content)
	}
}

// TestFixSuggestion_GlobalContainerFieldLeak pins the issue #255 fix
// suggestion: the leaked block is an object FIELD released (or not) on the
// DELETION path, so the suggestion must name the delete function and the field
// release, not the allocation-site "free it on all paths in create" template.
func TestFixSuggestion_GlobalContainerFieldLeak(t *testing.T) {
	s := FixSuggestion("memory-leak", "CWE-401", planner.EvidenceItem{
		Target:          planner.TargetInfo{Function: "policy_delete", Variable: "cfg", Line: 58},
		LeakChain:       "g_policy_table[idx] -> policy -> policy->cfg",
		LeakShallowFree: "policy_free:57",
		LeakFieldAlloc:  "policy_create:34",
		LeakObject:      "policy",
	})
	for _, want := range []string{"free(policy->cfg)", "policy->cfg = NULL", "policy_free(policy)", "g_policy_table[idx] -> policy -> policy->cfg", "policy_delete"} {
		if !strings.Contains(s, want) {
			t.Errorf("fix suggestion missing %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "char *cfg = malloc(size)") {
		t.Errorf("fix suggestion fell back to the allocation-site template:\n%s", s)
	}
}

// issue #257: the unchecked-return fix strategy was a one-size "check `< 0`"
// template that misstates strdup (which fails with NULL, not a negative code).
// The suggestion must name the callee, require a NULL check, and free the copy.
func TestFixSuggestion_UncheckedReturnStrdup(t *testing.T) {
	s := FixSuggestion("unchecked-return", "CWE-252", planner.EvidenceItem{
		APIName: "strdup",
		Target:  planner.TargetInfo{Function: "dns_rewrite_sect_cmd_convert", Variable: "strdup(cmd)", Line: 1},
	})
	for _, want := range []string{"strdup", "if (copy == NULL)", "free(copy)", "dns_rewrite_sect_cmd_convert"} {
		if !strings.Contains(s, want) {
			t.Errorf("strdup fix suggestion missing %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "if (callee(...) < 0)") || strings.Contains(s, "result < 0") {
		t.Errorf("strdup fix suggestion must not test a negative error code (strdup returns NULL):\n%s", s)
	}
}

// issue #257 sibling: an I/O reader fails with -1 / a short count, so it needs
// the error+short-read check, not the NULL check used for allocators.
func TestFixSuggestion_UncheckedReturnRead(t *testing.T) {
	s := FixSuggestion("unchecked-return", "CWE-252", planner.EvidenceItem{
		APIName: "read",
		Target:  planner.TargetInfo{Function: "load", Variable: "read(fd, buf, n)", Line: 1},
	})
	if !strings.Contains(s, "read") || !strings.Contains(s, "-1") {
		t.Errorf("read fix suggestion should name the callee and its -1 error sentinel:\n%s", s)
	}
	if strings.Contains(s, "free(copy)") {
		t.Errorf("read fix suggestion must not carry the allocator free template:\n%s", s)
	}
}

// issue #257: dangerous-function (CWE-676) was a one-size "use strncpy_s"
// template that misstates the unchecked string→number converters. atol needs a
// strtol-family swap with endptr/errno validation, NOT an Annex-K `_s` swap.
func TestFixSuggestion_DangerousFunctionUncheckedConversion(t *testing.T) {
	s := FixSuggestion("dangerous-function", "CWE-676", planner.EvidenceItem{
		APIName:  "atol",
		Category: "unchecked_conversion",
		Target:   planner.TargetInfo{Function: "dslite_get_intfid_by_path", Variable: "atol", Line: 119},
	})
	for _, want := range []string{"atol", "strtol", "endptr", "ERANGE", "dslite_get_intfid_by_path"} {
		if !strings.Contains(s, want) {
			t.Errorf("atol fix suggestion missing %q:\n%s", want, s)
		}
	}
	for _, bad := range []string{"strncpy_s", "strcpy_s", "memcpy_s"} {
		if strings.Contains(s, bad) {
			t.Errorf("atol fix suggestion must not suggest the Annex-K `_s` swap (%q):\n%s", bad, s)
		}
	}
}

// The unsafe_string category still needs the Annex-K swap — the category branch
// must not regress the bounded-memory replacement for strcpy.
func TestFixSuggestion_DangerousFunctionUnsafeString(t *testing.T) {
	s := FixSuggestion("dangerous-function", "CWE-676", planner.EvidenceItem{
		APIName:  "strcpy",
		Category: "unsafe_string",
		Target:   planner.TargetInfo{Function: "copy_name", Variable: "strcpy", Line: 3},
	})
	for _, want := range []string{"strcpy", "strcpy_s"} {
		if !strings.Contains(s, want) {
			t.Errorf("strcpy fix suggestion missing %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "strtol") {
		t.Errorf("strcpy fix suggestion must not carry the strtol template:\n%s", s)
	}
}

// Windows absolute paths and illegal filename characters must sanitize to a
// valid, stable basename on every platform (issue #275 P1-5).
func TestSanitizeFilename_WindowsAndIllegalChars(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{`C:\repo\src\a.c`, "C__repo_src_a_c"},
		{`\\server\share\a.c`, "__server_share_a_c"},
		{`/repo/src/a.c`, "_repo_src_a_c"},
		{"src/a.c", "src_a_c"},
		{"a?b*c\"d<e>f|g", "a_b_c_d_e_f_g"},
		{"line\nbreak", "line_break"},
	}
	for _, c := range cases {
		got := sanitizeFilename(c.in)
		if got != c.want {
			t.Errorf("sanitizeFilename(%q) = %q, want %q", c.in, got, c.want)
		}
		if strings.ContainsAny(got, `\:*?"<>|`+"\n") {
			t.Errorf("sanitizeFilename(%q) = %q still contains a separator/illegal rune", c.in, got)
		}
	}

	// The Windows absolute path must not shorten incorrectly: shortFile must
	// normalize separators before taking the last two segments.
	if got := shortFile(`C:\repo\src\a.c`); got != "src/a.c" {
		t.Errorf("shortFile(C:\\repo\\src\\a.c) = %q, want src/a.c", got)
	}
}
