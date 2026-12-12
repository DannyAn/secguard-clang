package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/DannyAn/secguard-clang/internal/db"
)

// writeRegionFixture writes a source file under root/src/a.c and returns the
// root dir (used as both the source root and the SARIF output dir).
func writeRegionFixture(t *testing.T, content string) string {
	t.Helper()
	root := t.TempDir()
	file := filepath.Join(root, "src", "a.c")
	if err := os.MkdirAll(filepath.Dir(file), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	return root
}

func sarifRegionResults(t *testing.T, root string, findings []*db.Finding) []sarifResult {
	t.Helper()
	sarifPath := filepath.Join(root, "result.sarif")
	if err := WriteSarifFromFindings(sarifPath, root, findings); err != nil {
		t.Fatalf("WriteSarifFromFindings: %v", err)
	}
	data, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatal(err)
	}
	var rep sarifReport
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatalf("unmarshal sarif: %v", err)
	}
	if len(rep.Runs) != 1 {
		t.Fatalf("runs = %d, want 1", len(rep.Runs))
	}
	return rep.Runs[0].Results
}

func oneFinding(line int) *db.Finding {
	return &db.Finding{
		RuleID: "CWE-476", Severity: "high", Confidence: 1.0, Status: "confirmed",
		FilePath: "src/a.c", LineNumber: line, FunctionName: "f", Summary: "null deref",
	}
}

// A single-line finding emits a precise single-line region: startLine ==
// endLine, startColumn == 1, endColumn == (character count) + 1, and the
// snippet is the exact untrimmed line (indentation preserved).
func TestFindingRegionSingleLine(t *testing.T) {
	root := writeRegionFixture(t, "#include <stdio.h>\n\nint f(void) {\n    *p = 1;\n    return 0;\n}\n")
	results := sarifRegionResults(t, root, []*db.Finding{oneFinding(4)})
	r := results[0].Locations[0].PhysicalLocation.Region

	if r.StartLine != 4 || r.EndLine != 4 {
		t.Errorf("region lines = %d..%d, want 4..4", r.StartLine, r.EndLine)
	}
	if r.StartColumn != 1 {
		t.Errorf("startColumn = %d, want 1", r.StartColumn)
	}
	want := "    *p = 1;"
	if r.EndColumn != utf8.RuneCountInString(want)+1 {
		t.Errorf("endColumn = %d, want %d (1-based exclusive char count)", r.EndColumn, utf8.RuneCountInString(want)+1)
	}
	if r.Snippet == nil || r.Snippet.Text != want {
		t.Errorf("snippet = %q, want %q (exact untrimmed line)", r.Snippet.Text, want)
	}
}

// contextRegion must strictly contain the region: its line span covers the
// finding line and embeds the surrounding window.
func TestContextRegionContainsRegion(t *testing.T) {
	var b strings.Builder
	for i := 1; i <= 60; i++ {
		b.WriteString("int x;\n")
	}
	root := writeRegionFixture(t, b.String())
	results := sarifRegionResults(t, root, []*db.Finding{oneFinding(30)})
	loc := results[0].Locations[0].PhysicalLocation
	region := loc.Region
	ctx := loc.ContextRegion
	if ctx == nil {
		t.Fatal("contextRegion missing")
	}
	if ctx.StartLine > region.StartLine || region.EndLine > ctx.EndLine {
		t.Errorf("contextRegion %d..%d does not contain region %d..%d", ctx.StartLine, ctx.EndLine, region.StartLine, region.EndLine)
	}
	if ctx.Snippet == nil || ctx.Snippet.Text == "" {
		t.Error("contextRegion snippet missing")
	}
	// The window is ±ContextLines around the finding line.
	if ctx.StartLine != 30-ContextLines || ctx.EndLine != 30+ContextLines {
		t.Errorf("contextRegion = %d..%d, want %d..%d", ctx.StartLine, ctx.EndLine, 30-ContextLines, 30+ContextLines)
	}
}

// First and last line: the context window clamps naturally at the file edges.
func TestFindingRegionFileEdges(t *testing.T) {
	root := writeRegionFixture(t, "int a;\nint b;\nint c;\n")
	results := sarifRegionResults(t, root, []*db.Finding{oneFinding(1), oneFinding(3)})

	first := results[0].Locations[0].PhysicalLocation
	if first.Region.StartLine != 1 || first.Region.EndLine != 1 {
		t.Errorf("first-line region = %d..%d, want 1..1", first.Region.StartLine, first.Region.EndLine)
	}
	if first.ContextRegion == nil || first.ContextRegion.StartLine != 1 {
		t.Errorf("first-line contextRegion startLine = %d, want 1 (clamped at file start)", first.ContextRegion.StartLine)
	}

	last := results[1].Locations[0].PhysicalLocation
	if last.Region.StartLine != 3 || last.Region.EndLine != 3 {
		t.Errorf("last-line region = %d..%d, want 3..3", last.Region.StartLine, last.Region.EndLine)
	}
	if last.ContextRegion == nil || last.ContextRegion.EndLine != 3 {
		t.Errorf("last-line contextRegion endLine = %d, want 3 (clamped at file end)", last.ContextRegion.EndLine)
	}
}

// CRLF line endings are normalized before the snippet is captured, so a region
// snippet never leaks a stray '\r' and the column count is the logical line.
func TestFindingRegionCRLF(t *testing.T) {
	root := writeRegionFixture(t, "int a;\r\n    *p = 1;\r\nint c;\r\n")
	results := sarifRegionResults(t, root, []*db.Finding{oneFinding(2)})
	r := results[0].Locations[0].PhysicalLocation.Region

	if r.Snippet == nil {
		t.Fatal("region snippet missing")
	}
	if strings.ContainsRune(r.Snippet.Text, '\r') {
		t.Errorf("region snippet leaked a CR: %q", r.Snippet.Text)
	}
	want := "    *p = 1;"
	if r.Snippet.Text != want {
		t.Errorf("snippet = %q, want %q", r.Snippet.Text, want)
	}
	if r.EndColumn != utf8.RuneCountInString(want)+1 {
		t.Errorf("endColumn = %d, want %d", r.EndColumn, utf8.RuneCountInString(want)+1)
	}
}

// UTF-8 columns are CHARACTER counts, not byte offsets: a Chinese comment makes
// the byte length exceed the rune count, and endColumn must use the latter.
func TestFindingRegionUTF8Columns(t *testing.T) {
	line := "char *p = NULL; // 空指针解引用" // 9 bytes of Chinese, 3 runes
	root := writeRegionFixture(t, "int a;\n"+line+"\nint c;\n")
	results := sarifRegionResults(t, root, []*db.Finding{oneFinding(2)})
	r := results[0].Locations[0].PhysicalLocation.Region

	if r.Snippet == nil || r.Snippet.Text != line {
		t.Errorf("snippet = %q, want %q", r.Snippet.Text, line)
	}
	runeCount := utf8.RuneCountInString(line)
	if r.EndColumn != runeCount+1 {
		t.Errorf("endColumn = %d, want %d (rune count + 1)", r.EndColumn, runeCount+1)
	}
	if r.EndColumn >= len(line)+1 {
		t.Errorf("endColumn %d treated UTF-8 as bytes (byte len+1 = %d)", r.EndColumn, len(line)+1)
	}
}

// A pathological long line is bounded, and the truncation never splits a UTF-8
// rune in half.
func TestFindingRegionLongLine(t *testing.T) {
	long := strings.Repeat("a", maxSnippetLineLen+100)
	root := writeRegionFixture(t, long+"\n")
	results := sarifRegionResults(t, root, []*db.Finding{oneFinding(1)})
	r := results[0].Locations[0].PhysicalLocation.Region

	if r.Snippet == nil {
		t.Fatal("region snippet missing")
	}
	if len(r.Snippet.Text) > maxSnippetLineLen+len(" …") {
		t.Errorf("long line not bounded: snippet len %d", len(r.Snippet.Text))
	}
	// endColumn stays consistent with the snippet actually embedded.
	if r.EndColumn != utf8.RuneCountInString(r.Snippet.Text)+1 {
		t.Errorf("endColumn %d != rune count of snippet + 1 (%d)", r.EndColumn, utf8.RuneCountInString(r.Snippet.Text)+1)
	}

	// A line of multi-byte runes must not be cut mid-rune.
	uni := strings.Repeat("中", maxSnippetLineLen+10)
	root2 := writeRegionFixture(t, uni+"\n")
	res2 := sarifRegionResults(t, root2, []*db.Finding{oneFinding(1)})
	snip := res2[0].Locations[0].PhysicalLocation.Region.Snippet.Text
	if !utf8.ValidString(snip) {
		t.Errorf("truncated UTF-8 line is not valid UTF-8: %q", snip)
	}
}

// A finding whose source cannot be read degrades to startLine/endLine only:
// no fabricated columns, no snippet, no contextRegion — the report never fails.
func TestFindingRegionSourceUnavailable(t *testing.T) {
	root := t.TempDir()
	// FilePath points at a file that does not exist.
	results := sarifRegionResults(t, root, []*db.Finding{oneFinding(42)})
	loc := results[0].Locations[0].PhysicalLocation

	if loc.Region.StartLine != 42 || loc.Region.EndLine != 42 {
		t.Errorf("degraded region = %d..%d, want 42..42", loc.Region.StartLine, loc.Region.EndLine)
	}
	if loc.Region.StartColumn != 0 || loc.Region.EndColumn != 0 {
		t.Errorf("degraded region must omit columns, got %d..%d", loc.Region.StartColumn, loc.Region.EndColumn)
	}
	if loc.Region.Snippet != nil {
		t.Errorf("degraded region must omit snippet, got %q", loc.Region.Snippet.Text)
	}
	if loc.ContextRegion != nil {
		t.Errorf("degraded region must omit contextRegion")
	}
}

// Many findings over one shared file reuse the source cache: every result keeps
// correct, independent regions (and the whole-file read is memoized).
func TestFindingRegionManyFindings(t *testing.T) {
	var b strings.Builder
	for i := 1; i <= 200; i++ {
		b.WriteString("int x;\n")
	}
	root := writeRegionFixture(t, b.String())
	findings := make([]*db.Finding, 0, 100)
	for i := 0; i < 100; i++ {
		findings = append(findings, oneFinding(i%200+1))
	}
	results := sarifRegionResults(t, root, findings)
	if len(results) != 100 {
		t.Fatalf("results = %d, want 100", len(results))
	}
	for i, res := range results {
		line := i%200 + 1
		loc := res.Locations[0].PhysicalLocation
		if loc.Region.StartLine != line || loc.Region.EndLine != line {
			t.Errorf("result %d: region = %d..%d, want %d..%d", i, loc.Region.StartLine, loc.Region.EndLine, line, line)
		}
		if loc.Region.Snippet == nil || loc.Region.Snippet.Text != "int x;" {
			t.Errorf("result %d: snippet = %q, want %q", i, loc.Region.Snippet.Text, "int x;")
		}
		if loc.ContextRegion == nil {
			t.Errorf("result %d: contextRegion missing", i)
		}
	}
}
