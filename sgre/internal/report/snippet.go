package report

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

// ContextLines is how many source lines are rendered on each side of a
// finding's line in the verdict markdown and in the SARIF context region.
// A report that forces the reader to open an editor to judge a finding is an
// incomplete report, so the source region travels with the verdict.
//
// It is a var so cli can expose it as `--context-lines`; 0 disables source
// embedding entirely (for repositories where source must not be copied into
// report artifacts). The default matches CandidateContextLines so the human
// verdict window and the AI classifier's window agree (both ±20).
var ContextLines = 20

// CandidateContextLines is the local source window embedded on each side of a
// candidate's reported line in its candidate evidence file (the AI classifier's
// input). It is the L1 layer of the layered context model: a cheap, stable base
// that shows the guard/reassignment around the statement. The classifier still
// reads the exact statement from the `_index.md` Source column and the flow
// summary from `## Evidence`; the window only needs to show the LOCAL context,
// so this stays bounded even on suspected-heavy types (each suspected candidate
// opens its evidence file).
//
// It is a var so cli can configure it via `[scan] candidate_context_lines`
// (default 20, issue #330); the findings/SARIF human-review window is the
// separate ContextLines (--context-lines). A token-constrained deployment can
// dial this down without touching the pipeline.
var CandidateContextLines = 20

// MaxFunctionContextLines is the L2 "cheap full function" budget: a finding
// whose enclosing function spans at most this many lines embeds the WHOLE
// function (signature → finding) instead of the L1 local window. A larger
// function falls back to the local window, so one finding never turns into a
// function dump (issue #330 §3 L2). Shared by the candidate evidence files and
// the independent validation bundle so both apply the same policy.
const MaxFunctionContextLines = 60

// maxContextLines caps the window so one finding cannot turn into a file dump.
const maxContextLines = 200

// maxSnippetLineLen truncates pathological lines (minified or generated code)
// so a single line cannot blow up the report.
const maxSnippetLineLen = 400

// truncateSnippetLine bounds a single source line to maxSnippetLineLen runes,
// cutting on a rune boundary so a multi-byte UTF-8 character (a Chinese comment,
// a non-ASCII identifier) is never split in half. The "…" suffix marks the
// elision. Lines at or under the cap are returned unchanged.
func truncateSnippetLine(s string) string {
	if utf8.RuneCountInString(s) <= maxSnippetLineLen {
		return s
	}
	return string([]rune(s)[:maxSnippetLineLen]) + " …"
}

// codeContext is a resolved source region around a finding.
type codeContext struct {
	Path      string
	StartLine int
	EndLine   int
	Line      int
	Lines     []string // the region, in order, starting at StartLine
	// Reason, when non-empty, names the extraction reason (the context layer)
	// rendered in the header so a reader can trace WHY this region was chosen:
	// "local window" (L1), "enclosing function" (L2), "source→sink span" (the
	// decisive-source widening), "callee definition", etc.
	Reason string
	// Note, when non-empty, is an advisory line rendered under the Code
	// Context header — e.g. that the source→sink span exceeded the window
	// cap and a decisive line sits outside the shown region.
	Note string
}

// resolveSourcePath finds the source file on disk. A finding's file path may be
// absolute (from the pipeline), repo-relative (as the agent copied it out of
// report.md), or relative to the project root, so every plausible base is tried
// before giving up.
func resolveSourcePath(filePath string, roots ...string) string {
	if filePath == "" {
		return ""
	}
	if filepath.IsAbs(filePath) {
		if isRegularFile(filePath) {
			return filePath
		}
	}
	candidates := []string{}
	if !filepath.IsAbs(filePath) {
		candidates = append(candidates, filePath)
	}
	for _, root := range roots {
		if root == "" {
			continue
		}
		candidates = append(candidates, filepath.Join(root, filePath))
	}
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates, filepath.Join(cwd, filePath))
	}
	for _, c := range candidates {
		if isRegularFile(c) {
			return c
		}
	}
	return ""
}

func isRegularFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// sourceLineCache memoizes the read+split of a source file across one report
// run. A single `--audit` renders the same source file up to three times (once
// per findings/ markdown in ReconcileFindings, once in result.sarif, once in
// result.xlsx); without the cache each of those re-reads and re-splits the whole
// file, which for a high-volume type like null-deref (hundreds of findings over
// a shared set of files) multiplies the source I/O for no new information.
type sourceLineCache struct {
	mu    sync.Mutex
	lines map[string][]string // resolved abs path -> all lines (nil = unreadable)
	order []string            // LRU of cached paths (oldest first)
	// maxEntries bounds how many whole files the cache may hold. The old
	// unbounded map pinned the ENTIRE repo's source (as string + []string)
	// alongside the parser's AST copy and the ReadFile temporary — three
	// copies of every candidate file for the rest of the process.
	maxEntries int
}

var globalSourceLineCache = &sourceLineCache{lines: map[string][]string{}, maxEntries: 512}

// fileLines returns the whole file's lines, cached by resolved absolute path. A
// nil result means the file could not be read (and that miss is cached too, so a
// missing source file is only probed once).
func (c *sourceLineCache) fileLines(path string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if l, ok := c.lines[path]; ok {
		c.touchLocked(path)
		return l
	}
	data, err := os.ReadFile(path)
	if err != nil {
		c.lines[path] = nil
		c.touchLocked(path)
		c.evictIfNeededLocked()
		return nil
	}
	all := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	if n := len(all); n > 0 && all[n-1] == "" {
		all = all[:n-1]
	}
	c.lines[path] = all
	c.touchLocked(path)
	c.evictIfNeededLocked()
	return all
}

func (c *sourceLineCache) touchLocked(path string) {
	for i, p := range c.order {
		if p == path {
			c.order = append(c.order[:i], c.order[i+1:]...)
			break
		}
	}
	c.order = append(c.order, path)
}

func (c *sourceLineCache) evictIfNeededLocked() {
	for c.maxEntries > 0 && len(c.lines) > c.maxEntries && len(c.order) > 0 {
		oldest := c.order[0]
		c.order = c.order[1:]
		delete(c.lines, oldest)
	}
}

// readCodeContext reads the ±ctx line window around line. It returns nil when
// source embedding is disabled, the file cannot be located/read, or the line is
// outside the file — a missing snippet degrades the report, it never fails it.
func readCodeContext(filePath string, line, ctx int, roots ...string) *codeContext {
	if ctx <= 0 || line <= 0 {
		return nil
	}
	if ctx > maxContextLines {
		ctx = maxContextLines
	}
	path := resolveSourcePath(filePath, roots...)
	if path == "" {
		return nil
	}
	all := globalSourceLineCache.fileLines(path)
	if all == nil {
		return nil
	}
	if line > len(all) {
		return nil
	}
	start := line - ctx
	if start < 1 {
		start = 1
	}
	end := line + ctx
	if end > len(all) {
		end = len(all)
	}
	region := make([]string, 0, end-start+1)
	for _, l := range all[start-1 : end] {
		region = append(region, truncateSnippetLine(l))
	}
	return &codeContext{Path: path, StartLine: start, EndLine: end, Line: line, Lines: region}
}

// readCodeSpan reads an explicit [startLine, endLine] region (clamped to the
// file), for evidence windows anchored on a function span rather than a single
// line. Line marks the reported line so render() keeps the `>` gutter. It
// returns nil under the same degrade-not-fail conditions as readCodeContext.
func readCodeSpan(filePath string, start, end, line int, roots ...string) *codeContext {
	if start <= 0 || end < start || line <= 0 {
		return nil
	}
	path := resolveSourcePath(filePath, roots...)
	if path == "" {
		return nil
	}
	all := globalSourceLineCache.fileLines(path)
	if all == nil || line > len(all) {
		return nil
	}
	if end > len(all) {
		end = len(all)
	}
	region := make([]string, 0, end-start+1)
	for _, l := range all[start-1 : end] {
		region = append(region, truncateSnippetLine(l))
	}
	return &codeContext{Path: path, StartLine: start, EndLine: end, Line: line, Lines: region}
}

// reasonLabel returns the context region's extraction reason for the header,
// defaulting to "local window" so a region that did not set one still renders a
// traceable label.
func (c *codeContext) reasonLabel() string {
	if c == nil {
		return "local window"
	}
	if c.Reason != "" {
		return c.Reason
	}
	return "local window"
}

// render produces a gutter-numbered C block with the finding line marked, in
// the compiler-diagnostic style developers already read fluently.
func (c *codeContext) render() string {
	if c == nil || len(c.Lines) == 0 {
		return ""
	}
	width := len(strconv.Itoa(c.EndLine))
	var b strings.Builder
	b.WriteString("```c\n")
	for i, text := range c.Lines {
		n := c.StartLine + i
		marker := " "
		if n == c.Line {
			marker = ">"
		}
		fmt.Fprintf(&b, "%s %*d | %s\n", marker, width, n, text)
	}
	b.WriteString("```\n")
	return b.String()
}

// text returns the region without gutters, for SARIF snippets.
func (c *codeContext) text() string {
	if c == nil {
		return ""
	}
	return strings.Join(c.Lines, "\n")
}

// SourceLineText returns the trimmed text of a single source line, so a report
// or re-review listing can embed the exact statement next to each finding. It
// lets the AI classifier verify the file:line directly from one read instead of
// issuing one source READ per candidate — the dominant wall-clock cost of a large
// scan. It uses the same process-wide file cache as readCodeContext, so a scan
// with thousands of findings still reads each source file once.
func SourceLineText(filePath string, line int, roots ...string) string {
	return sourceLineText(filePath, line, roots...)
}

// SourceWindowText renders a gutter-numbered ±ctx source window for one line.
// The re-review listing (`report --list-auto-confirmed`) uses it instead of the
// single-line SourceLineText: a machine finding's false-positive judgment
// ("the result IS checked", "the buffer is never used") needs the statement's
// neighbours, and a one-line snippet forces a source READ per re-review — the
// per-candidate cost the snippet exists to avoid. Reuses the same file cache.
// Returns "" when the window is disabled (ctx <= 0) or the file cannot be read.
func SourceWindowText(filePath string, line, ctx int, roots ...string) string {
	return readCodeContext(filePath, line, ctx, roots...).render()
}

// SourceSpanText renders a gutter-numbered [start, end] source span (clamped to
// the file), with `line` marked. It is the full-function source embed for the
// independent finding validation bundle: the validator re-reads the WHOLE
// enclosing function (guards, caller contracts, idioms) rather than a narrow
// ±N window, so counter-evidence outside the finding line is visible without a
// per-finding source READ. Reuses the same file cache. Returns "" when the span
// is empty or the file cannot be read.
func SourceSpanText(filePath string, start, end, line int, roots ...string) string {
	return readCodeSpan(filePath, start, end, line, roots...).render()
}

// SourceFunctionText renders the enclosing-function source span when the span
// is cheap (≤ MaxFunctionContextLines lines); a larger span returns "" so the
// caller falls back to a local window. It mirrors the candidate evidence files'
// L2 "cheap full function" policy and never truncates a function only to
// mislabel it complete.
func SourceFunctionText(filePath string, start, end, line int, roots ...string) string {
	if start <= 0 || end < start || line <= 0 || end-start+1 > MaxFunctionContextLines {
		return ""
	}
	return readCodeSpan(filePath, start, end, line, roots...).render()
}

// sourceLineText returns the trimmed text of a single source line, so the
// candidate-stage report can embed the exact dereference/access statement next
// to each candidate. Embedding it there lets the AI classifier verify the
// file:line directly from the report (one read) instead of issuing one source
// READ tool call per candidate — the dominant wall-clock cost of a large scan.
// It uses the same process-wide file cache as readCodeContext, so a scan with
// thousands of candidates still reads each source file once.
func sourceLineText(filePath string, line int, roots ...string) string {
	if line <= 0 {
		return ""
	}
	path := resolveSourcePath(filePath, roots...)
	if path == "" {
		return ""
	}
	lines := globalSourceLineCache.fileLines(path)
	if lines == nil || line > len(lines) {
		return ""
	}
	return strings.TrimSpace(lines[line-1])
}

// sourceLineTextRaw returns the exact, untrimmed text of one source line from
// the process-wide file cache, preserving leading indentation and character
// content. It is the SARIF region snippet source: a region that covers the
// whole line must render the line exactly as written, not trimmed. Returns ""
// when the file cannot be located/read or the line is out of range.
func sourceLineTextRaw(filePath string, line int, roots ...string) string {
	if line <= 0 {
		return ""
	}
	path := resolveSourcePath(filePath, roots...)
	if path == "" {
		return ""
	}
	lines := globalSourceLineCache.fileLines(path)
	if lines == nil || line > len(lines) {
		return ""
	}
	return lines[line-1]
}

// projectRootFromScanDir maps <root>/.codeagent/<product>/scans/<scan-id> back
// to <root>, so source files can be resolved from a scan directory alone
// without threading the project root through every call site.
func projectRootFromScanDir(scanDir string) string {
	if scanDir == "" {
		return ""
	}
	// scans/<scan-id> → scans → <product> → .codeagent → <root>
	root := scanDir
	for i := 0; i < 4; i++ {
		root = filepath.Dir(root)
	}
	if root == "." || root == string(filepath.Separator) {
		return ""
	}
	return root
}
