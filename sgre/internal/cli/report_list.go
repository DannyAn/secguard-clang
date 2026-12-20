package cli

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/DannyAn/secguard-clang/internal/db"
	"github.com/DannyAn/secguard-clang/internal/planner"
	"github.com/DannyAn/secguard-clang/internal/report"
)

// runReportListAutoConfirmed handles `report --list-auto-confirmed`.
//
// --list-auto-confirmed emits the machine auto-confirmed findings as a JSON
// list for the AI agent to RE-REVIEW. This is the agent-native second-round
// review: the agent (not an external HTTP provider) applies its skill rules
// to each entry and writes verdicts back via `--review-json` (confirmed |
// dismissed), which maps a `dismissed` to a suppressed finding in result.sarif.
// Each entry carries the exact source statement (snippet) so the agent can
// judge the machine verdict without a per-finding source READ.
func runReportListAutoConfirmed(ctx context.Context, store db.Store, remaining []string) int {
	scanID := parseStringFlag(remaining, "scan-id")
	if scanID == "" {
		scanID, _ = store.GetLatestScanID(ctx)
	}
	// --type <kebab,...> scopes the list to one type's CWE set, so a subagent
	// re-reviews ONLY its own type's machine findings.
	var ruleIDs []string
	if typeFilter := parseStringFlag(remaining, "type"); typeFilter != "" {
		var types []string
		for _, vt := range strings.Split(typeFilter, ",") {
			if vt = strings.TrimSpace(vt); vt != "" {
				types = append(types, vt)
			}
		}
		var rerr error
		ruleIDs, rerr = planner.VulnTypesToRuleIDs(types)
		if rerr != nil {
			WriteErrorJSON(fmt.Sprintf("invalid --type filter: %v", rerr))
			return 1
		}
	}
	// --limit <n> bounds the batch so a large auto-confirmed set is pulled in
	// pages instead of overflowing the agent's context in one tool return.
	limit := parseIntFlag(remaining, "limit")
	if limit < 0 {
		limit = 0
	}
	findings, err := store.ListAutoConfirmedForReview(ctx, scanID, ruleIDs, limit)
	if err != nil {
		WriteErrorJSON(fmt.Sprintf("failed to list auto-confirmed findings: %v", err))
		return 1
	}
	cwd, _ := os.Getwd()
	out := make([]map[string]interface{}, 0, len(findings))
	for _, f := range findings {
		entry := map[string]interface{}{
			"id":      f.ID,
			"rule_id": f.RuleID,
			// vuln_type lets a Step 5.5 re-reviewer settle each row against the
			// RIGHT machine-proof premise (and its per-type count) without
			// reverse-mapping rule_id→type by hand — a multi-CWE type
			// (divide-by-zero's int_min_div → CWE-190) made that hand-mapping
			// wrong and burned the whole review turn re-deriving it.
			"vuln_type": f.VulnType,
			"file":      f.FilePath,
			"line":      f.LineNumber,
			"function":  f.FunctionName,
			"variable":  f.Variable,
			"summary":   f.Summary,
			"reasoning": f.Reasoning,
			"snippet":   report.SourceLineText(f.FilePath, f.LineNumber, cwd),
			// context is the ±CandidateContextLines window around the finding
			// (the same window the candidate evidence files and the validation
			// bundle use).
			// The false-positive judgment this listing feeds ("the result IS
			// checked", "the buffer is never used") needs the statement's
			// neighbours; a single-line snippet forced one source READ per
			// re-review, which is exactly the cost the snippet exists to
			// remove. Kept beside snippet (not replacing it) so a consumer
			// that only needs the statement still gets one line.
			"context": report.SourceWindowText(f.FilePath, f.LineNumber, report.CandidateContextLines, cwd),
		}
		// hint/facts carry the SAME distilled basis the initial
		// classification saw (Evidence Contract v2): the pipeline's hint
		// token sequence and the structured verdict facts persisted at
		// auto-confirm time. A re-reviewer holding only snippet+context
		// re-derived what the pipeline already knew — the round3 "getter
		// mistaken for an allocator" dismissals came exactly from there.
		hint, facts := autoConfirmBasis(f.Properties)
		if hint != "" {
			entry["hint"] = hint
		}
		if len(facts) > 0 {
			entry["facts"] = facts
		}
		out = append(out, entry)
	}
	_ = WriteJSON(map[string]interface{}{"findings": out, "count": len(out)})
	return 0
}

// runReportListValidation handles `report --list-validation`.
//
// --list-validation emits every confirmed finding — machine auto-confirmed AND
// AI triage-confirmed — that has no independent validation verdict yet, as a
// JSON list for the final validation stage ("AI 研判兜底"). Rows are ordered by
// severity (critical→high→medium→low, then id). --include-validated returns the
// full confirmed set instead, which is the stable selection parallel validators
// page through by offset; without it the selection shrinks as validators write,
// so offset pages would overlap or skip rows. Every row carries severity as part
// of the location identity. Unlike --list-auto-confirmed (bounded to the machine
// subset for the Step 5.5 premise re-review), this is the full final-validation
// selection set.
//
// Independence is STRUCTURAL, not just prompt-level: every entry carries ONLY
// the location identity (file/line/function/variable/origin) + the RAW
// enclosing-function source. There is NO first-round summary/reasoning, NO
// auto-confirm hint/facts, NO suspicion level, NO evidence fragments — so the
// validator physically cannot "re-walk" the pipeline's distilled evidence. It
// must derive its own defect hypothesis from the source, which is exactly the
// property that makes the manual "深度研判" pass eliminate false positives the
// triage left behind.
func runReportListValidation(ctx context.Context, store db.Store, remaining []string) int {
	scanID := parseStringFlag(remaining, "scan-id")
	if scanID == "" {
		scanID, _ = store.GetLatestScanID(ctx)
	}
	limit := parseIntFlag(remaining, "limit")
	if limit < 0 {
		limit = 0
	}
	offset := parseIntFlag(remaining, "offset")
	if offset < 0 {
		offset = 0
	}
	includeValidated := hasFlag(remaining, "include-validated")
	findings, total, err := store.ListConfirmedForValidation(ctx, scanID, limit, offset, includeValidated)
	if err != nil {
		WriteErrorJSON(fmt.Sprintf("failed to list findings for validation: %v", err))
		return 1
	}
	cwd, _ := os.Getwd()
	out := make([]map[string]interface{}, 0, len(findings))
	for _, f := range findings {
		entry := map[string]interface{}{
			"id":        f.ID,
			"rule_id":   f.RuleID,
			"vuln_type": f.VulnType,
			"severity":  f.Severity,
			"file":      f.FilePath,
			"line":      f.LineNumber,
			"function":  f.FunctionName,
			"variable":  f.Variable,
			"origin":    findingOrigin(f),
			"source":    validationSource(ctx, store, f, cwd),
		}
		out = append(out, entry)
	}
	_ = WriteJSON(map[string]interface{}{
		"findings":          out,
		"count":             len(out),
		"total":             total,
		"offset":            offset,
		"limit":             limit,
		"include_validated": includeValidated,
	})
	return 0
}

// validationSource embeds the RAW enclosing-function source for a finding, with
// a ±CandidateContextLines local-window fallback when the function span cannot
// be resolved or is too large. It deliberately embeds NO pipeline conclusion —
// only the code itself — so the validator derives its own hypothesis and can
// see guards/contracts outside the finding line that would overturn the
// first-pass verdict. The L2 "cheap full function" budget (≤
// report.MaxFunctionContextLines) bounds the bundle so an obvious finding is
// judged straight from the embedded source without a per-finding READ, while a
// huge function falls back to the local window instead of a function dump.
func validationSource(ctx context.Context, store db.Store, f *db.Finding, cwd string) string {
	if f.FunctionName != "" {
		if file, err := store.GetFileByPath(ctx, f.FilePath); err == nil && file != nil {
			if funcs, err := store.ListFunctionsByFile(ctx, file.ID); err == nil {
				for _, fn := range funcs {
					if fn.Name == f.FunctionName && fn.StartLine > 0 && fn.EndLine >= fn.StartLine {
						if s := report.SourceFunctionText(f.FilePath, fn.StartLine, fn.EndLine, f.LineNumber, cwd); s != "" {
							return s
						}
					}
				}
			}
		}
	}
	return report.SourceWindowText(f.FilePath, f.LineNumber, report.CandidateContextLines, cwd)
}

// findingOrigin labels a finding's first-pass verdict source for the validation
// bundle: "machine" for a pipeline auto-confirmed row, "ai" for an AI
// triage-confirmed row.
func findingOrigin(f *db.Finding) string {
	if f.Status == db.StatusAutoConfirmed {
		return "machine"
	}
	return "ai"
}

// runReportList handles `report --list`, the read-all-findings mode.
func runReportList(ctx context.Context, store db.Store, remaining []string) int {
	statusFilter := parseStringFlag(remaining, "status")
	scanID := parseStringFlag(remaining, "scan-id")

	var findings []*db.Finding
	var err error
	if scanID != "" {
		findings, err = store.ListFindingsByScanID(ctx, scanID)
	} else {
		findings, err = store.ListFindings(ctx)
	}
	if err != nil {
		WriteErrorJSON(fmt.Sprintf("failed to list findings: %v", err))
		return 1
	}
	// Filter by the post-A5 effective verdict, not the raw first-pass status, so
	// a reviewed finding is listed under its final verdict (consistent with the
	// audit report, SARIF, and suppression index).
	if statusFilter != "" {
		filtered := make([]*db.Finding, 0, len(findings))
		for _, f := range findings {
			if f.EffectiveStatus() == statusFilter {
				filtered = append(filtered, f)
			}
		}
		findings = filtered
	}

	type listItem struct {
		*db.Finding
		// VulnType and Variable shadow the embedded Finding fields so the output
		// schema is FIXED: vuln_type comes from the finding's own attribution
		// (not re-derived from rule_id), and variable is always present ("" when
		// absent) so a consumer never hits a KeyError (P2-12).
		VulnType string `json:"vuln_type"`
		Variable string `json:"variable"`
		// EffectiveStatus is the post-review binary verdict the --status filter
		// matched on, so a row whose raw status is still auto-confirmed but whose
		// review_status=dismissed does not mislead a consumer into reading it as a
		// machine-confirmed defect.
		EffectiveStatus string `json:"effective_status"`
	}
	items := make([]listItem, 0, len(findings))
	for _, f := range findings {
		vt := f.VulnType
		if vt == "" {
			vt = planner.TypeForCWE(f.RuleID)
		}
		items = append(items, listItem{Finding: f, VulnType: vt, Variable: f.Variable, EffectiveStatus: f.EffectiveStatus()})
	}
	// Stable envelope regardless of whether the list is empty: the bare-array
	// shape a non-empty result used to emit broke consumers that read
	// {"count":N,"findings":[...]} when empty (and vice-versa).
	out := map[string]interface{}{
		"count":    len(items),
		"findings": items,
	}
	if len(items) == 0 {
		out["message"] = "no findings in database; run 'secguard report --write ...' to persist findings after classifying candidates"
	}
	_ = WriteJSON(out)
	return 0
}
