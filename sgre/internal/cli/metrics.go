package cli

import (
	"context"
	"fmt"
	"math"

	"github.com/DannyAn/secguard-clang/internal/db"
)

// renderScanMetrics returns the plain-key scan metrics map written into the
// `secguard scan` stdout envelope. Durations are milliseconds; candidate counts
// are raw, so the reduction % stays a read-time derivation rather than a stored
// number the team cannot re-derive. duration_ms is the AUTOMATED-ANALYSIS wall
// clock only (index+graph+detectors+convergence+auto-confirm) — it never
// includes the AI Agent classification stage, which the orchestrator runs
// afterwards. duration_scope states that so "scan took 10 minutes" is never
// mistaken for the end-to-end 3-4 hours. Note the label says "analysis", not
// "pipeline": the pipeline also spans the AI Agent, so borrowing that word for a
// binary-only time figure would conflate a structure with a duration.
func renderScanMetrics(r *db.ScanRun) map[string]interface{} {
	return map[string]interface{}{
		"duration_ms":       r.DurationMs,
		"ai_duration_ms":    r.AIDurationMs,
		"duration_scope":    "automated-analysis (index+graph+detectors+convergence+auto-confirm), excludes AI Agent classification",
		"index_ms":          r.IndexMs,
		"graph_ms":          r.GraphMs,
		"detectors_ms":      r.DetectorsMs,
		"plan_ms":           r.PlanMs,
		"report_ms":         r.ReportMs,
		"files_indexed":     r.FilesIndexed,
		"functions_indexed": r.FunctionsIndexed,
		"seed_count":        r.SeedCount,
		"final_count":       r.FinalCount,
		"report_bytes":      r.ReportBytes,
		"evidence_bytes":    r.EvidenceBytes,
	}
}

// runMetricsCmd prints the scan-level performance/convergence summary recorded
// by `secguard scan`. It reads the latest scan by default; --scan-id selects a
// specific one; --all lists recent runs (newest first). The output is JSON on
// stdout, matching every other secguard command.
func runMetricsCmd(ctx context.Context, args []string) int {
	dbPath, dbExplicit, remaining := parseDBFlag(args)
	dbPath, found := resolveExistingDBPath(dbExplicit, dbPath)
	if !found {
		WriteErrorJSON("no sgre.db found; run 'secguard scan <path>' first")
		return 1
	}

	scanID := parseStringFlag(remaining, "scan-id")
	listAll := hasFlag(remaining, "all") || hasFlag(remaining, "list")

	store, err := openStore(ctx, dbPath)
	if err != nil {
		WriteErrorJSON(fmt.Sprintf("failed to open database: %v", err))
		return 1
	}
	defer store.Close()

	if listAll {
		runs, err := store.ListScanRuns(ctx, 100)
		if err != nil {
			WriteErrorJSON(fmt.Sprintf("failed to list scan runs: %v", err))
			return 1
		}
		out := make([]scanMetricsView, 0, len(runs))
		for _, r := range runs {
			out = append(out, metricsView(r))
		}
		_ = WriteJSON(out)
		return 0
	}

	if scanID == "" {
		latest, lerr := store.GetLatestScanID(ctx)
		if lerr != nil {
			WriteErrorJSON(fmt.Sprintf("failed to get latest scan_id: %v", lerr))
			return 1
		}
		scanID = latest
	}
	if scanID == "" {
		WriteErrorJSON("no scan metrics found; run 'secguard scan <path>' first or pass --scan-id")
		return 1
	}
	run, err := store.GetScanRun(ctx, scanID)
	if err != nil {
		WriteErrorJSON(fmt.Sprintf("failed to get scan run: %v", err))
		return 1
	}
	if run == nil {
		WriteErrorJSON(fmt.Sprintf("scan %q has no metrics row (it may predate scan metrics, or be a diff/pr review); run 'secguard scan <path>' to record one", scanID))
		return 1
	}
	view := metricsView(run)
	if stats, err := store.ListSettlementStatsByScan(ctx, scanID); err == nil && len(stats) > 0 {
		aiStage := settlementAIStageMetrics(stats, run.AIDurationMs, run.AIDurationSource)
		view.AIStage = aiStage
		// When the persisted AI duration is absent but the engine self-measured
		// one from settlement timestamps, recompute the end-to-end total so the
		// headline figure never undercounts the AI stage.
		if run.AIDurationMs <= 0 {
			if measured, ok := aiStage["ai_duration_ms"].(int64); ok && measured > 0 {
				view.EndToEndMs = run.DurationMs + measured
				view.EndToEndSec = round1(float64(view.EndToEndMs) / 1000)
			}
		}
	}
	_ = WriteJSON(view)
	return 0
}

// phaseDurations is the per-phase wall-clock breakdown, keyed in pipeline
// execution order (index → graph → detectors → plan → report) so a reader sees
// where the time went in the order it was actually spent, not alphabetically.
type phaseDurations struct {
	Index     int64 `json:"index"`
	Graph     int64 `json:"graph"`
	Detectors int64 `json:"detectors"`
	Plan      int64 `json:"plan"`
	Report    int64 `json:"report"`
}

// candidateReduction is the raw→converged candidate reduction. seed_count and
// final_count are the stored counts; reduction_pct is derived at read time so
// the team can always re-derive it instead of trusting a pre-cooked percentage.
type candidateReduction struct {
	SeedCount    int     `json:"seed_count"`
	FinalCount   int     `json:"final_count"`
	ReductionPct float64 `json:"reduction_pct"`
}

// scanMetricsView is the ordered `secguard metrics` payload. The field order is
// the user-value order: identity and status first, then the end-to-end wall
// clock (the headline figure the issue asked for), the automated-vs-AI split
// and per-phase breakdown, the convergence reduction, and finally scale and
// output volume. Field order matters — encoding/json preserves struct field
// order, whereas a map would sort keys alphabetically and bury the headline
// numbers under ai_duration_* / completion_state.
type scanMetricsView struct {
	ScanID           string             `json:"scan_id"`
	CompletionState  string             `json:"completion_state"`
	EndToEndMs       int64              `json:"end_to_end_ms"`
	EndToEndSec      float64            `json:"end_to_end_sec"`
	DurationMs       int64              `json:"duration_ms"`
	DurationSec      float64            `json:"duration_sec"`
	AIDurationMs     int64              `json:"ai_duration_ms"`
	AIDurationSec    float64            `json:"ai_duration_sec"`
	DurationScope    string             `json:"duration_scope"`
	PhasesMs         phaseDurations     `json:"phases_ms"`
	Candidates       candidateReduction `json:"candidates"`
	FilesIndexed     int                `json:"files_indexed"`
	FunctionsIndexed int                `json:"functions_indexed"`
	ReportBytes      int64              `json:"report_bytes"`
	EvidenceBytes    int64              `json:"evidence_bytes"`
	// TokensEst is a read-time estimate of the AI's input volume, not a measured
	// LLM billing figure: the agent has no token meter in the Go pipeline, so it
	// is approximated as bytes ÷ 4. Only the bytes are stored; the estimate is
	// derived here so it is never mistaken for a fact.
	TokensEst int64       `json:"tokens_est"`
	AIStage   interface{} `json:"ai_stage,omitempty"`
}

// metricsView renders one scan run for `secguard metrics`: the raw fields plus
// read-time derived values (seconds, end-to-end total, phase breakdown,
// candidate reduction %) that are easier for a person to read than bare
// millisecond counts. Every duration is stored in MILLISECONDS and divided by
// 1000 exactly once for the *_sec fields, so no unit ever mixes scales.
//
// end_to_end_ms = duration_ms + ai_duration_ms (automated analysis + AI
// classification). When ai_duration_ms is 0 — the AI stage has not run or was
// not measured — end_to_end_ms equals duration_ms; completion_state tells the
// reader whether that is the whole story or an AI stage is still pending.
func metricsView(r *db.ScanRun) scanMetricsView {
	reduction := 0.0
	if r.SeedCount > 0 {
		reduction = float64(r.SeedCount-r.FinalCount) / float64(r.SeedCount) * 100
		if reduction < 0 {
			reduction = 0
		}
	}
	endToEndMs := r.DurationMs + r.AIDurationMs
	return scanMetricsView{
		ScanID:          r.ScanID,
		CompletionState: r.CompletionState,
		EndToEndMs:      endToEndMs,
		EndToEndSec:     round1(float64(endToEndMs) / 1000),
		DurationMs:      r.DurationMs,
		DurationSec:     round1(float64(r.DurationMs) / 1000),
		AIDurationMs:    r.AIDurationMs,
		AIDurationSec:   round1(float64(r.AIDurationMs) / 1000),
		DurationScope:   "automated-analysis (index+graph+detectors+convergence+auto-confirm), excludes AI Agent classification",
		PhasesMs: phaseDurations{
			Index:     r.IndexMs,
			Graph:     r.GraphMs,
			Detectors: r.DetectorsMs,
			Plan:      r.PlanMs,
			Report:    r.ReportMs,
		},
		Candidates: candidateReduction{
			SeedCount:    r.SeedCount,
			FinalCount:   r.FinalCount,
			ReductionPct: round1(reduction),
		},
		FilesIndexed:     r.FilesIndexed,
		FunctionsIndexed: r.FunctionsIndexed,
		ReportBytes:      r.ReportBytes,
		EvidenceBytes:    r.EvidenceBytes,
		TokensEst:        int64(float64(r.ReportBytes+r.EvidenceBytes) / 4),
	}
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}
