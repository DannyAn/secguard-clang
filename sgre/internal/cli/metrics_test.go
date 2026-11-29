package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/DannyAn/secguard-clang/internal/db"
)

// TestMetricsViewEndToEndTiming pins the end-to-end headline: it is the sum of
// the automated-analysis and AI-classification wall clocks, and the *_sec
// fields divide the millisecond values by 1000 exactly once (no double-divide,
// no scale mix).
func TestMetricsViewEndToEndTiming(t *testing.T) {
	r := &db.ScanRun{ScanID: "sc_test", DurationMs: 12_500, AIDurationMs: 7_500}
	v := metricsView(r)
	if v.EndToEndMs != 20_000 {
		t.Errorf("end_to_end_ms = %d, want 20000 (duration_ms + ai_duration_ms)", v.EndToEndMs)
	}
	if v.EndToEndSec != 20.0 {
		t.Errorf("end_to_end_sec = %v, want 20.0", v.EndToEndSec)
	}
	if v.DurationSec != 12.5 {
		t.Errorf("duration_sec = %v, want 12.5 (12500 ms / 1000)", v.DurationSec)
	}
	if v.AIDurationSec != 7.5 {
		t.Errorf("ai_duration_sec = %v, want 7.5 (7500 ms / 1000)", v.AIDurationSec)
	}

	// A scan whose AI stage has not run yet: end-to-end equals the automated
	// analysis alone, never a negative or NaN figure.
	v2 := metricsView(&db.ScanRun{ScanID: "sc_test", DurationMs: 3_000})
	if v2.EndToEndMs != 3_000 || v2.EndToEndSec != 3.0 {
		t.Errorf("no-AI end-to-end = %d/%v, want 3000/3.0", v2.EndToEndMs, v2.EndToEndSec)
	}
}

// TestMetricsViewReduction pins the convergence percentage and its clamp: a
// final count above the seed count must read 0%, never a negative percentage.
func TestMetricsViewReduction(t *testing.T) {
	v := metricsView(&db.ScanRun{SeedCount: 100, FinalCount: 25})
	if v.Candidates.ReductionPct != 75.0 {
		t.Errorf("reduction_pct = %v, want 75.0", v.Candidates.ReductionPct)
	}
	v2 := metricsView(&db.ScanRun{SeedCount: 10, FinalCount: 20})
	if v2.Candidates.ReductionPct != 0 {
		t.Errorf("reduction_pct = %v, want 0 (clamped)", v2.Candidates.ReductionPct)
	}
	if v3 := metricsView(&db.ScanRun{}); v3.Candidates.ReductionPct != 0 {
		t.Errorf("zero-seed reduction_pct = %v, want 0", v3.Candidates.ReductionPct)
	}
}

// TestMetricsViewFieldOrder pins the user-value ordering: the headline fields
// (scan identity, completion state, end-to-end time) must precede the raw
// volume fields, and the phase breakdown must follow pipeline execution order
// rather than alphabetical order.
func TestMetricsViewFieldOrder(t *testing.T) {
	data, err := json.Marshal(metricsView(&db.ScanRun{ScanID: "sc_test", DurationMs: 1000}))
	if err != nil {
		t.Fatal(err)
	}
	out := string(data)
	order := []string{
		`"scan_id"`,
		`"completion_state"`,
		`"end_to_end_ms"`,
		`"end_to_end_sec"`,
		`"duration_ms"`,
		`"phases_ms"`,
		`"candidates"`,
		`"report_bytes"`,
		`"evidence_bytes"`,
		`"tokens_est"`,
	}
	last := -1
	for _, key := range order {
		idx := strings.Index(out, key)
		if idx < 0 {
			t.Fatalf("field %s missing from metrics output:\n%s", key, out)
		}
		if idx <= last {
			t.Errorf("field %s must follow the higher-value field before it (idx %d <= %d)\n%s", key, idx, last, out)
		}
		last = idx
	}

	// The phase breakdown follows pipeline order: index → graph → detectors →
	// plan → report (alphabetical would put detectors first).
	phases := out[strings.Index(out, `"phases_ms"`):]
	plast := -1
	for _, key := range []string{`"index"`, `"graph"`, `"detectors"`, `"plan"`, `"report"`} {
		idx := strings.Index(phases, key)
		if idx < 0 {
			t.Fatalf("phase %s missing from phases_ms:\n%s", key, phases)
		}
		if idx <= plast {
			t.Errorf("phase %s out of pipeline order (idx %d <= %d)\n%s", key, idx, plast, phases)
		}
		plast = idx
	}
}
