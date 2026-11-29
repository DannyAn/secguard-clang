package evidence

import (
	"context"
	"io"
	"testing"

	"github.com/DannyAn/secguard-clang/internal/db"
	"github.com/DannyAn/secguard-clang/internal/graph"
	"github.com/DannyAn/secguard-clang/internal/indexer"
	"github.com/DannyAn/secguard-clang/internal/log"
	"github.com/DannyAn/secguard-clang/internal/parser"
	"github.com/DannyAn/secguard-clang/internal/planner"
)

func runBlockingWhileLockedDetector(t *testing.T, fixture string) db.Store {
	t.Helper()
	ctx := context.Background()
	store := db.NewTestStore(t)
	logger := log.New(io.Discard, log.LevelWarn)
	p := parser.NewParser()

	idx := indexer.NewIndexer(store, logger)
	if _, err := idx.Index(ctx, fixturePath(fixture)); err != nil {
		t.Fatalf("index failed for %s: %v", fixture, err)
	}

	d := NewBlockingWhileLockedDetector(store, p, logger)
	if _, err := d.Detect(ctx); err != nil {
		t.Fatalf("blocking_while_locked detect failed: %v", err)
	}
	return store
}

func runBlockingWhileLockedPipeline(t *testing.T, fixture string) *planner.PlanResult {
	t.Helper()
	ctx := context.Background()
	store := db.NewTestStore(t)
	logger := log.New(io.Discard, log.LevelWarn)
	p := parser.NewParser()

	idx := indexer.NewIndexer(store, logger)
	if _, err := idx.Index(ctx, fixturePath(fixture)); err != nil {
		t.Fatalf("index failed for %s: %v", fixture, err)
	}

	cg := graph.NewCallGraphBuilder(store, p, logger)
	if _, err := cg.Build(ctx); err != nil {
		t.Fatalf("call graph build failed: %v", err)
	}
	df := graph.NewDataFlowBuilder(store, p, logger)
	if _, err := df.Build(ctx); err != nil {
		t.Fatalf("data flow build failed: %v", err)
	}

	d := NewBlockingWhileLockedDetector(store, p, logger)
	if _, err := d.Detect(ctx); err != nil {
		t.Fatalf("blocking_while_locked detect failed: %v", err)
	}

	pl := planner.NewPlanner(store, p, logger)
	result, err := pl.Plan(ctx, "blocking-while-locked")
	if err != nil {
		t.Fatalf("plan failed: %v", err)
	}
	return result
}

func eventCountsByFunction(t *testing.T, store db.Store, eventType string) map[string]int {
	t.Helper()
	ctx := context.Background()
	events, err := store.ListEventsByType(ctx, eventType)
	if err != nil {
		t.Fatalf("list %s: %v", eventType, err)
	}
	counts := make(map[string]int)
	for _, e := range events {
		fn, err := store.GetFunctionByID(ctx, e.EntityID)
		if err != nil || fn == nil {
			t.Fatalf("resolve function %d: %v", e.EntityID, err)
		}
		counts[fn.Name]++
	}
	return counts
}

func TestBlockingWhileLockedDetector(t *testing.T) {
	store := runBlockingWhileLockedDetector(t, "tc193_blocking_while_locked.c")
	counts := eventCountsByFunction(t, store, "BLOCKING_WHILE_LOCKED")

	positive := []string{
		"bwl_recv_held",
		"bwl_trylock_success",
		"bwl_read_held",
		"bwl_system_held",
		"bwl_join_held",
		"bwl_poll_wait",
		"bwl_other_held",
	}
	for _, fn := range positive {
		if counts[fn] == 0 {
			t.Errorf("%s: expected a BLOCKING_WHILE_LOCKED event, got 0", fn)
		}
	}

	negative := []string{
		"bwl_recv_after_unlock",
		"bwl_recv_before_lock",
		"bwl_recv_nonblock",
		"bwl_trylock_failure",
		"bwl_cond_wait",
		"bwl_poll_zero",
		"bwl_different_lock",
	}
	for _, fn := range negative {
		if counts[fn] != 0 {
			t.Errorf("%s: expected 0 BLOCKING_WHILE_LOCKED events, got %d", fn, counts[fn])
		}
	}
}

func TestBlockingWhileLockedPlannerSuspected(t *testing.T) {
	result := runBlockingWhileLockedPipeline(t, "tc193_blocking_while_locked.c")
	if result.CandidateCount() == 0 {
		t.Fatalf("expected at least 1 blocking-while-locked candidate, got 0")
	}
	for _, c := range result.Candidates {
		if c.SuspicionLevel == "confirmed" {
			t.Errorf("blocking-while-locked must never be auto-confirmed (candidate %s/%s is confirmed)", c.Target.Function, c.APIName)
		}
	}
}
