//go:build !nosqlite

package verify

import (
	"context"
	"testing"

	"github.com/DannyAn/secguard-clang/internal/db"
)

func TestVerifyRaceSharedAccessGraph(t *testing.T) {
	src := "int f(void) {\n    int x = 0;\n    return x;\n}\n"
	s, path := setup(t, src)
	ctx := context.Background()
	file, _ := s.GetFileByPath(ctx, path)
	locID, err := s.InsertLocation(ctx, &db.Location{FileID: file.ID, Line: 2, Column: 5})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.InsertEvent(ctx, &db.SecurityEvent{EventType: "RACE_CONDITION", LocationID: locID,
		Properties: `{"variable":"x","category":"shared_data_race","thread_functions":"t1,t2","thread_instances":"2"}`}); err != nil {
		t.Fatal(err)
	}
	t1, err := s.GetOrCreateGraphNode(ctx, "function", 1, `{"name":"t1"}`)
	if err != nil {
		t.Fatal(err)
	}
	t2, err := s.GetOrCreateGraphNode(ctx, "function", 2, `{"name":"t2"}`)
	if err != nil {
		t.Fatal(err)
	}
	g, err := s.GetOrCreateGraphNode(ctx, "global_var", 0, `{"name":"x"}`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.InsertGraphEdge(ctx, &db.GraphEdge{SrcID: t1, DstID: g, EdgeType: "GLOBAL_ACCESS", Properties: `{"access":"write"}`}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.InsertGraphEdge(ctx, &db.GraphEdge{SrcID: t2, DstID: g, EdgeType: "GLOBAL_ACCESS", Properties: `{"access":"read"}`}); err != nil {
		t.Fatal(err)
	}
	c := Claim{
		ClaimID: "race", VulnType: "race-condition",
		Target: Target{File: path, Function: "f", Line: 2, Variable: "x", Statement: "int x = 0;"},
	}
	res := New(s, path).Verify(ctx, &c)
	if res.State != StateVerified || res.Strength != StrengthConstraintChecked {
		t.Fatalf("race: state=%s strength=%s, want VERIFIED/CONSTRAINT_CHECKED; checks=%+v", res.State, res.Strength, res.Checks)
	}

	// Both threads only read the global: no write means no data race.
	if _, err := s.DB().ExecContext(ctx, `UPDATE graph_edges SET properties = '{"access":"read"}' WHERE edge_type = 'GLOBAL_ACCESS' AND src_id = ?`, t1); err != nil {
		t.Fatal(err)
	}
	c.ClaimID = "race-read-only"
	res = New(s, path).Verify(ctx, &c)
	if res.State != StateRefuted {
		t.Fatalf("race read-only: state=%s, want REFUTED; checks=%+v", res.State, res.Checks)
	}
}
