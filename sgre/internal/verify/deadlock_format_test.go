//go:build !nosqlite

package verify

import (
	"context"
	"testing"

	"github.com/DannyAn/secguard-clang/internal/db"
)

func TestVerifyDeadlockCycle(t *testing.T) {
	src := "int f(void) {\n    lock(A);\n}\n"
	s, path := setup(t, src)
	ctx := context.Background()
	file, _ := s.GetFileByPath(ctx, path)
	locID, err := s.InsertLocation(ctx, &db.Location{FileID: file.ID, Line: 2, Column: 5})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.InsertEvent(ctx, &db.SecurityEvent{EventType: "DEADLOCK", LocationID: locID,
		Properties: `{"mutex_a":"A","mutex_b":"B","cycle":"A->B->A","category":"deadlock"}`}); err != nil {
		t.Fatal(err)
	}
	a, err := s.GetOrCreateGraphNode(ctx, "mutex", 0, `{"name":"A"}`)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.GetOrCreateGraphNode(ctx, "mutex", 0, `{"name":"B"}`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.InsertGraphEdge(ctx, &db.GraphEdge{SrcID: a, DstID: b, EdgeType: "LOCK_ORDER", Properties: `{"function":"f","line":2}`}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.InsertGraphEdge(ctx, &db.GraphEdge{SrcID: b, DstID: a, EdgeType: "LOCK_ORDER", Properties: `{"function":"f","line":2}`}); err != nil {
		t.Fatal(err)
	}
	c := Claim{
		ClaimID: "deadlock", VulnType: "deadlock",
		Target: Target{File: path, Function: "f", Line: 2, Variable: "A", Statement: "lock(A);"},
	}
	res := New(s, path).Verify(ctx, &c)
	if res.State != StateVerified || res.Strength != StrengthConstraintChecked {
		t.Fatalf("deadlock: state=%s strength=%s, want VERIFIED/CONSTRAINT_CHECKED; checks=%+v", res.State, res.Strength, res.Checks)
	}
	for _, chk := range res.Checks {
		if chk.Kind == "deadlock_cycle" && chk.Status != CheckPass {
			t.Fatalf("deadlock_cycle=%s, want pass; reason=%s", chk.Status, chk.Reason)
		}
	}

	// Drop the return edge: the event is still readable, but the persisted
	// graph no longer backs the cycle, so the defect claim is refuted.
	if _, err := s.DB().ExecContext(ctx, `DELETE FROM graph_edges WHERE edge_type = 'LOCK_ORDER' AND src_id = ? AND dst_id = ?`, b, a); err != nil {
		t.Fatal(err)
	}
	c.ClaimID = "deadlock-missing"
	res = New(s, path).Verify(ctx, &c)
	if res.State != StateRefuted {
		t.Fatalf("deadlock missing edge: state=%s, want REFUTED; checks=%+v", res.State, res.Checks)
	}
}

func TestVerifyFormatStringArgument(t *testing.T) {
	src := "int f(char *fmt) {\n    printf(fmt);\n}\n"
	s, path := setup(t, src)
	ctx := context.Background()
	file, _ := s.GetFileByPath(ctx, path)
	locID, err := s.InsertLocation(ctx, &db.Location{FileID: file.ID, Line: 2, Column: 5})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.InsertEvent(ctx, &db.SecurityEvent{EventType: "FORMAT_STRING", LocationID: locID,
		Properties: `{"function":"printf","format_arg":"fmt","expression":"printf(fmt)","category":"format_string"}`}); err != nil {
		t.Fatal(err)
	}
	c := Claim{
		ClaimID: "fmt", VulnType: "format-string",
		Target: Target{File: path, Function: "f", Line: 2, Variable: "fmt", Statement: "printf(fmt);"},
	}
	res := New(s, path).Verify(ctx, &c)
	if res.State != StateVerified || res.Strength != StrengthConstraintChecked {
		t.Fatalf("format string: state=%s strength=%s, want VERIFIED/CONSTRAINT_CHECKED; checks=%+v", res.State, res.Strength, res.Checks)
	}
	for _, chk := range res.Checks {
		if chk.Kind == "format_string_arg" && chk.Status != CheckPass {
			t.Fatalf("format_string_arg=%s, want pass; reason=%s", chk.Status, chk.Reason)
		}
	}

	literalSrc := "int f(void) {\n    printf(\"hello\");\n}\n"
	s2, path2 := setup(t, literalSrc)
	file2, _ := s2.GetFileByPath(ctx, path2)
	locID2, err := s2.InsertLocation(ctx, &db.Location{FileID: file2.ID, Line: 2, Column: 5})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s2.InsertEvent(ctx, &db.SecurityEvent{EventType: "FORMAT_STRING", LocationID: locID2,
		Properties: `{"function":"printf","format_arg":"\"hello\"","expression":"printf(\"hello\")","category":"format_string"}`}); err != nil {
		t.Fatal(err)
	}
	c2 := Claim{
		ClaimID: "fmt-literal", VulnType: "format-string",
		Target: Target{File: path2, Function: "f", Line: 2, Variable: "printf", Statement: `printf("hello");`},
	}
	res2 := New(s2, path2).Verify(ctx, &c2)
	if res2.State != StateRefuted {
		t.Fatalf("format literal: state=%s, want REFUTED; checks=%+v", res2.State, res2.Checks)
	}
}

func TestVerifyHardcodedSecretLiteral(t *testing.T) {
	src := "int f(void) {\n    const char *password = \"hunter2\";\n    return 0;\n}\n"
	s, path := setup(t, src)
	ctx := context.Background()
	file, _ := s.GetFileByPath(ctx, path)
	locID, err := s.InsertLocation(ctx, &db.Location{FileID: file.ID, Line: 2, Column: 5})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.InsertEvent(ctx, &db.SecurityEvent{EventType: "HARDCODED_SECRET", LocationID: locID,
		Properties: `{"variable":"password","value":"hunter2","category":"hardcoded_secret"}`}); err != nil {
		t.Fatal(err)
	}
	c := Claim{
		ClaimID: "secret", VulnType: "hardcoded-secret",
		Target: Target{File: path, Function: "f", Line: 2, Variable: "password", Statement: `const char *password = "hunter2";`},
	}
	res := New(s, path).Verify(ctx, &c)
	if res.State != StateVerified || res.Strength != StrengthConstraintChecked {
		t.Fatalf("hardcoded secret: state=%s strength=%s, want VERIFIED/CONSTRAINT_CHECKED; checks=%+v", res.State, res.Strength, res.Checks)
	}

	noLiteralSrc := "int f(void) {\n    int x = 1;\n}\n"
	s2, path2 := setup(t, noLiteralSrc)
	file2, _ := s2.GetFileByPath(ctx, path2)
	locID2, err := s2.InsertLocation(ctx, &db.Location{FileID: file2.ID, Line: 2, Column: 5})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s2.InsertEvent(ctx, &db.SecurityEvent{EventType: "HARDCODED_SECRET", LocationID: locID2,
		Properties: `{"variable":"password","value":"hunter2","category":"hardcoded_secret"}`}); err != nil {
		t.Fatal(err)
	}
	c2 := Claim{
		ClaimID: "secret-no-literal", VulnType: "hardcoded-secret",
		Target: Target{File: path2, Function: "f", Line: 2, Variable: "password", Statement: "int x = 1;"},
	}
	res2 := New(s2, path2).Verify(ctx, &c2)
	if res2.State != StateRefuted {
		t.Fatalf("hardcoded secret without literal: state=%s, want REFUTED; checks=%+v", res2.State, res2.Checks)
	}
}
