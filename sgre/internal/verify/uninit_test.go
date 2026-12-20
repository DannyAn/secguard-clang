//go:build !nosqlite

package verify

import (
	"context"
	"testing"

	"github.com/DannyAn/secguard-clang/internal/db"
)

func TestVerifyUninitStackUse(t *testing.T) {
	src := "int f(void) {\n    int x;\n    return x;\n}\n"
	s, path := setup(t, src)
	ctx := context.Background()
	file, _ := s.GetFileByPath(ctx, path)
	locID, err := s.InsertLocation(ctx, &db.Location{FileID: file.ID, Line: 3, Column: 12})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.InsertEvent(ctx, &db.SecurityEvent{EventType: "VALUE_USE", LocationID: locID,
		Properties: `{"variable":"x","origin":"stack_uninit","init_write":"none"}`}); err != nil {
		t.Fatal(err)
	}
	c := Claim{
		ClaimID: "uninit", VulnType: "uninit",
		Target: Target{File: path, Function: "f", Line: 3, Variable: "x", Statement: "return x;"},
	}
	res := New(s, path).Verify(ctx, &c)
	if res.State != StateVerified || res.Strength != StrengthConstraintChecked {
		t.Fatalf("uninit stack: state=%s strength=%s, want VERIFIED/CONSTRAINT_CHECKED; checks=%+v", res.State, res.Strength, res.Checks)
	}

	initSrc := "int f(void) {\n    int x = 1;\n    return x;\n}\n"
	s2, path2 := setup(t, initSrc)
	file2, _ := s2.GetFileByPath(ctx, path2)
	locID2, err := s2.InsertLocation(ctx, &db.Location{FileID: file2.ID, Line: 3, Column: 12})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s2.InsertEvent(ctx, &db.SecurityEvent{EventType: "VALUE_USE", LocationID: locID2,
		Properties: `{"variable":"x","origin":"stack_uninit","init_write":"none"}`}); err != nil {
		t.Fatal(err)
	}
	c2 := Claim{
		ClaimID: "uninit-initialized", VulnType: "uninit",
		Target: Target{File: path2, Function: "f", Line: 3, Variable: "x", Statement: "return x;"},
	}
	res2 := New(s2, path2).Verify(ctx, &c2)
	if res2.State != StateRefuted {
		t.Fatalf("uninit initialized: state=%s, want REFUTED; checks=%+v", res2.State, res2.Checks)
	}
}
