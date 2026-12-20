//go:build !nosqlite

package verify

import (
	"context"
	"testing"

	"github.com/DannyAn/secguard-clang/internal/db"
)

func TestVerifyInvalidFreeArgument(t *testing.T) {
	src := "int f(void) {\n    int a[4];\n    free(a);\n}\n"
	s, path := setup(t, src)
	ctx := context.Background()
	file, _ := s.GetFileByPath(ctx, path)
	locID, err := s.InsertLocation(ctx, &db.Location{FileID: file.ID, Line: 3, Column: 5})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.InsertEvent(ctx, &db.SecurityEvent{EventType: "INVALID_FREE", LocationID: locID,
		Properties: `{"variable":"a","category":"free_stack_object","expression":"free(a)","pointee_kind":"stack"}`}); err != nil {
		t.Fatal(err)
	}
	c := Claim{
		ClaimID: "invalid-free", VulnType: "invalid-free",
		Target: Target{File: path, Function: "f", Line: 3, Variable: "a", Statement: "free(a);"},
	}
	res := New(s, path).Verify(ctx, &c)
	if res.State != StateVerified || res.Strength != StrengthConstraintChecked {
		t.Fatalf("invalid free: state=%s strength=%s, want VERIFIED/CONSTRAINT_CHECKED; checks=%+v", res.State, res.Strength, res.Checks)
	}

	fakeSrc := "int f(void) {\n    int a[4];\n    free(0);\n}\n"
	s2, path2 := setup(t, fakeSrc)
	file2, _ := s2.GetFileByPath(ctx, path2)
	locID2, err := s2.InsertLocation(ctx, &db.Location{FileID: file2.ID, Line: 3, Column: 5})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s2.InsertEvent(ctx, &db.SecurityEvent{EventType: "INVALID_FREE", LocationID: locID2,
		Properties: `{"variable":"a","category":"free_stack_object","expression":"free(a)","pointee_kind":"stack"}`}); err != nil {
		t.Fatal(err)
	}
	c2 := Claim{
		ClaimID: "invalid-free-fake", VulnType: "invalid-free",
		Target: Target{File: path2, Function: "f", Line: 3, Variable: "a", Statement: "free(0);"},
	}
	res2 := New(s2, path2).Verify(ctx, &c2)
	if res2.State != StateRefuted {
		t.Fatalf("invalid free fake: state=%s, want REFUTED; checks=%+v", res2.State, res2.Checks)
	}
}
