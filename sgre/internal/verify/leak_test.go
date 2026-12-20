//go:build !nosqlite

package verify

import (
	"context"
	"testing"

	"github.com/DannyAn/secguard-clang/internal/db"
)

func TestVerifyDefiniteLeakPaths(t *testing.T) {
	memSrc := "int f(void) {\n    void *p = malloc(8);\n    return 0;\n}\n"
	s, path := setup(t, memSrc)
	ctx := context.Background()
	file, _ := s.GetFileByPath(ctx, path)
	locID, err := s.InsertLocation(ctx, &db.Location{FileID: file.ID, Line: 2, Column: 5})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.InsertEvent(ctx, &db.SecurityEvent{EventType: "MEMORY_ALLOC", LocationID: locID,
		Properties: `{"variable":"p","origin":"malloc","api":"malloc","definite":"true","escape_kind":""}`}); err != nil {
		t.Fatal(err)
	}
	c := Claim{
		ClaimID: "mem-leak", VulnType: "memory-leak",
		Target: Target{File: path, Function: "f", Line: 2, Variable: "p", Statement: "void *p = malloc(8);"},
	}
	res := New(s, path).Verify(ctx, &c)
	if res.State != StateVerified || res.Strength != StrengthConstraintChecked {
		t.Fatalf("memory leak: state=%s strength=%s, want VERIFIED/CONSTRAINT_CHECKED; checks=%+v", res.State, res.Strength, res.Checks)
	}

	resSrc := "int f(void) {\n    int fd = open(\"x\", 0);\n    return 0;\n}\n"
	s2, path2 := setup(t, resSrc)
	file2, _ := s2.GetFileByPath(ctx, path2)
	locID2, err := s2.InsertLocation(ctx, &db.Location{FileID: file2.ID, Line: 2, Column: 5})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s2.InsertEvent(ctx, &db.SecurityEvent{EventType: "RESOURCE_ACQUIRE", LocationID: locID2,
		Properties: `{"variable":"fd","origin":"resource_acquire","definite":"true","escape_kind":""}`}); err != nil {
		t.Fatal(err)
	}
	c2 := Claim{
		ClaimID: "res-leak", VulnType: "resource-leak",
		Target: Target{File: path2, Function: "f", Line: 2, Variable: "fd", Statement: `int fd = open("x", 0);`},
	}
	res2 := New(s2, path2).Verify(ctx, &c2)
	if res2.State != StateVerified || res2.Strength != StrengthConstraintChecked {
		t.Fatalf("resource leak: state=%s strength=%s, want VERIFIED/CONSTRAINT_CHECKED; checks=%+v", res2.State, res2.Strength, res2.Checks)
	}
}
