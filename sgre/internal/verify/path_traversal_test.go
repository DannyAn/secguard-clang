//go:build !nosqlite

package verify

import (
	"context"
	"testing"

	"github.com/DannyAn/secguard-clang/internal/db"
)

func TestVerifyPathTraversalArgument(t *testing.T) {
	src := "int f(char *path) {\n    FILE *fp = fopen(path, \"r\");\n    return fp != 0;\n}\n"
	s, path := setup(t, src)
	ctx := context.Background()
	file, _ := s.GetFileByPath(ctx, path)
	locID, err := s.InsertLocation(ctx, &db.Location{FileID: file.ID, Line: 2, Column: 5})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.InsertEvent(ctx, &db.SecurityEvent{EventType: "PATH_TRAVERSAL", LocationID: locID,
		Properties: `{"function":"fopen","path":"path","category":"path_traversal"}`}); err != nil {
		t.Fatal(err)
	}
	c := Claim{
		ClaimID: "path", VulnType: "path-traversal",
		Target: Target{File: path, Function: "f", Line: 2, Variable: "fopen", Statement: `FILE *fp = fopen(path, "r");`},
	}
	res := New(s, path).Verify(ctx, &c)
	if res.State != StateVerified || res.Strength != StrengthConstraintChecked {
		t.Fatalf("path traversal: state=%s strength=%s, want VERIFIED/CONSTRAINT_CHECKED; checks=%+v", res.State, res.Strength, res.Checks)
	}

	literalSrc := "int f(void) {\n    FILE *fp = fopen(\"/tmp/x\", \"r\");\n    return fp != 0;\n}\n"
	s2, path2 := setup(t, literalSrc)
	file2, _ := s2.GetFileByPath(ctx, path2)
	locID2, err := s2.InsertLocation(ctx, &db.Location{FileID: file2.ID, Line: 2, Column: 5})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s2.InsertEvent(ctx, &db.SecurityEvent{EventType: "PATH_TRAVERSAL", LocationID: locID2,
		Properties: `{"function":"fopen","path":"\"/tmp/x\"","category":"path_traversal"}`}); err != nil {
		t.Fatal(err)
	}
	c2 := Claim{
		ClaimID: "path-literal", VulnType: "path-traversal",
		Target: Target{File: path2, Function: "f", Line: 2, Variable: "fopen", Statement: `FILE *fp = fopen("/tmp/x", "r");`},
	}
	res2 := New(s2, path2).Verify(ctx, &c2)
	if res2.State != StateRefuted {
		t.Fatalf("path literal: state=%s, want REFUTED; checks=%+v", res2.State, res2.Checks)
	}
}
