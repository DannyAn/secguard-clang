//go:build !nosqlite

package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/DannyAn/secguard-clang/internal/db"
)

func checksumHex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// TestVerifyCmdEndToEnd drives `secguard verify` from a claim file to a
// deterministic result envelope, proving the Shadow Mode entry point works
// without touching findings.validation_status or the export gate.
func TestVerifyCmdEndToEnd(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	src := "int f(int *p) {\n    if (p == NULL) return -1;\n    return *p;\n}\n"
	srcPath := filepath.Join(root, "a.c")
	if err := os.WriteFile(srcPath, []byte(src), 0644); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(root, "test.db")
	d, err := db.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	s := db.NewStore(d)
	fileID, _ := s.InsertFile(ctx, &db.File{Path: srcPath, Checksum: checksumHex([]byte(src)), LOC: 4})
	fnID, _ := s.InsertFunction(ctx, &db.Function{FileID: fileID, Name: "f", StartLine: 1, EndLine: 4})
	_, _ = s.InsertVariable(ctx, &db.Variable{FunctionID: fnID, Name: "p", IsPointer: true})
	s.Close()

	claimFile := filepath.Join(root, "claim.json")
	claim := map[string]interface{}{
		"claim_id":  "c1",
		"vuln_type": "null-deref",
		"target": map[string]interface{}{
			"file":      srcPath,
			"function":  "f",
			"line":      3,
			"variable":  "p",
			"statement": "return *p;",
		},
	}
	data, _ := json.Marshal(claim)
	if err := os.WriteFile(claimFile, data, 0644); err != nil {
		t.Fatal(err)
	}

	stdout, _, exitCode := captureOutput(func() int {
		return runVerifyCmd(ctx, []string{"--db", dbPath, "--claim", claimFile})
	})
	if exitCode != 0 {
		t.Fatalf("verify failed: %s", stdout)
	}
	var out struct {
		Count   int `json:"count"`
		Results []struct {
			State string `json:"state"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("verify response is not JSON: %s", stdout)
	}
	if out.Count != 1 || len(out.Results) != 1 || out.Results[0].State != "VERIFIED" {
		t.Fatalf("unexpected verify result: %s", stdout)
	}
}
