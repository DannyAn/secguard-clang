package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/DannyAn/secguard-clang/internal/db"
	"github.com/DannyAn/secguard-clang/internal/verify"
)

// runVerifyCmd handles `secguard verify`. It is the Shadow Mode entry point of
// the Independent Verification Kernel: it reads one or more structured Claims,
// verifies each against the authoritative SGRE facts (re-read from the database
// and the source files), and writes a deterministic VerificationResult — without
// touching findings.validation_status or the export gate. The AI is not involved.
func runVerifyCmd(ctx context.Context, args []string) int {
	dbPath, dbExplicit, remaining := parseDBFlag(args)
	claimPath := parseStringFlag(remaining, "claim")
	if claimPath == "" {
		claimPath = parseStringFlag(remaining, "claim-file")
	}

	var data []byte
	var err error
	if claimPath == "" || claimPath == "-" {
		data, err = io.ReadAll(os.Stdin)
	} else {
		data, err = os.ReadFile(claimPath)
	}
	if err != nil {
		WriteErrorJSON(fmt.Sprintf("failed to read claim input: %v", err))
		return 1
	}

	claims, err := parseClaims(data)
	if err != nil {
		WriteErrorJSON(fmt.Sprintf("failed to parse claims: %v", err))
		return 1
	}

	dbPath, found := resolveExistingDBPath(dbExplicit, dbPath)
	if !found {
		WriteErrorJSON("no sgre.db found; run 'secguard scan <path>' first")
		return 1
	}
	d, err := db.OpenReadOnly(ctx, dbPath)
	if err != nil {
		WriteErrorJSON(fmt.Sprintf("failed to open database: %v", err))
		return 1
	}
	defer d.Close()

	cwd, _ := os.Getwd()
	verifier := verify.New(db.NewStore(d), cwd)

	results := make([]verify.Result, 0, len(claims))
	tally := map[verify.State]int{}
	for _, c := range claims {
		res := verifier.Verify(ctx, &c)
		tally[res.State]++
		results = append(results, res)
	}

	_ = WriteJSON(map[string]interface{}{
		"results": results,
		"count":   len(results),
		"tally": map[string]int{
			string(verify.StateVerified):    tally[verify.StateVerified],
			string(verify.StateRefuted):     tally[verify.StateRefuted],
			string(verify.StateUnknown):     tally[verify.StateUnknown],
			string(verify.StateUnsupported): tally[verify.StateUnsupported],
			string(verify.StateError):       tally[verify.StateError],
		},
	})
	return 0
}

// parseClaims accepts either a single claim object or a JSON array of claims.
func parseClaims(data []byte) ([]verify.Claim, error) {
	trimmed := data
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var claims []verify.Claim
		if err := json.Unmarshal(trimmed, &claims); err != nil {
			return nil, err
		}
		return claims, nil
	}
	var c verify.Claim
	if err := json.Unmarshal(trimmed, &c); err != nil {
		return nil, err
	}
	return []verify.Claim{c}, nil
}
