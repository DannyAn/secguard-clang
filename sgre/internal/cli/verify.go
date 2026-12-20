package cli

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/DannyAn/secguard-clang/internal/db"
	"github.com/DannyAn/secguard-clang/internal/planner"
	"github.com/DannyAn/secguard-clang/internal/report"
	"github.com/DannyAn/secguard-clang/internal/verify"
)

// runVerifyCmd handles `secguard verify`. It is the Shadow Mode entry point of
// the Independent Verification Kernel. Two inputs are supported:
//
//   - `--claim <file>` (or stdin): verify explicit structured Claims.
//   - `--scan-id <id>`: auto-generate a Claim per confirmed finding of the scan
//     from its target identity + the live source line, then verify each — a
//     drift/staleness pass over the scan's own findings that never touches
//     findings.validation_status or the export gate.
//
// Results are PERSISTED by default (issue #356 §10.6: Claim and Verification
// Result are stored independently) into verification_results, keyed by
// claim_id as an idempotent UPSERT; `--no-write` keeps the stdout-only
// behaviour. The AI is not involved in any mode.
func runVerifyCmd(ctx context.Context, args []string) int {
	dbPath, dbExplicit, remaining := parseDBFlag(args)
	scanID := parseStringFlag(remaining, "scan-id")
	claimPath := parseStringFlag(remaining, "claim")
	if claimPath == "" {
		claimPath = parseStringFlag(remaining, "claim-file")
	}
	noWrite := hasFlag(remaining, "no-write")

	dbPath, found := resolveExistingDBPath(dbExplicit, dbPath)
	if !found {
		WriteErrorJSON("no sgre.db found; run 'secguard scan <path>' first")
		return 1
	}
	var d *sql.DB
	var err error
	if noWrite {
		d, err = db.OpenReadOnly(ctx, dbPath)
	} else {
		d, err = db.Open(ctx, dbPath)
	}
	if err != nil {
		WriteErrorJSON(fmt.Sprintf("failed to open database: %v", err))
		return 1
	}
	defer d.Close()
	store := db.NewStore(d)
	cwd, _ := os.Getwd()

	var claims []verify.Claim
	if scanID != "" {
		claims, err = claimsFromFindings(ctx, store, scanID, cwd)
		if err != nil {
			WriteErrorJSON(fmt.Sprintf("failed to build claims from findings: %v", err))
			return 1
		}
	} else {
		var data []byte
		if claimPath == "" || claimPath == "-" {
			data, err = io.ReadAll(os.Stdin)
		} else {
			data, err = os.ReadFile(claimPath)
		}
		if err != nil {
			WriteErrorJSON(fmt.Sprintf("failed to read claim input: %v", err))
			return 1
		}
		claims, err = parseClaims(data)
		if err != nil {
			WriteErrorJSON(fmt.Sprintf("failed to parse claims: %v", err))
			return 1
		}
	}

	verifier := verify.New(store, cwd)
	results := make([]verify.Result, 0, len(claims))
	tally := map[verify.State]int{}
	for _, c := range claims {
		res := verifier.Verify(ctx, &c)
		tally[res.State]++
		results = append(results, res)
	}

	persistedCount := 0
	if !noWrite {
		for i := range results {
			if err := persistResult(ctx, store, scanID, claims[i], results[i]); err != nil {
				WriteErrorJSON(fmt.Sprintf("failed to persist verification result for claim %q: %v", claims[i].ClaimID, err))
				return 1
			}
			persistedCount++
		}
	}

	out := map[string]interface{}{
		"results": results,
		"count":   len(results),
		"tally": map[string]int{
			string(verify.StateVerified):    tally[verify.StateVerified],
			string(verify.StateRefuted):     tally[verify.StateRefuted],
			string(verify.StateUnknown):     tally[verify.StateUnknown],
			string(verify.StateUnsupported): tally[verify.StateUnsupported],
			string(verify.StateError):       tally[verify.StateError],
		},
	}
	if scanID != "" {
		out["scan_id"] = scanID
	}
	if !noWrite {
		out["persisted"] = persistedCount
	}
	_ = WriteJSON(out)
	return 0
}

// persistResult writes one verification verdict into verification_results
// (idempotent on claim_id). A persistence failure is reported loudly — a
// swallowed write error would silently lose the audit trail.
func persistResult(ctx context.Context, store db.Store, scanID string, c verify.Claim, res verify.Result) error {
	checksJSON, err := json.Marshal(res.Checks)
	if err != nil {
		return fmt.Errorf("marshal checks: %w", err)
	}
	stance := res.Stance
	if stance == "" {
		stance = verify.StanceDefectPresent
	}
	_, err = store.UpsertVerificationResult(ctx, &db.VerificationResult{
		ClaimID:          c.ClaimID,
		FindingID:        c.FindingID,
		ScanID:           scanID,
		VulnType:         c.VulnType,
		Stance:           stance,
		State:            string(res.State),
		Strength:         string(res.Strength),
		FindingDirection: string(res.FindingDirection),
		Stale:            res.Stale,
		ChecksJSON:       string(checksJSON),
	})
	return err
}

// claimsFromFindings builds one Claim per confirmed finding of a scan, carrying
// the finding's target identity and the live source line. The verifier then
// re-checks file/function/variable existence, source snapshot and line range —
// the machine findings' premise — against the current tree.
func claimsFromFindings(ctx context.Context, store db.Store, scanID, cwd string) ([]verify.Claim, error) {
	findings, err := store.ListFindingsByScanID(ctx, scanID)
	if err != nil {
		return nil, err
	}
	claims := make([]verify.Claim, 0, len(findings))
	for _, f := range findings {
		if f.FinalStatus() != "confirmed" {
			continue
		}
		vt := f.VulnType
		if vt == "" {
			vt = planner.TypeForCWE(f.RuleID)
		}
		claims = append(claims, verify.Claim{
			ClaimID:    fmt.Sprintf("finding-%d", f.ID),
			FindingID:  f.ID,
			VulnType:   vt,
			DetectorID: f.RuleID,
			Target: verify.Target{
				File:      f.FilePath,
				Function:  f.FunctionName,
				Line:      f.LineNumber,
				Variable:  f.Variable,
				Statement: report.SourceLineText(f.FilePath, f.LineNumber, cwd),
			},
		})
	}
	return claims, nil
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
