package verify

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/DannyAn/secguard-clang/internal/db"
)

// checkHardcodedSecret verifies the literal fact the detector's event depends
// on: the claimed target line must contain a string literal, and when the
// event names a value that literal must contain it. This is independent of the
// detector's entropy/name heuristics and cannot be satisfied by a fabricated
// line with no literal.
func (v *Verifier) checkHardcodedSecret(ctx context.Context, c *Claim, file *db.File, fn *db.Function, res *Result) {
	if c.VulnType != "hardcoded-secret" {
		return
	}
	events, err := v.eventsAtLine(ctx, file, "HARDCODED_SECRET", c.Target.Line)
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "hardcoded_secret_literal", Status: CheckUnknown,
			Reason: fmt.Sprintf("list hardcoded-secret events: %v", err)})
		return
	}
	if len(events) == 0 {
		status := CheckUnknown
		if c.Stance == StanceDefectAbsent {
			status = CheckUnsupported
		}
		res.Checks = append(res.Checks, Check{Kind: "hardcoded_secret_literal", Status: status,
			Reason: fmt.Sprintf("no HARDCODED_SECRET event at target line %d", c.Target.Line)})
		return
	}
	var props struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal([]byte(events[0].event.Properties), &props); err != nil {
		res.Checks = append(res.Checks, Check{Kind: "hardcoded_secret_literal", Status: CheckUnknown,
			Reason: fmt.Sprintf("cannot parse HARDCODED_SECRET event: %v", err)})
		return
	}
	tree, def, err := v.parseFunction(file, fn)
	if err != nil {
		res.Checks = append(res.Checks, Check{Kind: "hardcoded_secret_literal", Status: CheckUnknown,
			Reason: fmt.Sprintf("cannot parse function: %v", err)})
		return
	}
	defer tree.Release()
	body := def.ChildByFieldName("body")
	if body == nil {
		res.Checks = append(res.Checks, Check{Kind: "hardcoded_secret_literal", Status: CheckUnknown,
			Reason: "function has no body"})
		return
	}
	for _, literal := range body.FindAll("string_literal") {
		if literal.StartLine() != c.Target.Line {
			continue
		}
		content := cStringContent(literal.Text())
		if props.Value != "" && content != props.Value && !strings.Contains(content, props.Value) {
			continue
		}
		if c.Stance == StanceDefectAbsent {
			res.Checks = append(res.Checks, Check{Kind: "hardcoded_secret_literal", Status: CheckFail,
				Reason: fmt.Sprintf("hardcoded string literal for %q is present at line %d, so the dismissal is overturned", props.Value, c.Target.Line)})
			return
		}
		res.Checks = append(res.Checks, Check{Kind: "hardcoded_secret_literal", Status: CheckPass,
			Reason: fmt.Sprintf("hardcoded string literal for %q is present at line %d", props.Value, c.Target.Line)})
		return
	}
	if c.Stance == StanceDefectAbsent {
		res.Checks = append(res.Checks, Check{Kind: "hardcoded_secret_literal", Status: CheckPass,
			Reason: fmt.Sprintf("no matching hardcoded string literal at line %d, so the dismissal is supported", c.Target.Line)})
		return
	}
	res.Checks = append(res.Checks, Check{Kind: "hardcoded_secret_literal", Status: CheckFail,
		Reason: fmt.Sprintf("no matching hardcoded string literal at line %d", c.Target.Line)})
}

func cStringContent(text string) string {
	start := strings.IndexByte(text, '"')
	if start < 0 {
		return ""
	}
	end := strings.IndexByte(text[start+1:], '"')
	if end < 0 {
		return ""
	}
	return text[start+1 : start+1+end]
}
