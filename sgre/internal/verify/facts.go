package verify

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/DannyAn/secguard-clang/internal/db"
	"github.com/DannyAn/secguard-clang/internal/parser"
	"github.com/DannyAn/secguard-clang/internal/report"
)

// checkEvidence verifies supporting-evidence citations against authoritative
// SGRE facts. Provenance readability is necessary but no longer sufficient:
// verdict_fact refs must match the finding's persisted auto-confirm facts, and
// graph/macro/field/global_array refs must resolve to indexed or parsed facts.
func (v *Verifier) checkEvidence(ctx context.Context, c *Claim, res *Result) {
	for i, ev := range c.Evidence {
		if strings.TrimSpace(ev.Provenance) != "" {
			file, line, ok := splitProvenance(ev.Provenance)
			if !ok {
				res.Checks = append(res.Checks, Check{Kind: "evidence_provenance", Status: CheckUnsupported,
					Reason: fmt.Sprintf("evidence[%d] provenance %q is not a file:line", i, ev.Provenance)})
				continue
			}
			if report.SourceLineText(file, line, v.roots...) == "" {
				res.Checks = append(res.Checks, Check{Kind: "evidence_provenance", Status: CheckUnknown,
					Reason: fmt.Sprintf("evidence[%d] provenance %s:%d is unreadable", i, file, line)})
				continue
			}
			res.Checks = append(res.Checks, Check{Kind: "evidence_provenance", Status: CheckPass,
				Reason: fmt.Sprintf("evidence[%d] provenance %s:%d resolves", i, file, line)})
		}
		status, reason := v.bindEvidence(ctx, c, ev)
		res.Checks = append(res.Checks, Check{Kind: "evidence_fact", Status: status,
			Reason: fmt.Sprintf("evidence[%d] %s", i, reason)})
	}
}

// checkProgramEntities verifies each authoritative SGRE entity a claim cites.
// These are the program-fact anchors distinct from source-line provenance.
func (v *Verifier) checkProgramEntities(ctx context.Context, c *Claim, file *db.File, fn *db.Function, res *Result) {
	for i, entity := range c.Entities {
		status, reason := v.bindProgramEntity(ctx, c, file, fn, entity)
		res.Checks = append(res.Checks, Check{Kind: "program_entity", Status: status,
			Reason: fmt.Sprintf("program_entities[%d] %s", i, reason)})
	}
}

func (v *Verifier) bindEvidence(ctx context.Context, c *Claim, ev EvidenceRef) (CheckStatus, string) {
	switch strings.ToLower(strings.TrimSpace(ev.Kind)) {
	case "verdict_fact":
		return v.bindVerdictFact(ctx, c, ev)
	case "graph_edge":
		return v.bindGraphEdge(ctx, ev)
	case "macro":
		return v.bindMacro(ctx, c, ev)
	case "field":
		return v.bindField(ctx, c, ev)
	case "global_array":
		return v.bindGlobalArray(ctx, c, ev)
	default:
		return CheckUnsupported, fmt.Sprintf("kind %q is not bound to an authoritative fact", ev.Kind)
	}
}

func (v *Verifier) bindVerdictFact(ctx context.Context, c *Claim, ev EvidenceRef) (CheckStatus, string) {
	if strings.TrimSpace(ev.Ref) == "" {
		return CheckUnsupported, "verdict_fact requires ref"
	}
	if c.FindingID <= 0 {
		return CheckUnsupported, "verdict_fact requires finding_id"
	}
	finding, err := v.store.GetFindingByID(ctx, c.FindingID)
	if err != nil || finding == nil {
		return CheckFail, fmt.Sprintf("finding_id %d does not resolve to an authoritative finding: %v", c.FindingID, err)
	}
	if finding.FilePath != "" && c.Target.File != "" && !samePath(finding.FilePath, c.Target.File) {
		return CheckFail, fmt.Sprintf("finding_id %d belongs to %s, not the claimed target %s", c.FindingID, finding.FilePath, c.Target.File)
	}
	if finding.LineNumber > 0 && c.Target.Line > 0 && finding.LineNumber != c.Target.Line {
		return CheckFail, fmt.Sprintf("finding_id %d is at line %d, not the claimed target line %d", c.FindingID, finding.LineNumber, c.Target.Line)
	}
	facts := persistedVerdictFacts(finding.Properties)
	if len(facts) == 0 {
		return CheckUnknown, fmt.Sprintf("finding_id %d has no persisted verdict facts to bind against", c.FindingID)
	}
	want := strings.TrimSpace(ev.Ref)
	for _, fact := range facts {
		if strings.TrimSpace(fact.Token) == want || strings.TrimSpace(fact.Detail) == want {
			return CheckPass, fmt.Sprintf("verdict_fact %q matches persisted fact on finding_id %d", want, c.FindingID)
		}
	}
	return CheckFail, fmt.Sprintf("verdict_fact %q is not in the persisted verdict facts of finding_id %d", want, c.FindingID)
}

func (v *Verifier) bindGraphEdge(ctx context.Context, ev EvidenceRef) (CheckStatus, string) {
	id, wantType, ok := parseEdgeRef(ev.Ref)
	if !ok {
		return CheckUnsupported, fmt.Sprintf("graph_edge ref %q is not an edge id or edge_type:id", ev.Ref)
	}
	edge, err := v.graphEdgeByID(ctx, id)
	if err != nil {
		return CheckFail, fmt.Sprintf("graph edge %d does not exist: %v", id, err)
	}
	if wantType != "" && !strings.EqualFold(edge.EdgeType, wantType) {
		return CheckFail, fmt.Sprintf("graph edge %d has type %s, not claimed %s", id, edge.EdgeType, wantType)
	}
	return CheckPass, fmt.Sprintf("graph edge %d resolves as %s", id, edge.EdgeType)
}

func (v *Verifier) bindMacro(ctx context.Context, c *Claim, ev EvidenceRef) (CheckStatus, string) {
	name := strings.TrimSpace(ev.Ref)
	if name == "" {
		return CheckUnsupported, "macro requires ref"
	}
	path, line, err := v.evidenceFile(c, ev, "macro")
	if err != nil {
		return CheckUnsupported, err.Error()
	}
	tree, err := v.parseSourceFile(path)
	if err != nil {
		return CheckUnknown, fmt.Sprintf("cannot parse %s: %v", path, err)
	}
	defer tree.Release()
	for _, kind := range []string{"preproc_def", "preproc_function_def"} {
		for _, def := range tree.RootNode().FindAll(kind) {
			if macroName(def) != name {
				continue
			}
			if line > 0 && def.StartLine() != line {
				continue
			}
			return CheckPass, fmt.Sprintf("macro %q resolves at %s:%d", name, path, def.StartLine())
		}
	}
	return CheckFail, fmt.Sprintf("macro %q does not resolve in %s", name, path)
}

func (v *Verifier) bindField(ctx context.Context, c *Claim, ev EvidenceRef) (CheckStatus, string) {
	name := strings.TrimSpace(ev.Ref)
	if name == "" {
		return CheckUnsupported, "field requires ref"
	}
	path, line, err := v.evidenceFile(c, ev, "field")
	if err != nil {
		return CheckUnsupported, err.Error()
	}
	tree, err := v.parseSourceFile(path)
	if err != nil {
		return CheckUnknown, fmt.Sprintf("cannot parse %s: %v", path, err)
	}
	defer tree.Release()
	for _, fd := range tree.RootNode().FindAll("field_declaration") {
		if fieldDeclarationName(fd) != name {
			continue
		}
		if line > 0 && fd.StartLine() != line {
			continue
		}
		return CheckPass, fmt.Sprintf("field %q resolves at %s:%d", name, path, fd.StartLine())
	}
	return CheckFail, fmt.Sprintf("field %q does not resolve in %s", name, path)
}

func (v *Verifier) bindGlobalArray(ctx context.Context, c *Claim, ev EvidenceRef) (CheckStatus, string) {
	name := strings.TrimSpace(ev.Ref)
	if name == "" {
		return CheckUnsupported, "global_array requires ref"
	}
	path, line, err := v.evidenceFile(c, ev, "global_array")
	if err != nil {
		return CheckUnsupported, err.Error()
	}
	file, err := v.store.GetFileByPath(ctx, path)
	if err != nil || file == nil {
		return CheckFail, fmt.Sprintf("global_array file %q is not indexed", path)
	}
	vars, err := v.store.ListFileScopeVariables(ctx)
	if err != nil {
		return CheckUnknown, fmt.Sprintf("list file-scope variables: %v", err)
	}
	var found *db.FileScopeVariable
	for _, fv := range vars {
		if fv.FileID == file.ID && fv.Name == name {
			found = fv
			break
		}
	}
	if found == nil {
		return CheckFail, fmt.Sprintf("global_array %q is not a file-scope variable in %s", name, path)
	}
	if line > 0 && found.DeclarationLine != line {
		return CheckFail, fmt.Sprintf("global_array %q is declared at line %d, not claimed line %d", name, found.DeclarationLine, line)
	}
	tree, err := v.parseSourceFile(path)
	if err != nil {
		return CheckUnknown, fmt.Sprintf("cannot parse %s: %v", path, err)
	}
	defer tree.Release()
	for _, decl := range tree.RootNode().FindAll("declaration") {
		if found.DeclarationLine > 0 && decl.StartLine() != found.DeclarationLine {
			continue
		}
		for _, child := range decl.NamedChildren() {
			if child.Kind() != "array_declarator" && child.Kind() != "init_declarator" {
				continue
			}
			if f, _ := declaratorNameAndPointer(child, name, true); f {
				return CheckPass, fmt.Sprintf("global array %q resolves at %s:%d", name, path, decl.StartLine())
			}
		}
	}
	return CheckFail, fmt.Sprintf("global_array %q has no array declaration in %s", name, path)
}

func (v *Verifier) evidenceFile(c *Claim, ev EvidenceRef, kind string) (path string, line int, err error) {
	if strings.TrimSpace(ev.Provenance) != "" {
		file, l, ok := splitProvenance(ev.Provenance)
		if !ok {
			return "", 0, fmt.Errorf("%s provenance %q is not file:line", kind, ev.Provenance)
		}
		return file, l, nil
	}
	if strings.TrimSpace(c.Target.File) == "" {
		return "", 0, fmt.Errorf("%s requires provenance or target.file", kind)
	}
	return c.Target.File, 0, nil
}

func (v *Verifier) bindProgramEntity(ctx context.Context, c *Claim, file *db.File, fn *db.Function, entity ProgramEntity) (CheckStatus, string) {
	switch strings.ToLower(strings.TrimSpace(entity.Kind)) {
	case "function":
		funcs, err := v.store.ListFunctionsByFile(ctx, file.ID)
		if err != nil {
			return CheckUnknown, fmt.Sprintf("list functions: %v", err)
		}
		for _, f := range funcs {
			if (entity.ID > 0 && f.ID == entity.ID) || (entity.ID == 0 && entity.Name != "" && f.Name == entity.Name) {
				if entity.Name != "" && f.Name != entity.Name {
					return CheckFail, fmt.Sprintf("function id %d is %q, not %q", f.ID, f.Name, entity.Name)
				}
				return CheckPass, fmt.Sprintf("function %q resolves", f.Name)
			}
		}
		return CheckFail, fmt.Sprintf("function entity (id=%d name=%q) does not resolve", entity.ID, entity.Name)
	case "variable":
		if entity.Name == "" {
			if entity.ID <= 0 {
				return CheckUnsupported, "variable entity requires id or name"
			}
		}
		if vars, err := v.store.ListFileScopeVariables(ctx); err == nil {
			for _, fv := range vars {
				if fv.FileID != file.ID {
					continue
				}
				if (entity.ID > 0 && fv.ID == entity.ID) || (entity.ID == 0 && fv.Name == entity.Name) {
					return CheckPass, fmt.Sprintf("file-scope variable %q resolves", fv.Name)
				}
			}
		}
		if entity.ID > 0 {
			return CheckFail, fmt.Sprintf("file-scope variable id %d does not resolve in %s", entity.ID, file.Path)
		}
		found, _, err := v.functionVariableType(file, fn, entity.Name)
		if err != nil {
			return CheckUnknown, fmt.Sprintf("resolve variable declaration: %v", err)
		}
		if found {
			return CheckPass, fmt.Sprintf("function-local variable %q resolves", entity.Name)
		}
		return CheckFail, fmt.Sprintf("variable entity %q does not resolve", entity.Name)
	case "event":
		if entity.ID <= 0 {
			return CheckUnsupported, "event entity requires id"
		}
		events, err := v.store.ListEventsByIDs(ctx, []int64{entity.ID})
		if err != nil {
			return CheckUnknown, fmt.Sprintf("list event %d: %v", entity.ID, err)
		}
		ev, ok := events[entity.ID]
		if !ok || ev == nil {
			return CheckFail, fmt.Sprintf("event %d does not exist", entity.ID)
		}
		if entity.Name != "" && entity.Name != ev.EventType && !strings.Contains(ev.Properties, entity.Name) {
			return CheckFail, fmt.Sprintf("event %d is %s, not %q", entity.ID, ev.EventType, entity.Name)
		}
		return CheckPass, fmt.Sprintf("event %d resolves as %s", entity.ID, ev.EventType)
	case "graph_edge":
		if entity.ID <= 0 {
			return CheckUnsupported, "graph_edge entity requires id"
		}
		edge, err := v.graphEdgeByID(ctx, entity.ID)
		if err != nil {
			return CheckFail, fmt.Sprintf("graph edge %d does not exist: %v", entity.ID, err)
		}
		want := entity.Name
		if want == "" {
			want = entity.Role
		}
		if want != "" && !strings.EqualFold(edge.EdgeType, want) {
			return CheckFail, fmt.Sprintf("graph edge %d is %s, not %q", entity.ID, edge.EdgeType, want)
		}
		return CheckPass, fmt.Sprintf("graph edge %d resolves as %s", entity.ID, edge.EdgeType)
	default:
		return CheckUnsupported, fmt.Sprintf("entity kind %q is not bound to an authoritative fact", entity.Kind)
	}
}

type persistedFact struct {
	Token  string `json:"Token"`
	Detail string `json:"Detail"`
}

func persistedVerdictFacts(properties string) []persistedFact {
	if strings.TrimSpace(properties) == "" {
		return nil
	}
	var parsed struct {
		Facts []persistedFact `json:"auto_confirm_verdict_facts"`
	}
	if err := json.Unmarshal([]byte(properties), &parsed); err != nil {
		return nil
	}
	return parsed.Facts
}

func parseEdgeRef(ref string) (id int64, edgeType string, ok bool) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return 0, "", false
	}
	if i := strings.LastIndex(ref, ":"); i >= 0 {
		n, err := strconv.ParseInt(strings.TrimSpace(ref[i+1:]), 10, 64)
		if err != nil || n <= 0 {
			return 0, "", false
		}
		return n, strings.TrimSpace(ref[:i]), true
	}
	n, err := strconv.ParseInt(ref, 10, 64)
	if err != nil || n <= 0 {
		return 0, "", false
	}
	return n, "", true
}

func (v *Verifier) graphEdgeByID(ctx context.Context, id int64) (*db.GraphEdge, error) {
	edge := &db.GraphEdge{}
	err := v.store.DB().QueryRowContext(ctx,
		`SELECT id, src_id, dst_id, edge_type, properties FROM graph_edges WHERE id = ?`, id).
		Scan(&edge.ID, &edge.SrcID, &edge.DstID, &edge.EdgeType, &edge.Properties)
	if err != nil {
		return nil, err
	}
	return edge, nil
}

func (v *Verifier) parseSourceFile(path string) (*parser.Tree, error) {
	data, err := readFile(path, v.roots...)
	if err != nil {
		return nil, err
	}
	return parser.NewParser().ParseCached(data, path)
}

func macroName(def parser.Node) string {
	for _, child := range def.NamedChildren() {
		if child.Kind() == "identifier" {
			return child.Text()
		}
	}
	return ""
}

func fieldDeclarationName(fd parser.Node) string {
	for _, child := range fd.NamedChildren() {
		if name := declaratorIdentifier(child); name != "" {
			return name
		}
	}
	return ""
}

func declaratorIdentifier(n parser.Node) string {
	switch n.Kind() {
	case "identifier", "field_identifier":
		return n.Text()
	case "init_declarator", "pointer_declarator", "array_declarator", "parenthesized_declarator":
		for _, child := range n.NamedChildren() {
			if name := declaratorIdentifier(child); name != "" {
				return name
			}
		}
	case "function_declarator":
		if d := n.ChildByFieldName("declarator"); d != nil {
			return declaratorIdentifier(*d)
		}
	}
	return ""
}

func samePath(a, b string) bool {
	return filepath.Clean(a) == filepath.Clean(b)
}
