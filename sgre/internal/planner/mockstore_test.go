package planner

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/DannyAn/secguard-clang/internal/db"
)

type mockStore struct {
	files             []*db.File
	funcs             []*db.Function
	funcDecls         []*db.FunctionDeclaration
	events            []*db.SecurityEvent
	edges             []*db.GraphEdge
	nodes             []*db.GraphNode
	locs              []*db.Location
	findings          []*db.Finding
	summaries         map[int64]*db.FunctionSummary
	suppressions      []db.InlineSuppression
	funcPtrWrites     []db.FuncPtrWrite
	candidateVerdicts []db.CandidateVerdict
	nextID            int64
}

func newMockStore() *mockStore {
	return &mockStore{
		summaries: make(map[int64]*db.FunctionSummary),
		nextID:    1,
	}
}

func (s *mockStore) InsertFile(ctx context.Context, f *db.File) (int64, error) {
	f.ID = s.nextID
	s.nextID++
	s.files = append(s.files, f)
	return f.ID, nil
}
func (s *mockStore) GetFileByID(ctx context.Context, id int64) (*db.File, error) {
	for _, f := range s.files {
		if f.ID == id {
			return f, nil
		}
	}
	return nil, nil
}
func (s *mockStore) GetFileByPath(ctx context.Context, path string) (*db.File, error) {
	for _, f := range s.files {
		if f.Path == path {
			return f, nil
		}
	}
	return nil, nil
}
func (s *mockStore) ListFiles(ctx context.Context) ([]*db.File, error) { return s.files, nil }
func (s *mockStore) UpdateFileChecksum(ctx context.Context, id int64, checksum string, loc int) error {
	return nil
}
func (s *mockStore) DeleteFile(ctx context.Context, id int64) error { return nil }

func (s *mockStore) InsertFunction(ctx context.Context, f *db.Function) (int64, error) {
	f.ID = s.nextID
	s.nextID++
	s.funcs = append(s.funcs, f)
	return f.ID, nil
}
func (s *mockStore) GetFunctionByID(ctx context.Context, id int64) (*db.Function, error) {
	for _, f := range s.funcs {
		if f.ID == id {
			return f, nil
		}
	}
	return nil, nil
}
func (s *mockStore) GetFunctionByName(ctx context.Context, name string) (*db.Function, error) {
	for _, f := range s.funcs {
		if f.Name == name {
			return f, nil
		}
	}
	return nil, nil
}
func (s *mockStore) ListFunctionsByFile(ctx context.Context, fileID int64) ([]*db.Function, error) {
	var result []*db.Function
	for _, f := range s.funcs {
		if f.FileID == fileID {
			result = append(result, f)
		}
	}
	return result, nil
}
func (s *mockStore) ListFunctions(ctx context.Context) ([]*db.Function, error) { return s.funcs, nil }
func (s *mockStore) CountFunctions(ctx context.Context) (int, error)           { return len(s.funcs), nil }
func (s *mockStore) ListFunctionsByIDs(ctx context.Context, ids []int64) (map[int64]*db.Function, error) {
	want := make(map[int64]bool, len(ids))
	for _, id := range ids {
		want[id] = true
	}
	out := make(map[int64]*db.Function)
	for _, f := range s.funcs {
		if want[f.ID] {
			out[f.ID] = f
		}
	}
	return out, nil
}

func (s *mockStore) DeleteFunctionsByFile(ctx context.Context, fileID int64) error {
	kept := s.funcs[:0]
	for _, f := range s.funcs {
		if f.FileID != fileID {
			kept = append(kept, f)
		}
	}
	s.funcs = kept
	return nil
}

func (s *mockStore) InsertFunctionDeclaration(ctx context.Context, d *db.FunctionDeclaration) (int64, error) {
	d.ID = s.nextID
	s.nextID++
	s.funcDecls = append(s.funcDecls, d)
	return d.ID, nil
}
func (s *mockStore) ListFunctionDeclarations(ctx context.Context) ([]*db.FunctionDeclaration, error) {
	return s.funcDecls, nil
}
func (s *mockStore) DeleteFunctionDeclarationsByFile(ctx context.Context, fileID int64) error {
	kept := s.funcDecls[:0]
	for _, d := range s.funcDecls {
		if d.FileID != fileID {
			kept = append(kept, d)
		}
	}
	s.funcDecls = kept
	return nil
}

func (s *mockStore) InsertVariable(ctx context.Context, v *db.Variable) (int64, error) {
	return s.nextID, nil
}
func (s *mockStore) GetVariableByID(ctx context.Context, id int64) (*db.Variable, error) {
	return nil, nil
}
func (s *mockStore) ListVariablesByFunction(ctx context.Context, fid int64) ([]*db.Variable, error) {
	return nil, nil
}
func (s *mockStore) ListPointerVariables(ctx context.Context) ([]*db.Variable, error) {
	return nil, nil
}

func (s *mockStore) InsertFileScopeVariable(ctx context.Context, v *db.FileScopeVariable) (int64, error) {
	return s.nextID, nil
}
func (s *mockStore) ListFileScopeVariables(ctx context.Context) ([]*db.FileScopeVariable, error) {
	return nil, nil
}
func (s *mockStore) DeleteFileScopeVariablesByFile(ctx context.Context, fileID int64) error {
	return nil
}

func (s *mockStore) InsertExpression(ctx context.Context, e *db.Expression) (int64, error) {
	return s.nextID, nil
}
func (s *mockStore) ListExpressionsByFunction(ctx context.Context, fid int64) ([]*db.Expression, error) {
	return nil, nil
}

func (s *mockStore) InsertType(ctx context.Context, t *db.Type) (int64, error) { return s.nextID, nil }
func (s *mockStore) GetTypeByName(ctx context.Context, name string) (*db.Type, error) {
	return nil, nil
}
func (s *mockStore) ListTypes(ctx context.Context) ([]*db.Type, error) { return nil, nil }

func (s *mockStore) InsertLocation(ctx context.Context, l *db.Location) (int64, error) {
	l.ID = s.nextID
	s.nextID++
	s.locs = append(s.locs, l)
	return l.ID, nil
}
func (s *mockStore) GetLocationByID(ctx context.Context, id int64) (*db.Location, error) {
	for _, l := range s.locs {
		if l.ID == id {
			return l, nil
		}
	}
	return nil, nil
}
func (s *mockStore) ListLocationsByFile(ctx context.Context, fid int64) ([]*db.Location, error) {
	return nil, nil
}
func (s *mockStore) ListLocationsByIDs(ctx context.Context, ids []int64) (map[int64]*db.Location, error) {
	want := make(map[int64]bool, len(ids))
	for _, id := range ids {
		want[id] = true
	}
	out := make(map[int64]*db.Location)
	for _, l := range s.locs {
		if want[l.ID] {
			out[l.ID] = l
		}
	}
	return out, nil
}

func (s *mockStore) InsertGraphNode(ctx context.Context, n *db.GraphNode) (int64, error) {
	n.ID = s.nextID
	s.nextID++
	s.nodes = append(s.nodes, n)
	return n.ID, nil
}
func (s *mockStore) GetGraphNodeByID(ctx context.Context, id int64) (*db.GraphNode, error) {
	return nil, nil
}
func (s *mockStore) GetOrCreateGraphNode(ctx context.Context, et string, eid int64, props string) (int64, error) {
	for _, n := range s.nodes {
		if n.EntityType == et && n.EntityID == eid {
			return n.ID, nil
		}
	}
	return s.InsertGraphNode(ctx, &db.GraphNode{EntityType: et, EntityID: eid, Properties: props})
}
func (s *mockStore) ListGraphNodesByEntity(ctx context.Context, et string, eid int64) ([]*db.GraphNode, error) {
	var result []*db.GraphNode
	for _, n := range s.nodes {
		if n.EntityType == et && n.EntityID == eid {
			result = append(result, n)
		}
	}
	return result, nil
}
func (s *mockStore) ListGraphNodesByEntityType(ctx context.Context, et string) ([]*db.GraphNode, error) {
	var result []*db.GraphNode
	for _, n := range s.nodes {
		if n.EntityType == et {
			result = append(result, n)
		}
	}
	return result, nil
}
func (s *mockStore) ClearGraph(ctx context.Context) error {
	s.edges = nil
	s.nodes = nil
	return nil
}

func (s *mockStore) InsertGraphEdge(ctx context.Context, e *db.GraphEdge) (int64, error) {
	e.ID = s.nextID
	s.nextID++
	s.edges = append(s.edges, e)
	return e.ID, nil
}
func (s *mockStore) InsertGraphEdgeBatch(ctx context.Context, edges []db.GraphEdge) (int, error) {
	inserted := 0
	for i := range edges {
		edge := edges[i]
		edge.ID = s.nextID
		s.nextID++
		s.edges = append(s.edges, &edge)
		inserted++
	}
	return inserted, nil
}
func (s *mockStore) ListGraphEdgesByType(ctx context.Context, et string) ([]*db.GraphEdge, error) {
	var result []*db.GraphEdge
	for _, e := range s.edges {
		if e.EdgeType == et {
			result = append(result, e)
		}
	}
	return result, nil
}
func (s *mockStore) ListGraphEdgesFromNode(ctx context.Context, src int64, et string) ([]*db.GraphEdge, error) {
	return nil, nil
}
func (s *mockStore) ListGraphEdgesToNode(ctx context.Context, dst int64, et string) ([]*db.GraphEdge, error) {
	return nil, nil
}
func (s *mockStore) ReachableFromEntry(ctx context.Context, entry int64, et string) ([]int64, error) {
	return s.ReachableFromEntries(ctx, []int64{entry}, et)
}

func (s *mockStore) ReachableFromEntries(ctx context.Context, entries []int64, et string) ([]int64, error) {
	visited := make(map[int64]bool)
	var result []int64
	var dfs func(node int64)
	dfs = func(node int64) {
		if visited[node] {
			return
		}
		visited[node] = true
		result = append(result, node)
		for _, e := range s.edges {
			if e.EdgeType == et && e.SrcID == node {
				dfs(e.DstID)
			}
		}
	}
	for _, entry := range entries {
		dfs(entry)
	}
	return result, nil
}

func (s *mockStore) InsertEvent(ctx context.Context, e *db.SecurityEvent) (int64, error) {
	e.ID = s.nextID
	s.nextID++
	s.events = append(s.events, e)
	return e.ID, nil
}
func (s *mockStore) InsertEventBatch(ctx context.Context, events []db.BatchEvent) (int, error) {
	for _, be := range events {
		locID, err := s.InsertLocation(ctx, &db.Location{FileID: be.FileID, Line: be.Line, Column: be.Column})
		if err != nil {
			return 0, err
		}
		if _, err := s.InsertEvent(ctx, &db.SecurityEvent{EventType: be.EventType, EntityID: be.EntityID, LocationID: locID, Properties: be.Properties}); err != nil {
			return 0, err
		}
	}
	return len(events), nil
}
func (s *mockStore) GetEventByID(ctx context.Context, id int64) (*db.SecurityEvent, error) {
	for _, e := range s.events {
		if e.ID == id {
			return e, nil
		}
	}
	return nil, fmt.Errorf("event not found: %d", id)
}
func (s *mockStore) ListEventsByType(ctx context.Context, et string) ([]*db.SecurityEvent, error) {
	var result []*db.SecurityEvent
	for _, e := range s.events {
		if e.EventType == et {
			result = append(result, e)
		}
	}
	return result, nil
}
func (s *mockStore) CountEventsByType(ctx context.Context, et string) (int, error) {
	n := 0
	for _, e := range s.events {
		if e.EventType == et {
			n++
		}
	}
	return n, nil
}
func (s *mockStore) ListEventsByEntity(ctx context.Context, eid int64) ([]*db.SecurityEvent, error) {
	return nil, nil
}
func (s *mockStore) ListEventsByTypeAndEntity(ctx context.Context, et string, eid int64) ([]*db.SecurityEvent, error) {
	return nil, nil
}
func (s *mockStore) ListEventsByIDs(ctx context.Context, ids []int64) (map[int64]*db.SecurityEvent, error) {
	want := make(map[int64]bool, len(ids))
	for _, id := range ids {
		want[id] = true
	}
	out := make(map[int64]*db.SecurityEvent)
	for _, e := range s.events {
		if want[e.ID] {
			out[e.ID] = e
		}
	}
	return out, nil
}
func (s *mockStore) ListEventLocationKeysByType(ctx context.Context, et string) (map[string]bool, error) {
	locByID := make(map[int64]*db.Location, len(s.locs))
	for _, l := range s.locs {
		locByID[l.ID] = l
	}
	out := make(map[string]bool)
	for _, e := range s.events {
		if e.EventType != et {
			continue
		}
		if loc := locByID[e.LocationID]; loc != nil {
			out[fmt.Sprintf("%d:%d", loc.FileID, loc.Line)] = true
		}
	}
	return out, nil
}
func (s *mockStore) ClearSecurityEvents(ctx context.Context) error {
	s.events = nil
	return nil
}

func (s *mockStore) InsertFinding(ctx context.Context, f *db.Finding) (int64, error) {
	f.ID = s.nextID
	s.nextID++
	s.findings = append(s.findings, f)
	return f.ID, nil
}
func (s *mockStore) UpsertFinding(ctx context.Context, f *db.Finding) (int64, error) {
	for _, existing := range s.findings {
		if existing.ScanID == f.ScanID && existing.RuleID == f.RuleID && existing.FilePath == f.FilePath && existing.LineNumber == f.LineNumber && existing.Variable == f.Variable {
			*existing = *f
			return existing.ID, nil
		}
	}
	return s.InsertFinding(ctx, f)
}
func (s *mockStore) FindingIDByLocationKey(ctx context.Context, scanID, ruleID, filePath string, line int, variable string) (int64, bool, error) {
	for _, existing := range s.findings {
		if existing.ScanID == scanID && existing.RuleID == ruleID && existing.FilePath == filePath && existing.LineNumber == line && existing.Variable == variable {
			return existing.ID, true, nil
		}
	}
	return 0, false, nil
}
func (s *mockStore) ListFindings(ctx context.Context) ([]*db.Finding, error) { return s.findings, nil }
func (s *mockStore) ListFindingsByStatus(ctx context.Context, status string) ([]*db.Finding, error) {
	return nil, nil
}
func (s *mockStore) GetFindingByID(ctx context.Context, id int64) (*db.Finding, error) {
	return nil, nil
}
func (s *mockStore) UpdateFindingReview(ctx context.Context, id int64, reviewStatus, reviewReasoning string) error {
	return nil
}
func (s *mockStore) UpdateFindingReviewWithProperties(ctx context.Context, id int64, reviewStatus, reviewReasoning, properties string) error {
	return nil
}
func (s *mockStore) ListAutoConfirmedForReview(ctx context.Context, scanID string, ruleIDs []string, limit int) ([]*db.Finding, error) {
	return nil, nil
}
func (s *mockStore) UpdateFindingValidation(ctx context.Context, id int64, validationStatus, validationReasoning string) error {
	return nil
}
func (s *mockStore) ListConfirmedForValidation(ctx context.Context, scanID string, limit, offset int, includeValidated bool) ([]*db.Finding, int, error) {
	return nil, 0, nil
}
func (s *mockStore) ListFingerprintsExcludingScanID(ctx context.Context, excludeScanID string) (map[string]bool, error) {
	set := make(map[string]bool)
	for _, f := range s.findings {
		if f.ScanID != excludeScanID && f.Fingerprint != "" {
			set[f.Fingerprint] = true
		}
	}
	return set, nil
}
func (s *mockStore) UpsertReviewSession(ctx context.Context, r *db.ReviewSession) error {
	return nil
}
func (s *mockStore) GetReviewSessionByID(ctx context.Context, reviewID string) (*db.ReviewSession, error) {
	return nil, nil
}
func (s *mockStore) UpdateReviewSessionStatus(ctx context.Context, reviewID, status string) error {
	return nil
}

func (s *mockStore) UpsertSummary(ctx context.Context, sum *db.FunctionSummary) error {
	s.summaries[sum.FunctionID] = sum
	return nil
}
func (s *mockStore) GetSummaryByFunction(ctx context.Context, fid int64) (*db.FunctionSummary, error) {
	return s.summaries[fid], nil
}
func (s *mockStore) ListSummariesByFunctionIDs(ctx context.Context, fids []int64) (map[int64]*db.FunctionSummary, error) {
	want := make(map[int64]bool, len(fids))
	for _, id := range fids {
		want[id] = true
	}
	out := make(map[int64]*db.FunctionSummary)
	for id, sum := range s.summaries {
		if want[id] {
			out[id] = sum
		}
	}
	return out, nil
}
func (s *mockStore) UpdateReturnNullable(ctx context.Context, fid int64, nullable bool) error {
	if sum, ok := s.summaries[fid]; ok {
		sum.ReturnNullable = nullable
	} else {
		s.summaries[fid] = &db.FunctionSummary{FunctionID: fid, ReturnNullable: nullable}
	}
	return nil
}

func (s *mockStore) UpsertSettlementStat(ctx context.Context, st *db.SettlementStat) error {
	return nil
}
func (s *mockStore) GetSettlementStat(ctx context.Context, scanID, vulnType, rangeStr string) (*db.SettlementStat, error) {
	return nil, nil
}
func (s *mockStore) ClaimSettlementRange(ctx context.Context, scanID, vulnType, rangeStr, holder string, staleBefore int64, reclaim bool) (*db.SettlementClaim, error) {
	return &db.SettlementClaim{Claimed: true, Reason: "new", ScanID: scanID, VulnType: vulnType, Range: rangeStr, Holder: holder}, nil
}
func (s *mockStore) MarkSettlementStatus(ctx context.Context, scanID, vulnType, rangeStr, subagentID, status string) error {
	return nil
}
func (s *mockStore) IncrementSettlementRetry(ctx context.Context, scanID, vulnType, rangeStr, subagentID string) error {
	return nil
}
func (s *mockStore) RenewSettlementLease(ctx context.Context, scanID, holder string, nowSec int64) error {
	return nil
}
func (s *mockStore) ReleaseSettlementClaim(ctx context.Context, scanID, vulnType, rangeStr, holder, status string) (bool, error) {
	return true, nil
}
func (s *mockStore) ListSettlementStatsByScan(ctx context.Context, scanID string) ([]*db.SettlementStat, error) {
	return nil, nil
}
func (s *mockStore) ListSettlementStatsByType(ctx context.Context, vulnType string, limit int) ([]*db.SettlementStat, error) {
	return nil, nil
}

func (s *mockStore) Close() error                                                       { return nil }
func (s *mockStore) DB() *sql.DB                                                        { return nil }
func (s *mockStore) WithTx(ctx context.Context, fn func(db.Store) error) error          { return fn(s) }
func (s *mockStore) WithImmediateTx(ctx context.Context, fn func(db.Store) error) error { return fn(s) }

func (s *mockStore) ReplaceInlineSuppressions(ctx context.Context, fileID int64, suppressions []db.InlineSuppression) error {
	s.suppressions = append(s.suppressions[:0], suppressions...)
	return nil
}
func (s *mockStore) ListInlineSuppressions(ctx context.Context) ([]db.InlineSuppression, error) {
	return s.suppressions, nil
}

func (s *mockStore) ReplaceFuncPtrWrites(ctx context.Context, writes []db.FuncPtrWrite) error {
	s.funcPtrWrites = append(s.funcPtrWrites[:0], writes...)
	return nil
}
func (s *mockStore) ListFuncPtrWrites(ctx context.Context) ([]db.FuncPtrWrite, error) {
	return s.funcPtrWrites, nil
}

func (s *mockStore) UpsertCandidateVerdict(ctx context.Context, v *db.CandidateVerdict) (int64, error) {
	s.candidateVerdicts = append(s.candidateVerdicts, *v)
	return int64(len(s.candidateVerdicts)), nil
}
func (s *mockStore) ListCandidateVerdicts(ctx context.Context, scanID string) ([]db.CandidateVerdict, error) {
	var out []db.CandidateVerdict
	for _, v := range s.candidateVerdicts {
		if v.ScanID == scanID {
			out = append(out, v)
		}
	}
	return out, nil
}
func (s *mockStore) CountCandidateVerdictsByType(ctx context.Context, scanID string) (map[string]int, error) {
	out := map[string]int{}
	for _, v := range s.candidateVerdicts {
		if v.ScanID == scanID {
			out[v.VulnType]++
		}
	}
	return out, nil
}

func (s *mockStore) UpsertVerificationResult(ctx context.Context, r *db.VerificationResult) (int64, error) {
	return 0, nil
}
func (s *mockStore) ListVerificationResults(ctx context.Context, scanID string) ([]db.VerificationResult, error) {
	return nil, nil
}

func (s *mockStore) InsertScanStat(ctx context.Context, stat *db.ScanStat) (int64, error) {
	return 0, nil
}
func (s *mockStore) ListScanStats(ctx context.Context, scanID string) ([]*db.ScanStat, error) {
	return nil, nil
}
func (s *mockStore) GetLatestScanID(ctx context.Context) (string, error) {
	return "", nil
}
func (s *mockStore) CountFindingsByScanAndStatus(ctx context.Context, scanID, status string) (int, error) {
	return 0, nil
}
func (s *mockStore) ListFindingsByScanID(ctx context.Context, scanID string) ([]*db.Finding, error) {
	return nil, nil
}
func (s *mockStore) ListPerTypeStatus(ctx context.Context, scanID string, cwesForType func(string) []string) ([]*db.PerTypeStatus, error) {
	return nil, nil
}
func (s *mockStore) MarkAIStageDone(ctx context.Context, scanID, vulnType string) error {
	return nil
}

func (s *mockStore) UpsertScanRun(ctx context.Context, r *db.ScanRun) error { return nil }
func (s *mockStore) BeginScanRun(ctx context.Context, scanID string) error  { return nil }
func (s *mockStore) GetScanRun(ctx context.Context, scanID string) (*db.ScanRun, error) {
	return nil, nil
}
func (s *mockStore) ListScanRuns(ctx context.Context, limit int) ([]*db.ScanRun, error) {
	return nil, nil
}
func (s *mockStore) SetScanRunAIDuration(ctx context.Context, scanID string, ms int64, source string) error {
	return nil
}
func (s *mockStore) SetScanRunCompletionState(ctx context.Context, scanID, state string) error {
	return nil
}
func (s *mockStore) MarkStaleRunningAsFailed(ctx context.Context, excludeScanID string) (int, error) {
	return 0, nil
}
func (s *mockStore) StaleRunningScanIDs(ctx context.Context, excludeScanID string) ([]string, error) {
	return nil, nil
}
func (s *mockStore) InsertIncompleteTask(ctx context.Context, task *db.ScanIncompleteTask) error {
	return nil
}
func (s *mockStore) ListIncompleteTasks(ctx context.Context, scanID string) ([]*db.ScanIncompleteTask, error) {
	return nil, nil
}
func (s *mockStore) GetMeta(ctx context.Context, key string) (string, bool, error) {
	return "", false, nil
}
func (s *mockStore) SetMeta(ctx context.Context, key, value string) error { return nil }

var _ = fmt.Sprintf
