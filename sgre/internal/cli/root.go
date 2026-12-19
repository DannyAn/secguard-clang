package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/DannyAn/secguard-clang/internal/apikb"
	"github.com/DannyAn/secguard-clang/internal/config"
	"github.com/DannyAn/secguard-clang/internal/db"
	"github.com/DannyAn/secguard-clang/internal/log"
	"github.com/DannyAn/secguard-clang/internal/macros"
	"github.com/DannyAn/secguard-clang/internal/planner"
	"github.com/DannyAn/secguard-clang/internal/report"
)

// Version is the release version. It is a var (not const) so `go build
// -ldflags "-X github.com/DannyAn/secguard-clang/internal/cli.Version=<v>"`
// can inject the release version at build time; the fallback matches VERSION.
var Version = "0.13.0"

func Execute(ctx context.Context, args []string) int {
	// Sync the db layer's supported-CWE set from the planner registry so the
	// two never drift. This is the single injection point — every VulnTypeSpec
	// carries its CWE, and AllCWEs() is the authoritative set.
	db.SetSupportedCWEs(planner.AllCWEs())
	// Stamp the release version into the report layer so SARIF and markdown
	// reports carry the actual build version, not a hardcoded constant.
	report.ToolVersion = Version
	// A finding report that sends the reader back into an editor to judge the
	// code is incomplete, so verdict files and SARIF results embed the source
	// region. --context-lines N sets the window per side; 0 disables embedding
	// (for repositories whose source must not be copied into artifacts).
	if raw := parseStringFlag(args, "context-lines"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			WriteErrorJSON(fmt.Sprintf("invalid --context-lines %q (expected a non-negative integer; 0 disables source context)", raw))
			return 1
		}
		report.ContextLines = n
	}
	// It is a global flag, so strip it before per-command parsing — otherwise a
	// subcommand would read "--context-lines" as its positional argument.
	args = removeFlag(args, "context-lines")

	// --config <path> overrides the secguard.toml location (default: platform
	// config dir, or SECGUARD_CONFIG env var). It is a global flag, so strip it
	// before per-command parsing.
	config.SetExplicitPath(parseStringFlag(args, "config"))
	args = removeFlag(args, "config")

	// Register project-declared allocator/deallocator names (secguard.toml
	// [allocators]/[deallocators]) so the memory detectors treat wrappers like
	// nat_malloc/nat_free the same as malloc/free.
	cfg, err := config.LoadE()
	if err != nil {
		WriteErrorJSON(fmt.Sprintf("failed to load configuration: %v", err))
		return 1
	}
	// The candidate evidence window (the AI classifier's input) is configurable
	// via [scan] candidate_context_lines (default 20), separate from the
	// findings/SARIF --context-lines window above.
	report.CandidateContextLines = cfg.CandidateContextLines()
	for _, n := range cfg.AllocatorNames() {
		apikb.RegisterAllocator(n)
	}
	for _, n := range cfg.DeallocatorNames() {
		apikb.RegisterDeallocator(n)
	}
	for _, n := range cfg.SanitizeFunctionNames() {
		apikb.RegisterPathSanitizer(n)
	}
	for _, n := range cfg.NonNullReturnNames() {
		apikb.RegisterNonNullReturning(n)
	}
	for _, n := range cfg.NonNullParamNames() {
		apikb.RegisterNonNullParam(n)
	}
	for _, n := range cfg.OwnershipTransferCallNames() {
		apikb.RegisterOwnershipTransfer(n)
	}
	for algorithm, reason := range cfg.AcceptedCryptoAlgorithms() {
		apikb.RegisterAcceptedCryptoAlgorithm(algorithm, reason)
	}
	for name, idx := range cfg.IntegerOverflowTruncatingWrappers() {
		apikb.RegisterTruncatingWrapper(name, idx)
	}
	macros.RegisterInitializationMacros(cfg.UninitInitializationMacros())

	if len(args) == 0 {
		printUsage()
		return 0
	}

	// Per-subcommand --help/-h interception. Must run before the switch so
	// `secguard report --help` prints report usage instead of falling through
	// into runReportCmd (which treats --help as a no-op flag and executes).
	if dispatchHelp(args) {
		return 0
	}

	switch args[0] {
	case "--help", "-h", "help":
		printUsage()
		return 0
	case "--version", "-v", "version":
		fmt.Fprintln(os.Stdout, Version)
		return 0
	case "index":
		return runIndexCmd(ctx, args[1:])
	case "scan":
		return runScanCmd(ctx, args[1:])
	case "diff":
		return runDiffCmd(ctx, args[1:])
	case "pr":
		return runPrCmd(ctx, args[1:])
	case "mr":
		return runMrCmd(ctx, args[1:])
	case "status":
		return runStatusCmd(ctx, args[1:])
	case "metrics":
		return runMetricsCmd(ctx, args[1:])
	case "query":
		return runQueryCmd(ctx, args[1:])
	case "types":
		return runTypesCmd()
	case "plan":
		return runPlanCmd(ctx, args[1:])
	case "report":
		return runReportCmd(ctx, args[1:])
	case "finalize":
		return runFinalizeCmd(ctx, args[1:])
	case "classify":
		return runClassifyCmd(ctx, args[1:])
	case "db":
		return runDbCmd(ctx, args[1:])
	case "def", "symbol":
		return runDefCmd(ctx, args[1:])
	case "verify":
		return runVerifyCmd(ctx, args[1:])
	case "schema":
		return runSchemaCmd(args[1:])
	case "config":
		return runConfigCmd(args[1:])
	default:
		WriteErrorJSON(fmt.Sprintf("unknown command %q; available: index, scan, diff, pr, mr, status, metrics, query, types, plan, report, finalize, classify, db, def, verify, schema, config", args[0]))
		return 1
	}
}

func printUsage() {
	fmt.Fprintln(os.Stdout, `secguard - AI-Augmented Program Security Analysis Platform

Usage:
  secguard index <path>    Index a C codebase
  secguard scan <path> [type-filter]  Full pipeline: index + plan (all types, or the
                           given comma/space-separated allow-list) + report
  secguard diff [<base>]   Review only changes base..HEAD (base defaults to HEAD~1)
  secguard pr [--base <b>] Review a PR/MR diff (base defaults to merge-base with main/master)
  secguard mr [--base <b>] Alias of pr (GitLab)
  secguard status          Show index status (files, functions, staleness)
  secguard metrics         Show scan performance/convergence metrics (latest scan)
  secguard query <skill>   Run a skill query
  secguard types           List all vulnerability types + CWE (JSON)
  secguard plan <vuln>     Run convergence pipeline for a vulnerability type
  secguard report          Output all findings as JSON
  secguard finalize <scan_id>  Replay staged verdicts, settle types, and regenerate
                           result.sarif/findings/report.md from an interrupted scan
                           (run in an ordinary terminal after the host session dies)
  secguard classify <path> Classify candidates deterministically (--mode executor|agent, --dry-run, --batch-size N)
  secguard db <sql>        Execute SQL query on sgre.db, return JSON
  secguard def <symbol>    Resolve a function/macro/type definition from the index
  secguard verify [--claim <file>]  Verify structured Claims against SGRE facts
                            (Independent Verification Kernel, Shadow Mode)
  secguard schema [table]  Show DB schema for agent-queryable tables
  secguard config          Show the effective secguard.toml configuration

Flags:
  --db <path>         Path to sgre.db (default: .codeagent/secguard-clang/.sgre/sgre.db)
  --exclude <dirs>    Comma-separated directory basenames to skip (default: deps,third_party,vendor,external,node_modules,tests,test,fuzzing,contrib,examples)
  --skip-detectors <names> Comma-separated evidence detectors to skip for this scan (e.g. unchecked_return,memory_leak); their vuln types report 0
  --context-lines <n> Source lines embedded on each side of a finding in findings/ and SARIF (default 20, 0 disables)
  --help              Show usage
  --version           Show version`)
}

// parseDBFlag extracts an optional --db flag. explicit reports whether the flag
// was actually present, so callers can tell "no flag given" apart from the
// legacy ./sgre.db default and substitute the canonical per-project path.
func parseDBFlag(args []string) (dbPath string, explicit bool, remaining []string) {
	dbPath = "./sgre.db"
	for i := 0; i < len(args); i++ {
		if args[i] == "--db" && i+1 < len(args) {
			dbPath = args[i+1]
			explicit = true
			i++
		} else if strings.HasPrefix(args[i], "--db=") {
			dbPath = args[i][5:]
			explicit = true
		} else {
			remaining = append(remaining, args[i])
		}
	}
	return dbPath, explicit, remaining
}

// resolveDBPath returns the DB path a command should open: the explicit --db
// value when given, otherwise the canonical location under projectRoot
// (.codeagent/secguard-clang/.sgre/sgre.db) so intermediate results never land
// as a stray sgre.db in the source tree.
func resolveDBPath(explicit bool, dbPath, projectRoot string) string {
	if explicit {
		return dbPath
	}
	return report.GetDbPath(projectRoot)
}

// resolveExistingDBPath returns the path of an already-indexed database for a
// command that CONSUMES an existing scan (plan/report/status/metrics/db/query).
// An explicit --db is honored verbatim. Otherwise it searches the canonical
// location relative to cwd and then each parent directory for the first existing
// .codeagent/secguard-clang/.sgre/sgre.db (falling back to a legacy ./sgre.db at
// each level). This guarantees a command run from inside a scan/review output
// directory — a documented recovery step — opens the PROJECT's database instead
// of silently minting a second, empty sgre.db under the scan dir (the "two
// databases" bug: an extra 10-minute index build on top of the real one).
//
// The second return value reports whether an existing DB was found. Consumer
// commands must treat found==false as "no sgre.db found; run secguard scan first"
// and never call openStore (which would create an empty DB).
//
// The upward walk stops at the PROJECT ROOT (the first ancestor carrying a
// `.git` entry, checked inclusive). Without that boundary a stale DB from an
// enclosing checkout — a developer's own scan, a home-directory sgre.db — would
// be adopted silently by a command run somewhere underneath it, i.e. the command
// would analyze a different project than the one the caller is in. The DB at a
// project root IS found (the candidate paths are tested before the boundary
// check), so the documented "cd into scans/<id>/" flow is unchanged.
func resolveExistingDBPath(explicit bool, dbPath string) (string, bool) {
	cwd, err := os.Getwd()
	if err != nil || cwd == "" {
		return dbPath, false
	}
	return resolveExistingDBPathFrom(explicit, dbPath, cwd, "")
}

// resolveExistingDBPathFrom is the search behind resolveExistingDBPath, exposed
// to tests with an explicit start directory and an optional (inclusive) stop
// boundary. An empty stop keeps the project-root rule only.
//
// The seam exists because the production search is deliberately NOT hermetic: it
// walks a real filesystem, so a test that asserts "nothing above this temp dir
// has a DB" is only true on a machine whose ancestors happen to be clean. That
// is exactly why the old not-found test failed on any checkout whose TMPDIR sits
// inside the repository (a scan artifact in sgre/.codeagent was enough).
func resolveExistingDBPathFrom(explicit bool, dbPath, cwd, stop string) (string, bool) {
	if explicit {
		return dbPath, true
	}
	if cwd == "" {
		return dbPath, false
	}
	if stop != "" {
		stop = filepath.Clean(stop)
	}
	for dir := filepath.Clean(cwd); ; dir = filepath.Dir(dir) {
		canonical := report.GetDbPath(dir)
		if _, err := os.Stat(canonical); err == nil {
			return canonical, true
		}
		legacy := filepath.Join(dir, "sgre.db")
		if _, err := os.Stat(legacy); err == nil {
			return legacy, true
		}
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			break
		}
		if stop != "" && dir == stop {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
	}
	return report.GetDbPath(cwd), false
}

func openStore(ctx context.Context, dbPath string) (db.Store, error) {
	// Ensure the parent directory exists so a default canonical path
	// (.codeagent/secguard-clang/.sgre/sgre.db) opens cleanly on first use
	// rather than failing on a missing directory.
	if abs, err := filepath.Abs(dbPath); err == nil {
		if err := os.MkdirAll(filepath.Dir(abs), 0755); err != nil {
			return nil, err
		}
	}
	opts := db.OpenOptions{}
	if mb := config.Load().Scan.SQLiteCacheMB; mb > 0 {
		opts.CacheSizeKB = mb * 1024
	}
	if mb := config.Load().Scan.SQLiteMmapMB; mb > 0 {
		opts.MmapSizeBytes = int64(mb) * 1024 * 1024
	}
	d, err := db.OpenWithOptions(ctx, dbPath, opts)
	if err != nil {
		return nil, err
	}
	return db.NewStore(d), nil
}

func defaultLogger() *log.Logger {
	return log.Default()
}
