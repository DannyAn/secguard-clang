package evidence

import (
	"context"
	"strconv"
	"strings"

	"github.com/DannyAn/secguard-clang/internal/db"
	"github.com/DannyAn/secguard-clang/internal/log"
	"github.com/DannyAn/secguard-clang/internal/parser"
)

// BlockingWhileLockedDetector flags a possibly-blocking or long-running call
// that executes while a synchronization lock is held (CWE-662). A thread that
// blocks inside a critical section keeps every other thread waiting on the
// same lock: response latency, throughput collapse, and (through lock chains)
// indirect deadlock.
//
// It reuses the same primitives the race/deadlock detectors built — the
// statement CFG, the pthread/mtx lock tables, and the pure lock-wrapper census
// — and adds a per-mutex must-hold dataflow so a blocking call is reported only
// when at least one lock is DEFINITELY held on every path reaching it. The
// "definitely held" direction is the fail-open one: a call the pipeline cannot
// prove is inside a critical section is never reported, because a false
// positive on this rule would flood the AI with "move the I/O outside the
// lock" advice that breaks shared-state consistency.
type BlockingWhileLockedDetector struct {
	store  db.Store
	parser *parser.Parser
	logger *log.Logger
}

func NewBlockingWhileLockedDetector(store db.Store, p *parser.Parser, logger *log.Logger) *BlockingWhileLockedDetector {
	return &BlockingWhileLockedDetector{store: store, parser: p, logger: logger}
}

func (d *BlockingWhileLockedDetector) Name() string { return "blocking_while_locked" }

func (d *BlockingWhileLockedDetector) Domain() string { return "concurrency" }

func (d *BlockingWhileLockedDetector) Capabilities() []string {
	return []string{"lock-state-tracking", "blocking-operation-in-critical-section"}
}

// blockingLockCalls / blockingUnlockCalls are the lock/unlock primitive pairs
// this detector recognizes. They are kept separate from race_condition's
// lockCalls/unlockCalls because this rule adds trylock/timedlock and kernel
// lock primitives whose semantics differ (a trylock/timedlock can fail), and
// widening the shared table would silently change the race detector's model.
var blockingLockCalls = map[string]string{
	"pthread_mutex_lock":      "mutex",
	"pthread_mutex_timedlock": "mutex",
	"pthread_rwlock_rdlock":   "rwlock",
	"pthread_rwlock_wrlock":   "rwlock",
	"pthread_spin_lock":       "spinlock",
	"mtx_lock":                "mtx",
	"EnterCriticalSection":    "critical_section",
	"EnterSRWLock":            "srwlock",
	"mutex_lock":              "kernel_mutex",
	"spin_lock":               "kernel_spinlock",
	"down":                    "semaphore",
}

var blockingTrylockCalls = map[string]string{
	"pthread_mutex_trylock": "mutex",
	"pthread_spin_trylock":  "spinlock",
}

var blockingUnlockCalls = map[string]string{
	"pthread_mutex_unlock":  "mutex",
	"pthread_rwlock_unlock": "rwlock",
	"pthread_spin_unlock":   "spinlock",
	"mtx_unlock":            "mtx",
	"LeaveCriticalSection":  "critical_section",
	"LeaveSRWLock":          "srwlock",
	"mutex_unlock":          "kernel_mutex",
	"spin_unlock":           "kernel_spinlock",
	"up":                    "semaphore",
}

// blockingAPICategory classifies one blocking-capable call by the resource it
// waits on. The category is a SIGNAL, not a verdict: whether the call actually
// blocks depends on socket flags, file type, timeout arguments and execution
// context, none of which a name match can prove. The AI judges the call site.
type blockingAPICategory struct {
	category string
}

var blockingAPIs = map[string]blockingAPICategory{
	// Network: blocking depends on the socket's blocking mode / MSG_DONTWAIT.
	"recv":     {category: "network_io"},
	"recvfrom": {category: "network_io"},
	"recvmsg":  {category: "network_io"},
	"send":     {category: "network_io"},
	"sendto":   {category: "network_io"},
	"sendmsg":  {category: "network_io"},
	"accept":   {category: "network_io"},
	"connect":  {category: "network_io"},

	// File/stream I/O: blocking depends on the fd/file type (regular file vs
	// pipe/socket/FIFO/terminal).
	"read":    {category: "file_io"},
	"write":   {category: "file_io"},
	"fread":   {category: "file_io"},
	"fwrite":  {category: "file_io"},
	"fgets":   {category: "file_io"},
	"fgetc":   {category: "file_io"},
	"getc":    {category: "file_io"},
	"getchar": {category: "file_io"},
	"scanf":   {category: "file_io"},
	"fscanf":  {category: "file_io"},
	"getline": {category: "file_io"},
	"fopen":   {category: "file_io"},

	// Process / subprocess: the call waits for external completion.
	"system":  {category: "process_wait"},
	"popen":   {category: "process_wait"},
	"wait":    {category: "process_wait"},
	"waitpid": {category: "process_wait"},
	"wait3":   {category: "process_wait"},
	"wait4":   {category: "process_wait"},

	// Thread / synchronization waits.
	"pthread_join":         {category: "thread_wait"},
	"sem_wait":             {category: "sync_wait"},
	"sem_timedwait":        {category: "sync_wait"},
	"pthread_barrier_wait": {category: "sync_wait"},

	// Sleep / event waits. A zero timeout is a non-blocking poll.
	"sleep":      {category: "event_wait"},
	"usleep":     {category: "event_wait"},
	"nanosleep":  {category: "event_wait"},
	"poll":       {category: "event_wait"},
	"select":     {category: "event_wait"},
	"pselect":    {category: "event_wait"},
	"epoll_wait": {category: "event_wait"},
}

// isBlockingAPIName reports whether name is a blocking-capable call and its
// category. A call recognized only by name is handed to the AI as suspected,
// never auto-confirmed (see the issue's §4.2: the name is not sufficient
// evidence of blocking).
func isBlockingAPIName(name string) (string, bool) {
	c, ok := blockingAPIs[name]
	return c.category, ok
}

// isNonBlockingCall reports whether a blocking-capable call's arguments show an
// explicit non-blocking or finite-zero-wait mode: MSG_DONTWAIT on the socket
// calls, or a zero timeout on poll/select/epoll_wait. A zero timeout still
// returns immediately, so reporting it as "blocks while locked" is a false
// positive. Finite NON-zero timeouts are still flagged — a bounded wait can
// still hold the lock long enough to stall others (the issue's §5.1).
func isNonBlockingCall(name string, args []string) bool {
	if strings.HasPrefix(name, "recv") || strings.HasPrefix(name, "send") || name == "recvmsg" || name == "sendmsg" {
		for _, a := range args {
			if strings.Contains(a, "MSG_DONTWAIT") {
				return true
			}
		}
	}
	switch name {
	case "poll", "select", "pselect":
		// poll/select take a timeout as the LAST argument; a literal 0 is a
		// pure poll. Negative timeouts are also non-blocking for poll/select.
		if len(args) >= 1 {
			t := strings.TrimSpace(args[len(args)-1])
			if t == "0" || t == "-1" {
				return true
			}
		}
	case "epoll_wait":
		if len(args) >= 4 {
			t := strings.TrimSpace(args[3])
			if t == "0" {
				return true
			}
		}
	}
	return false
}

// blockingLockKind resolves a lock/unlock/trylock primitive's operation kind,
// or an empty kind when the name is not a recognized primitive.
func blockingLockKind(name string) (kind string, isLock, isUnlock, isTrylock bool) {
	if k, ok := blockingLockCalls[name]; ok {
		return k, true, false, false
	}
	if k, ok := blockingUnlockCalls[name]; ok {
		return k, false, true, false
	}
	if k, ok := blockingTrylockCalls[name]; ok {
		return k, false, false, true
	}
	return "", false, false, false
}

// collectBlockingLockWrapper recognizes a pure lock/unlock WRAPPER function —
// one whose body's only calls are a lock primitive (with no unlock) or an
// unlock primitive (with no lock). A critical-section helper (which both locks
// and unlocks) is NOT a pure wrapper: its caller does not hold the lock before
// the call, so treating it as a lock would mis-credit the held state.
func collectBlockingLockWrapper(calls []parser.Node, f *db.Function, lockWrappers, unlockWrappers map[string]string) {
	var locked, unlocked string
	otherCall := false
	for _, call := range calls {
		if !funcLineRange(f, call.StartLine()) {
			continue
		}
		name := extractCallName(call)
		mutex := strings.TrimPrefix(strings.TrimSpace(extractFirstArg(call)), "&")
		if _, ok := blockingLockCalls[name]; ok {
			if locked == "" {
				locked = mutex
			}
		} else if _, ok := blockingUnlockCalls[name]; ok {
			if unlocked == "" {
				unlocked = mutex
			}
		} else if _, ok := blockingTrylockCalls[name]; ok {
			if locked == "" {
				locked = mutex
			}
		} else {
			otherCall = true
		}
	}
	if locked != "" && unlocked == "" && !otherCall {
		lockWrappers[f.Name] = locked
		return
	}
	if unlocked != "" && locked == "" && !otherCall {
		unlockWrappers[f.Name] = unlocked
	}
}

// blockingMutexArgOrWrapper resolves a call to the mutex it locks/unlocks and
// the operation kind, considering both direct primitives and pure wrappers.
func blockingMutexArgOrWrapper(call parser.Node, lockWrappers, unlockWrappers map[string]string) (mutex, kind string, isLock, isUnlock, isTrylock bool) {
	name := extractCallName(call)
	arg := strings.TrimPrefix(strings.TrimSpace(extractFirstArg(call)), "&")
	if k, l, u, t := blockingLockKind(name); l {
		return arg, k, true, false, false
	} else if u {
		return arg, k, false, true, false
	} else if t {
		return arg, k, false, false, true
	}
	if m, ok := lockWrappers[name]; ok {
		return m, "", true, false, false
	}
	if m, ok := unlockWrappers[name]; ok {
		return m, "", false, true, false
	}
	return "", "", false, false, false
}

func (d *BlockingWhileLockedDetector) Detect(ctx context.Context) (DetectResult, error) {
	result := DetectResult{}

	err := forEachFile(ctx, d.store, d.parser, d.logger, func(file *db.File, root parser.Node, funcs []*db.Function, tree *parser.Tree) {
		funcDefs := root.FindAll("function_definition")
		bodies := functionBodyMap(funcDefs)
		calls := root.FindAll("call_expression")

		lockWrappers := make(map[string]string)
		unlockWrappers := make(map[string]string)
		for _, f := range funcs {
			collectBlockingLockWrapper(calls, f, lockWrappers, unlockWrappers)
		}

		for _, f := range funcs {
			body, ok := bodies[f.StartLine]
			if !ok || body.Kind() != "compound_statement" {
				continue
			}
			cfg, lease := buildStmtCFGFromCtx(ctx, f, body, tree)
			if lease != nil {
				defer lease.Release()
			}

			held := mustHoldLocksAtNode(ctx, f, body, tree, calls, lockWrappers, unlockWrappers)

			for _, call := range calls {
				if !funcLineRange(f, call.StartLine()) {
					continue
				}
				name := extractCallName(call)
				category, isBlocking := isBlockingAPIName(name)
				if !isBlocking {
					continue
				}
				if isNonBlockingCall(name, extractCallArgs(call)) {
					continue
				}
				node := cfg.NodeAt(call.StartLine())
				if node == nil {
					continue
				}
				mutex := held[node.ID]
				if mutex == "" {
					continue
				}
				lockLine, unlockLine, kind := d.lockSiteFor(calls, f, mutex, call.StartLine(), lockWrappers, unlockWrappers)
				props := map[string]string{
					"variable":    mutex,
					"function":    name,
					"expression":  call.OriginalText(),
					"category":    category,
					"mutex":       mutex,
					"lock_line":   strconv.Itoa(lockLine),
					"unlock_line": strconv.Itoa(unlockLine),
					"lock_kind":   kind,
				}
				if emitEvent(ctx, d.store, d.logger, "BLOCKING_WHILE_LOCKED", f.ID, &db.Location{FileID: file.ID, Line: call.StartLine(), Column: call.StartColumn()}, props) {
					result.EventsCreated++
				}
			}
		}
	})
	return result, err
}

// lockSiteFor returns the held mutex's acquisition line, the first matching
// unlock line after it (0 when none exists), and its lock kind, for the
// evidence narrative. The held fact itself comes from mustHoldLocksAtNode; this
// line scan only supplies the report's "lock at N, release at M" provenance.
func (d *BlockingWhileLockedDetector) lockSiteFor(calls []parser.Node, f *db.Function, mutex string, sinkLine int, lockWrappers, unlockWrappers map[string]string) (lockLine, unlockLine int, kind string) {
	for _, call := range calls {
		if !funcLineRange(f, call.StartLine()) {
			continue
		}
		m, k, isLock, isUnlock, _ := blockingMutexArgOrWrapper(call, lockWrappers, unlockWrappers)
		if m != mutex {
			continue
		}
		if isLock && call.StartLine() < sinkLine && call.StartLine() > lockLine {
			lockLine = call.StartLine()
			if k != "" {
				kind = k
			}
		}
		if isUnlock && call.StartLine() > lockLine && (unlockLine == 0 || call.StartLine() < unlockLine) {
			unlockLine = call.StartLine()
		}
	}
	return lockLine, unlockLine, kind
}

// mustHoldLocksAtNode returns, per CFG statement node, the mutex DEFINITELY
// held when execution reaches that node — a forward must-analysis. A mutex is
// held iff every path from the function entry acquires it without a later
// release, so a conditionally-acquired mutex never protects a later call. This
// is the opposite direction from a may-analysis: a call is flagged only when
// the lock is held on every path, which keeps this rule's false positives low.
func mustHoldLocksAtNode(ctx context.Context, f *db.Function, body parser.Node, tree *parser.Tree, calls []parser.Node, lockWrappers, unlockWrappers map[string]string) map[int]string {
	cfg, lease := buildStmtCFGFromCtx(ctx, f, body, tree)
	if lease != nil {
		defer lease.Release()
	}

	mutexSet := make(map[string]bool)
	lockAt := make(map[int]string)
	unlockAt := make(map[int]string)
	tryAt := make(map[int]string)
	for _, call := range calls {
		if !funcLineRange(f, call.StartLine()) {
			continue
		}
		mutex, _, isLock, isUnlock, isTrylock := blockingMutexArgOrWrapper(call, lockWrappers, unlockWrappers)
		if mutex == "" {
			continue
		}
		mutexSet[mutex] = true
		if node := cfg.NodeAt(call.StartLine()); node != nil {
			switch {
			case isLock:
				lockAt[node.ID] = mutex
			case isUnlock:
				unlockAt[node.ID] = mutex
			case isTrylock:
				tryAt[node.ID] = mutex
			}
		}
	}

	// trySuccess/tryFail map a trylock node to the successors reached when the
	// trylock SUCCEEDS (lock held) vs FAILS (lock not held). Only the direct
	// condition form is resolved: `if (trylock(&m) == 0) { ... }` and
	// `if (trylock(&m) != 0) { ... }`. A trylock whose result is stored in a
	// variable and tested later is conservatively treated as NOT acquiring the
	// lock (the held state is never established on the fall-through path).
	trySuccess := make(map[int]map[int]bool)
	tryFail := make(map[int]map[int]bool)
	for _, node := range cfg.Nodes {
		if node.Kind != "stmt" || node.Stmt.Kind() != "if_statement" {
			continue
		}
		cond := node.Stmt.ChildByFieldName("condition")
		if cond == nil {
			continue
		}
		text := cond.Text()
		var mutex string
		for _, call := range cond.FindAll("call_expression") {
			name := extractCallName(call)
			if _, isTry := blockingTrylockCalls[name]; isTry {
				mutex = strings.TrimPrefix(strings.TrimSpace(extractFirstArg(call)), "&")
				break
			}
		}
		if mutex == "" {
			continue
		}
		success := map[int]bool{}
		fail := map[int]bool{}
		eqZero := strings.Contains(text, "== 0") || strings.Contains(text, "==0")
		neZero := strings.Contains(text, "!= 0") || strings.Contains(text, "!=0")
		if eqZero {
			for _, s := range node.TrueSuccs {
				success[s] = true
			}
			for _, s := range node.FalseSuccs {
				fail[s] = true
			}
		} else if neZero {
			for _, s := range node.FalseSuccs {
				success[s] = true
			}
			for _, s := range node.TrueSuccs {
				fail[s] = true
			}
		} else {
			// An unmodeled comparison: keep the lock NOT held on every branch.
			continue
		}
		tryAt[node.ID] = mutex
		trySuccess[node.ID] = success
		tryFail[node.ID] = fail
	}

	// notHeld[m] = the set of nodes reachable from entry WITHOUT holding m.
	notHeld := make(map[string]map[int]bool, len(mutexSet))
	for m := range mutexSet {
		notHeld[m] = make(map[int]bool)
		type state struct{ node, held int }
		visited := make(map[state]bool)
		queue := []state{{cfg.Entry, 0}}
		visited[state{cfg.Entry, 0}] = true
		notHeld[m][cfg.Entry] = true
		for len(queue) > 0 {
			s := queue[0]
			queue = queue[1:]
			for _, succ := range cfg.Nodes[s.node].Succs {
				held := s.held
				switch {
				case lockAt[s.node] == m:
					held = 1
				case unlockAt[s.node] == m:
					held = 0
				case tryAt[s.node] == m:
					if trySuccess[s.node] != nil && trySuccess[s.node][succ] {
						held = 1
					} else if tryFail[s.node] != nil && tryFail[s.node][succ] {
						held = 0
					}
				}
				ns := state{succ, held}
				if visited[ns] {
					continue
				}
				visited[ns] = true
				if held == 0 {
					notHeld[m][succ] = true
				}
				queue = append(queue, ns)
			}
		}
	}

	result := make(map[int]string)
	for _, node := range cfg.Nodes {
		if node.Kind != "stmt" {
			continue
		}
		for m := range mutexSet {
			if !notHeld[m][node.ID] {
				result[node.ID] = m
				break
			}
		}
	}
	return result
}
