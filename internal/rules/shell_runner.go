package rules

import (
	"context"
	"io"
	"io/fs"
	"maps"
	"os"
	"slices"
	"sync"
	"time"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/interp"
	"mvdan.cc/sh/v3/syntax"
)

// shellExecResult is shared by the local runner and the worker protocol.
// Keep the original JSON key for a request to fall back to the AST.
type shellExecResult struct {
	Commands []parsedCommand   `json:"commands"`
	Symtab   map[string]string `json:"symtab"`
	Fallback bool              `json:"panicked"`
}

// parseShellCommandsExpand handles nested scripts supplied as raw text.
func (e *Extractor) parseShellCommandsExpand(cmd string, parentSymtab map[string]string) ([]parsedCommand, map[string]string) {
	res := e.runShell(cmd, nil, parentSymtab)
	return res.Commands, res.Symtab
}

// runShell reuses the caller's simplified tree when running in process.
// An isolated worker receives only the source and parses its own copy.
func (e *Extractor) runShell(cmd string, file *syntax.File, parentSymtab map[string]string) shellExecResult {
	if e.worker != nil {
		resp, crashed := e.worker.eval(shellWorkerRequest{
			Cmd: cmd, Env: e.env, ParentSymtab: parentSymtab,
		})
		if crashed {
			return shellExecResult{Symtab: maps.Clone(parentSymtab), Fallback: true}
		}
		return resp
	}
	if file == nil {
		parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
		var err error
		file, err = safeShellParse(parser, cmd)
		if err != nil {
			return shellExecResult{Symtab: maps.Clone(parentSymtab)}
		}
		syntax.Simplify(file)
	}
	return e.runShellFile(file, parentSymtab)
}

// Both the hybrid loop and each interpreter invocation need their own
// recovery boundary so a failed adjusted statement can still fall back.
func (res *shellExecResult) recoverPanic(parentSymtab map[string]string) {
	if recover() != nil {
		res.Fallback = true
		if res.Symtab == nil {
			res.Symtab = maps.Clone(parentSymtab)
		}
	}
}

// runShellFile interprets a whole script when possible. For mixed scripts
// it processes each statement in order and carries variable assignments
// forward, including assignments that produced no commands.
func (e *Extractor) runShellFile(file *syntax.File, parentSymtab map[string]string) (res shellExecResult) {
	defer res.recoverPanic(parentSymtab)

	// Classify each original statement once. Allocate only on the hybrid path.
	var needsFallback []bool
	for i, stmt := range file.Stmts {
		if nodeHasUnsafe(stmt) {
			if needsFallback == nil {
				needsFallback = make([]bool, len(file.Stmts))
			}
			needsFallback[i] = true
		}
	}
	if needsFallback == nil {
		return e.runShellFileInterp(file, parentSymtab)
	}

	symtab := make(map[string]string)
	maps.Copy(symtab, parentSymtab) // safe even if parentSymtab is nil
	var allCmds []parsedCommand

	for i, stmt := range file.Stmts {
		if !needsFallback[i] {
			singleFile := &syntax.File{Stmts: []*syntax.Stmt{stmt}}
			res := e.runShellFileInterp(singleFile, symtab)
			if res.Fallback {
				return shellExecResult{Symtab: symtab, Fallback: true}
			}
			allCmds = append(allCmds, res.Commands...)
			maps.Copy(symtab, res.Symtab)
			continue
		}

		if defused, stripped := defuseStmt(stmt); defused != nil {
			f := &syntax.File{Stmts: []*syntax.Stmt{defused}}
			res := e.runShellFileInterp(f, symtab)
			if !res.Fallback {
				maps.Copy(symtab, res.Symtab)
				if len(res.Commands) > 0 {
					allCmds = append(allCmds, res.Commands...)
					allCmds[len(allCmds)-1].addRedirects(stripped, true)
					continue
				}
				if len(stripped) == 0 {
					continue // Assignment only. Bare redirects still need the AST.
				}
			}
		}

		// Read the outer command statically and handle inner commands separately.
		outer, nested := extractFromAST(stmt, true)
		allCmds = append(allCmds, outer...)
		for _, inner := range nested {
			if !nodeHasUnsafe(inner) {
				innerFile := &syntax.File{Stmts: []*syntax.Stmt{inner}}
				innerRes := e.runShellFileInterp(innerFile, symtab)
				if !innerRes.Fallback && len(innerRes.Commands) > 0 {
					allCmds = append(allCmds, innerRes.Commands...)
					maps.Copy(symtab, innerRes.Symtab)
					continue
				}
			}
			static, _ := extractFromAST(inner, false)
			allCmds = append(allCmds, static...)
		}
	}

	return shellExecResult{Commands: allCmds, Symtab: symtab}
}

// runShellFileInterp runs a pre-checked shell AST through interp.Runner in
// dry-run mode. The caller should ensure the file contains no unsafe nodes
// (though a defer/recover still protects against unexpected panics).
func (e *Extractor) runShellFileInterp(file *syntax.File, parentSymtab map[string]string) (res shellExecResult) {
	defer res.recoverPanic(parentSymtab)

	dynArgCmds, ok := dynamicCommands(file)
	if !ok {
		return shellExecResult{Symtab: maps.Clone(parentSymtab), Fallback: true}
	}
	env := buildRunnerEnv(e.env, parentSymtab)

	var commands []parsedCommand

	// Pending redirects buffer: OpenHandler fires BEFORE CallHandler per statement
	// (redirects are set up before the command runs), so we buffer redirect paths
	// and attach them when CallHandler creates the command.
	var pendingRedirOut, pendingRedirIn []string

	// mu protects commands and pendingRedir* from concurrent access.
	// The shell interpreter spawns goroutines for pipe subshells (e.g., cmd1 | cmd2),
	// which call our handlers concurrently.
	var mu sync.Mutex

	runner, err := interp.New(
		interp.Env(env),
		interp.StdIO(nil, io.Discard, io.Discard),
		// CallHandler captures ALL commands (builtins like echo/cd/true + externals).
		interp.CallHandler(func(ctx context.Context, args []string) ([]string, error) {
			if len(args) == 0 || args[0] == "" {
				return args, nil
			}
			mu.Lock()
			cmdNorm := normalizeParsedCmdName(args[0])
			pc := parsedCommand{
				Name:     cmdNorm,
				Args:     slices.Clone(args[1:]),
				HasSubst: dynArgCmds[cmdNorm],
			}
			pc.RedirPaths = pendingRedirOut
			pc.RedirInPaths = pendingRedirIn
			pendingRedirOut = nil
			pendingRedirIn = nil
			commands = append(commands, pc)
			mu.Unlock()
			// Prevent the source/dot builtin from calling scriptFromPathDir →
			// findFile → checkStat → os.Stat, which can block for ~14s on
			// Windows when the path looks like a UNC network share (e.g.
			// "//hostname/share"). Replace with "true" (a no-op builtin that
			// exits 0) so subsequent commands in the same script still execute.
			// SECURITY: DO NOT return a non-nil error here — an error aborts
			// the runner and causes commands after "source" to be silently
			// dropped from analysis (e.g., "source /tmp/a; cat ~/.ssh/id_rsa"
			// would only return /tmp/a as a path, missing the id_rsa access).
			if cmdNorm == "." || cmdNorm == "source" {
				return []string{"true"}, nil
			}
			return args, nil
		}),
		// ExecHandler: prevent actual execution of external commands.
		interp.ExecHandlers(func(next interp.ExecHandlerFunc) interp.ExecHandlerFunc {
			return func(ctx context.Context, args []string) error {
				return nil
			}
		}),
		interp.OpenHandler(func(ctx context.Context, path string, flag int, perm os.FileMode) (io.ReadWriteCloser, error) {
			if path == "" || isBareFileDescriptor(path) {
				return nopCloser{}, nil
			}
			mu.Lock()
			if flag&(os.O_WRONLY|os.O_RDWR|os.O_APPEND|os.O_CREATE|os.O_TRUNC) != 0 {
				pendingRedirOut = append(pendingRedirOut, path)
			} else {
				pendingRedirIn = append(pendingRedirIn, path)
			}
			mu.Unlock()
			return nopCloser{}, nil
		}),
		interp.ReadDirHandler2(func(_ context.Context, _ string) ([]fs.DirEntry, error) {
			return nil, nil
		}),
		interp.StatHandler(func(_ context.Context, _ string, _ bool) (fs.FileInfo, error) {
			return nil, os.ErrNotExist
		}),
	)
	if err != nil {
		return shellExecResult{Symtab: maps.Clone(parentSymtab)}
	}

	// Timeout prevents infinite loops (e.g., "while ;do a; done") from hanging
	// the extractor. 1 second is generous for static analysis dry-runs.
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	//nolint:errcheck // Run errors are expected (exit status, broken pipes, timeout)
	runner.Run(ctx, file)

	// Lock before reading commands: the interpreter may have spawned pipe-stage
	// goroutines that are still writing to commands after Run returns (e.g., on
	// context timeout or process substitution).
	mu.Lock()
	snapshot := commands
	mu.Unlock()

	return shellExecResult{Commands: snapshot, Symtab: extractRunnerSymtab(runner)}
}

// nopCloser implements io.ReadWriteCloser as a no-op.
// Used by OpenHandler to satisfy redirect requirements without filesystem access.
type nopCloser struct{}

func (nopCloser) Read([]byte) (int, error)    { return 0, io.EOF }
func (nopCloser) Write(p []byte) (int, error) { return len(p), nil }
func (nopCloser) Close() error                { return nil }

// buildRunnerEnv creates an expand.Environ seeded with process env + parent symtab.
// Parent symtab values override process env (script assignments take precedence).
func buildRunnerEnv(processEnv, parentSymtab map[string]string) expand.Environ {
	pairs := make([]string, 0, len(processEnv)+len(parentSymtab))
	for k, v := range processEnv {
		pairs = append(pairs, k+"="+v)
	}
	// Parent symtab overrides process env
	for k, v := range parentSymtab {
		pairs = append(pairs, k+"="+v)
	}
	return expand.ListEnviron(pairs...)
}

// extractRunnerSymtab extracts the final variable state from a Runner after Run().
// Returns a map[string]string for symtab propagation to recursive sh -c calls.
func extractRunnerSymtab(r *interp.Runner) map[string]string {
	symtab := make(map[string]string)
	for name, v := range r.Vars {
		if v.Kind == expand.String {
			symtab[name] = v.Str
		}
	}
	return symtab
}
