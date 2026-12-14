package plugin

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/BakeLens/crust/internal/processwrap"
)

// ExecResult holds the result of executing a command under an executor.
type ExecResult struct {
	ExitCode int
	Stdout   []byte
	Stderr   []byte
}

// Executor runs commands under OS-level enforcement (e.g., sandbox).
// At most one Executor can be registered. Unlike Plugin (per tool call,
// multiple allowed, concurrent evaluation), an Executor takes ownership
// of command execution — the command runs exactly once under its enforcement.
//
// Two execution modes:
//   - Exec: runs a command and captures stdout/stderr (short-lived commands).
//   - Wrap: returns a processwrap.Result for the caller to manage stdin/stdout
//     (long-running processes like MCP servers). Policy is delivered via
//     JSON-RPC handshake on stdin before switching to passthrough mode.
//     Returns nil if the executor binary is not available.
type Executor interface {
	processwrap.Wrapper
	Name() string

	// Exec runs a short-lived command under enforcement and captures output.
	Exec(ctx context.Context, cmd []string, policy json.RawMessage) (*ExecResult, error)
}

// WrapResult is the prepared command and handshake shared with the stdio proxy.
type WrapResult = processwrap.Result

// RegisterExecutor sets the executor. At most one allowed.
// Returns an error if an executor is already registered or the registry is closing.
func (r *Registry) RegisterExecutor(e Executor) error {
	if r.closing.Load() {
		return errors.New("registry is closing")
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.executor != nil {
		return errors.New("executor already registered: " + r.executor.Name())
	}
	r.executor = e
	log.Info("executor registered: %s (available: %v)", e.Name(), e.Available())
	return nil
}

// Executor returns the registered executor, or nil.
func (r *Registry) Executor() Executor {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.executor
}
