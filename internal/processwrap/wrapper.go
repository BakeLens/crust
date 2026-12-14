// Package processwrap defines the handshake between a process wrapper and a stdio proxy.
package processwrap

import (
	"context"
	"encoding/json"
	"os/exec"
)

// Wrapper prepares a long-running command for the proxy to start.
type Wrapper interface {
	Available() bool
	// Wrap returns nil if the wrapper cannot prepare the command.
	Wrap(ctx context.Context, cmd []string, policy json.RawMessage) *Result
}

// Result is an unstarted command and its initial JSON request. The proxy
// pipes stdin/stdout, starts Cmd, writes Handshake and waits for "ready"
// before forwarding application traffic.
type Result struct {
	Cmd       *exec.Cmd
	Handshake []byte
}
