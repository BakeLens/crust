// Package sdk evaluates tool calls against Crust's built-in and caller-supplied
// rules and provides an optional project configuration scan. It does not
// start a proxy, install hooks, or execute tool calls.
package sdk

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/BakeLens/crust/internal/rules"
)

// Config configures a single engine. The zero value uses only built-in rules.
type Config struct {
	// RulesYAML adds a Crust rules document to the built-in rules.
	RulesYAML []byte
}

// ToolCall describes one proposed operation. Arguments must be a JSON object.
// A nil Arguments value represents an empty object.
type ToolCall struct {
	Name      string
	Arguments json.RawMessage
}

// Action is the response requested by a matching rule.
type Action string

const (
	ActionBlock Action = Action(rules.ActionBlock)
	ActionLog   Action = Action(rules.ActionLog)
	ActionAlert Action = Action(rules.ActionAlert)
)

// Decision describes the first matching rule. When Matched is false and
// Evaluate returned no error, no rule matched the call.
type Decision struct {
	Matched  bool
	Action   Action
	RuleName string
	Severity string
	Message  string
}

// Blocked reports whether the matching rule requests a block.
// Check the error from Evaluate before using the decision.
func (d Decision) Blocked() bool { return d.Matched && d.Action == ActionBlock }

// Engine owns a rule set. Use New to construct it and Close to release it.
// Its methods are safe for concurrent callers. Do not copy an Engine.
type Engine struct {
	mu   sync.RWMutex
	core *rules.Engine
}

// ErrClosed is returned by Evaluate on a closed or uninitialized Engine.
var ErrClosed = errors.New("crust: engine is closed")

// New loads the built-in rules and any additional rules in cfg.
// The context controls the lifetime of engine workers.
func New(ctx context.Context, cfg Config) (*Engine, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	core, err := rules.NewEngine(ctx, rules.EngineConfig{})
	if err != nil {
		return nil, fmt.Errorf("crust: create engine: %w", err)
	}
	if len(cfg.RulesYAML) > 0 {
		if err := core.AddRulesFromYAML(cfg.RulesYAML); err != nil {
			core.Close()
			return nil, fmt.Errorf("crust: load rules: %w", err)
		}
	}
	return &Engine{core: core}, nil
}

// Evaluate checks a single call. An error means there is no usable decision.
func (e *Engine) Evaluate(call ToolCall) (Decision, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.core == nil {
		return Decision{}, ErrClosed
	}
	if strings.TrimSpace(call.Name) == "" {
		return Decision{}, errors.New("crust: tool name is required")
	}
	args := bytes.TrimSpace(call.Arguments)
	if call.Arguments == nil {
		args = json.RawMessage("{}")
	} else if len(args) == 0 || args[0] != '{' || !json.Valid(call.Arguments) {
		return Decision{}, errors.New("crust: arguments must be a JSON object")
	}
	result := e.core.Evaluate(rules.ToolCall{Name: call.Name, Arguments: args})
	return Decision{
		Matched:  result.Matched,
		Action:   Action(result.Action),
		RuleName: result.RuleName,
		Severity: string(result.Severity),
		Message:  result.Message,
	}, nil
}

// Close waits for in-flight evaluations and releases engine resources.
// It is safe to call more than once.
func (e *Engine) Close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.core != nil {
		e.core.Close()
		e.core = nil
	}
}
