// Package sdk evaluates tool calls with Crust's built-in rules, Gitleaks,
// and caller-supplied rules. It does not execute calls or start a proxy.
package sdk

import (
	"context"

	"github.com/BakeLens/crust/internal/dlp/gitleaks"
	"github.com/BakeLens/crust/sdk/internal/engine"
)

// Config configures a single engine. RulesYAML adds a rules document.
type Config = engine.Config

// ToolCall describes a proposed operation with JSON object arguments.
type ToolCall = engine.ToolCall

// Action is the response requested by a matching rule.
type Action = engine.Action

const (
	ActionBlock = engine.ActionBlock
	ActionLog   = engine.ActionLog
	ActionAlert = engine.ActionAlert
)

// Decision describes the first matching rule, if any.
type Decision = engine.Decision

// Engine evaluates calls concurrently until Close releases its resources.
type Engine = engine.Engine

// ErrClosed is returned by Evaluate on a closed or uninitialized Engine.
var ErrClosed = engine.ErrClosed

// New loads the built-in rules, Gitleaks, and any rules in cfg.
// The context controls the lifetime of engine workers.
func New(ctx context.Context, cfg Config) (*Engine, error) {
	return engine.New(ctx, cfg, gitleaks.New)
}

// ConfigFinding identifies a setting to review and omits its value.
type ConfigFinding = engine.ConfigFinding

// ScanConfig checks known settings in one trusted directory. It skips
// unreadable files and can follow links outside the directory.
func ScanConfig(dir string) ([]ConfigFinding, error) {
	return engine.ScanConfig(dir)
}
