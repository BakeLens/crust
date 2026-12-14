package plugin

import (
	"encoding/json"
	"testing"

	"github.com/BakeLens/crust/internal/rules"
)

func wiredEngine(t testing.TB) (*rules.Engine, *Registry) {
	t.Helper()
	engine, err := rules.NewEngine(t.Context(), nil, rules.EngineConfig{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(engine.Close)
	reg := NewRegistry(NewPool(0, 0))
	t.Cleanup(func() {
		if err := reg.Close(); err != nil {
			t.Error(err)
		}
	})
	WirePluginPostChecker(engine, reg)
	return engine, reg
}

func TestPostCheckerLateRegistration(t *testing.T) {
	engine, reg := wiredEngine(t)
	call := rules.ToolCall{Name: "Bash", Arguments: json.RawMessage(`{"command":"echo hello"}`)}
	if got := engine.Evaluate(call); got.Matched {
		t.Fatalf("unexpected match with empty registry: %+v", got)
	}
	p := &blockPlugin{name: "test", result: Result{
		RuleName: "late", Action: rules.ActionBlock, Severity: rules.SeverityHigh, Message: "registered",
	}}
	if err := reg.Register(p, nil); err != nil {
		t.Fatal(err)
	}
	if got := engine.Evaluate(call); !got.Matched || got.RuleName != "late" {
		t.Fatalf("expected late plugin to run, got %+v", got)
	}
}

func BenchmarkPluginPostChecker(b *testing.B) {
	engine, reg := wiredEngine(b)
	call := rules.ToolCall{Name: "Bash", Arguments: json.RawMessage(`{"command":"cat /tmp/report.txt"}`)}
	run := func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if result := engine.Evaluate(call); result.Matched {
				b.Fatalf("unexpected result: %+v", result)
			}
		}
	}
	b.Run("Empty", run)
	if err := reg.Register(&allowPlugin{name: "allow"}, nil); err != nil {
		b.Fatal(err)
	}
	b.Run("OnePlugin", run)
}
