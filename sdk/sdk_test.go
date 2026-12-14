package sdk_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/BakeLens/crust/sdk"
)

const projectRules = `
rules:
  - name: project-notes
    message: Project notes are private
    actions: [read]
    block: "**/project-notes.txt"
`

func TestIndependentEngines(t *testing.T) {
	defaults, err := sdk.New(t.Context(), sdk.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer defaults.Close()
	project, err := sdk.New(t.Context(), sdk.Config{RulesYAML: []byte(projectRules)})
	if err != nil {
		t.Fatal(err)
	}
	defer project.Close()
	call := sdk.ToolCall{Name: "read_file", Arguments: json.RawMessage(`{"path":"/workspace/project-notes.txt"}`)}
	got, err := project.Evaluate(call)
	if err != nil || !got.Blocked() || got.RuleName != "project-notes" {
		t.Fatalf("project rules: %+v, %v", got, err)
	}
	got, err = defaults.Evaluate(call)
	if err != nil || got.Matched {
		t.Fatalf("default rules: %+v, %v", got, err)
	}
	project.Close()
	if _, err := project.Evaluate(call); !errors.Is(err, sdk.ErrClosed) {
		t.Fatalf("after Close: %v", err)
	}
	if _, err := defaults.Evaluate(sdk.ToolCall{Name: "list_tools"}); err != nil {
		t.Fatal(err)
	}
}

func TestInvalidConfig(t *testing.T) {
	if e, err := sdk.New(t.Context(), sdk.Config{RulesYAML: []byte("rules: [")}); err == nil || e != nil {
		t.Fatal("expected invalid YAML to reject construction")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := sdk.New(ctx, sdk.Config{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled: %v", err)
	}
}

func TestInvalidCall(t *testing.T) {
	e, err := sdk.New(t.Context(), sdk.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if _, err := e.Evaluate(sdk.ToolCall{Name: " "}); err == nil {
		t.Error("accepted a blank name")
	}
	for _, raw := range []string{"", "null", "[]", "{", "{} {}"} {
		if _, err := e.Evaluate(sdk.ToolCall{Name: "read_file", Arguments: json.RawMessage(raw)}); err == nil {
			t.Errorf("accepted arguments %q", raw)
		}
	}
}

func TestConcurrentClose(t *testing.T) {
	e, err := sdk.New(t.Context(), sdk.Config{})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			_, err := e.Evaluate(sdk.ToolCall{Name: "list_tools"})
			if err != nil && !errors.Is(err, sdk.ErrClosed) {
				t.Error(err)
			}
		})
	}
	wg.Go(e.Close)
	wg.Go(e.Close)
	wg.Wait()
}

func ExampleEngine_Evaluate() {
	engine, err := sdk.New(context.Background(), sdk.Config{RulesYAML: []byte(projectRules)})
	if err != nil {
		panic(err)
	}
	defer engine.Close()
	decision, err := engine.Evaluate(sdk.ToolCall{
		Name: "read_file", Arguments: json.RawMessage(`{"path":"/workspace/project-notes.txt"}`),
	})
	if err != nil {
		panic(err)
	}
	fmt.Println(decision.Blocked(), decision.RuleName)
	// Output: true project-notes
}
