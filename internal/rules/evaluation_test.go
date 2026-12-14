package rules

import (
	"fmt"
	"strings"
	"testing"
)

func TestContentRulePrecedence(t *testing.T) {
	rules := []Rule{
		{Name: "a-text", Actions: []Operation{OpWrite}, Match: &Match{Content: "draft"}},
		{Name: "b-path", Actions: []Operation{OpWrite}, Block: Block{Paths: []string{"**/note.txt"}}, Message: "review {path}"},
		{Name: "c-regex", Actions: []Operation{OpWrite}, Match: &Match{Content: "re:Review"}},
	}
	for _, tt := range []struct {
		name         string
		ops          []Operation
		content, raw string
		path         bool
		want         string
	}{
		{"literal before path", []Operation{OpWrite}, "DRAFT", "", true, "a-text"},
		{"path before JSON fallback", []Operation{OpWrite}, "", "draft", true, "b-path"},
		{"known without content", []Operation{OpWrite}, "", "draft", false, "a-text"},
		{"known content preferred", []Operation{OpWrite}, "final", "draft", false, ""},
		{"known wrong action", []Operation{OpRead}, "", "draft", false, ""},
		{"secondary action", []Operation{OpRead, OpWrite}, "DRAFT", "", false, "a-text"},
		{"unknown content preferred", nil, "final", "draft", false, ""},
		{"unknown literal", nil, "DRAFT", "", false, "a-text"},
		{"unknown JSON regex", nil, "", "Review", false, "c-regex"},
		{"regex keeps case after literal", []Operation{OpWrite}, "Review", "", false, "c-regex"},
		{"regex case mismatch", []Operation{OpWrite}, "review", "", false, ""},
		{"no text", nil, "", "", false, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e, err := NewTestEngine(rules)
			if err != nil {
				t.Fatal(err)
			}
			info := ExtractedInfo{Operations: tt.ops, Content: tt.content, RawJSON: tt.raw}
			if len(tt.ops) > 0 {
				info.Operation = tt.ops[0]
			}
			var paths []string
			if tt.path {
				paths = []string{"/tmp/note.txt"}
			}
			got := e.matchRules(&info, paths, "Example")
			if got.Matched != (tt.want != "") || got.RuleName != tt.want {
				t.Fatalf("got %+v, want %q", got, tt.want)
			}
			if tt.want == "b-path" && got.Message != "review /tmp/note.txt" {
				t.Errorf("unexpected path message %q", got.Message)
			}
			for _, rule := range e.GetRules() {
				var hits int64
				if rule.Name == tt.want {
					hits = 1
				}
				if rule.HitCount != hits {
					t.Errorf("%s matched %d times, want %d", rule.Name, rule.HitCount, hits)
				}
			}
		})
	}
}

func TestEvaluationPostCheckerInput(t *testing.T) {
	e, err := NewTestEngine([]Rule{{Name: "draft", Actions: []Operation{OpWrite}, Match: &Match{Content: "draft"}}})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	e.SetPostChecker(func(call ToolCall, info ExtractedInfo) *MatchResult {
		calls++
		if call.Name != "Write" || info.Content != "Final" || !strings.Contains(info.RawJSON, "Final") {
			t.Errorf("unexpected post-check input %q, %q, %q", call.Name, info.Content, info.RawJSON)
		}
		return nil
	})
	write := func(content string) MatchResult {
		return e.Evaluate(makeToolCall(" Write ", map[string]any{"file_path": "/tmp/note.txt", "content": content}))
	}
	if m := write("Draft"); m.RuleName != "draft" || calls != 0 {
		t.Fatalf("matched call: %+v, post-checks %d", m, calls)
	}
	if m := write("Ｆinal"); m.Matched || calls != 1 {
		t.Fatalf("unmatched call: %+v, post-checks %d", m, calls)
	}
}

func TestRuleInputCompositeMatches(t *testing.T) {
	e, err := NewTestEngine([]Rule{
		{Name: "all", Actions: []Operation{OpExecute}, AllConditions: []Match{
			{Command: "report", Tools: []string{"bash"}}, {Content: "re:^Ready$"},
		}},
		{Name: "any", Actions: []Operation{OpExecute}, AnyConditions: []Match{
			{Command: "preview"}, {Command: "re:^Report$"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ cmd, body, tool, want string }{
		{"Report", "Ready", "Bash", "all"},
		{"Report", "Ready", "Other", "any"},
		{"Report", "ready", "Bash", "any"},
		{"PREVIEW", "", "Bash", "any"},
		{"report", "ready", "Bash", ""},
	} {
		info := ExtractedInfo{Command: tt.cmd, Content: tt.body}
		info.addOperation(OpExecute)
		if got := e.matchRules(&info, nil, tt.tool); got.RuleName != tt.want {
			t.Errorf("%+v got %+v", tt, got)
		}
	}
}

func TestValidateSharedText(t *testing.T) {
	e := newMinimalEngine(t)
	info := e.extractor.Extract("Example", []byte(`{"label":"报告 Ａ"}`))
	if info.Content == "" || info.Content != info.RawJSON {
		t.Fatal("expected content to start with the full argument JSON")
	}
	if m := e.validate(&info); m != nil || info.Content != `{"label":"报告 A"}` || info.RawJSON != info.Content {
		t.Fatalf("unexpected validation result %+v, content %q, JSON %q", m, info.Content, info.RawJSON)
	}
}

func BenchmarkContentRules(b *testing.B) {
	var rules []Rule
	for i := range 16 {
		name := fmt.Sprintf("pattern-%d", i)
		rules = append(rules, Rule{Name: name, Actions: []Operation{OpWrite}, Match: &Match{Content: name}})
	}
	e, err := NewTestEngine(rules)
	if err != nil {
		b.Fatal(err)
	}
	info := ExtractedInfo{Operation: OpWrite, Operations: []Operation{OpWrite}, Content: strings.Repeat("Quarterly report ", 128)}
	b.ReportAllocs()
	for b.Loop() {
		_ = e.matchRules(&info, nil, "Write")
	}
}
