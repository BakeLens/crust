package sdk_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/BakeLens/crust/sdk"
	"github.com/BakeLens/crust/sdk/lite"
)

func TestScannerSelection(t *testing.T) {
	full, err := sdk.New(t.Context(), sdk.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer full.Close()
	small, err := lite.New(t.Context(), lite.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer small.Close()

	// Build synthetic test strings in memory. The generic assignment is
	// recognized by Gitleaks, while the prefixed value matches a native rule.
	for _, tc := range []struct {
		content, fullRule, liteRule string
	}{
		{"api_key = " + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4", "builtin:dlp-gitleaks-", ""},
		{"ghp_" + strings.Repeat("x", 36), "builtin:dlp-github-token", "builtin:dlp-github-token"},
	} {
		args, err := json.Marshal(map[string]string{"path": "notes.txt", "content": tc.content})
		if err != nil {
			t.Fatal(err)
		}
		call := sdk.ToolCall{Name: "write_file", Arguments: args}
		for _, test := range []struct {
			engine *sdk.Engine
			want   string
		}{{full, tc.fullRule}, {small, tc.liteRule}, {full, tc.fullRule}} {
			got, err := test.engine.Evaluate(call)
			if err != nil || got.Blocked() != (test.want != "") || !strings.HasPrefix(got.RuleName, test.want) {
				t.Errorf("got rule %q blocked=%v err=%v, want %q", got.RuleName, got.Blocked(), err, test.want)
			}
		}
	}
}
