//go:build !notui

package dashboard

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/BakeLens/crust/internal/monitor"
)

func TestConfigWarnings(t *testing.T) {
	m := model{width: 80}
	apply := func(payload string) {
		applyChange(&m, monitor.Change{Kind: monitor.ChangeConfigRedirect, Payload: json.RawMessage(payload)})
	}
	apply(`[{"file":"repo/.git/config","variable":"core.worktree","value":"private-value"},
		{"file":"x\u001b[31m","variable":"a\nb"},{},{},{"file":"hidden"}]`)
	view := m.renderOverview()
	for _, want := range []string{"Review configuration (5)", "core.worktree", "+2 more"} {
		if !strings.Contains(view, want) {
			t.Errorf("missing %q in %q", want, view)
		}
	}
	for _, unwanted := range []string{"private-value", "hidden", "x\x1b[31m", "a\nb"} {
		if strings.Contains(view, unwanted) {
			t.Errorf("unexpected %q in %q", unwanted, view)
		}
	}
	apply("{")
	if len(m.configWarnings) != 5 {
		t.Fatal("invalid update cleared warnings")
	}
	for _, empty := range []string{"null", "[]"} {
		apply(`[{"file":".env","variable":"TEST_BASE_URL"}]`)
		apply(empty)
		if strings.Contains(m.renderOverview(), "Review configuration") {
			t.Errorf("%s did not clear the overview", empty)
		}
	}
}
