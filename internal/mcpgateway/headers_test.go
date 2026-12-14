package mcpgateway

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHTTP_CopyMCPHeaders(t *testing.T) {

	tests := []struct {
		name       string
		headers    map[string]string
		wantSID    string
		wantLastID string
	}{
		{
			name:       "both headers present",
			headers:    map[string]string{sessionHeader: "sess-1", "Last-Event-ID": "evt-5"},
			wantSID:    "sess-1",
			wantLastID: "evt-5",
		},
		{
			name:       "only session header",
			headers:    map[string]string{sessionHeader: "sess-2"},
			wantSID:    "sess-2",
			wantLastID: "",
		},
		{
			name:       "no headers",
			headers:    map[string]string{},
			wantSID:    "",
			wantLastID: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			from := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/", nil)
			for k, v := range tt.headers {
				from.Header.Set(k, v)
			}
			to := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/", nil)
			copyMCPHeaders(from, to)

			if got := to.Header.Get(sessionHeader); got != tt.wantSID {
				t.Errorf("session = %q, want %q", got, tt.wantSID)
			}
			if got := to.Header.Get("Last-Event-ID"); got != tt.wantLastID {
				t.Errorf("Last-Event-ID = %q, want %q", got, tt.wantLastID)
			}
		})
	}
}

func TestRoutingHeaders(t *testing.T) {
	from := httptest.NewRequest(http.MethodPost, "/", nil)
	to := httptest.NewRequest(http.MethodPost, "/", nil)
	want := map[string]string{"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "weather", "Mcp-Param-Region": "east"}
	for k, v := range want {
		from.Header.Set(k, v)
	}
	from.Header.Set("Mcp-Other", "ignored")
	from.Header.Set("Cookie", "ignored")
	copyMCPHeaders(from, to)
	for k, v := range want {
		if got := to.Header.Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	if len(to.Header) != len(want) {
		t.Errorf("unexpected headers %v", to.Header)
	}
}
