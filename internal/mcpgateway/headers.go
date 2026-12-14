package mcpgateway

import (
	"net/http"
	"strings"
)

// sessionHeader is the MCP session ID header.
const sessionHeader = "Mcp-Session-Id"

// copyMCPHeaders copies MCP-relevant headers from client request to upstream request.
func copyMCPHeaders(from *http.Request, to *http.Request) {
	// Preserve both legacy session headers and per-request MCP routing metadata.
	for key, values := range from.Header {
		switch http.CanonicalHeaderKey(key) {
		case sessionHeader, "Last-Event-Id", "Mcp-Protocol-Version", "Mcp-Method", "Mcp-Name":
		default:
			if !strings.HasPrefix(http.CanonicalHeaderKey(key), "Mcp-Param-") {
				continue
			}
		}
		for _, value := range values {
			to.Header.Add(key, value)
		}
	}
}
