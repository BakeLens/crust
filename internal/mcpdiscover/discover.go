package mcpdiscover

import (
	"maps"
	"os"
	"slices"
	"strings"
)

// Discover scans all known client config locations and returns discovered MCP servers.
func Discover() DiscoverResult {
	return DiscoverWithClients(knownClients)
}

// DiscoverWithClients scans the given client definitions (used for testing).
func DiscoverWithClients(clients []ClientDef) DiscoverResult {
	var result DiscoverResult
	for _, client := range clients {
		path := client.ConfigPath()
		if path == "" {
			continue
		}
		servers, err := parseConfigFile(path, client)
		if err != nil {
			if !os.IsNotExist(err) {
				result.Errors = append(result.Errors, DiscoverError{
					Client: client.Client, ConfigPath: path, Err: err,
				})
			}
			continue
		}
		result.Servers = append(result.Servers, servers...)
	}
	return result
}

func parseConfigFile(path string, client ClientDef) ([]MCPServer, error) {
	cfg, err := client.readConfig(path)
	if err != nil {
		return nil, err
	}
	return slices.Collect(maps.Values(cfg.servers)), nil
}

// isCrustBinary reports whether tok refers to the crust executable (exact basename, case-insensitive).
func isCrustBinary(tok string) bool {
	if tok == "" {
		return false
	}
	norm := strings.ToLower(strings.ReplaceAll(tok, `\`, `/`))
	base := norm
	if _, after, ok := strings.CutLast(norm, "/"); ok {
		base = after
	}
	return base == "crust" || base == "crust.exe"
}

// isCrustWrapped returns true if the command is already routed through crust.
func isCrustWrapped(cmd string, args []string) bool {
	if isCrustBinary(cmd) {
		return true
	}
	// Handle wrapper launchers like "env crust wrap -- ..." without false-positiving
	// on unrelated servers such as "docker mcp gateway run" or "node wrap -- server.js".
	for _, a := range args {
		if a == "--" {
			break
		}
		if isCrustBinary(a) {
			return true
		}
	}
	return false
}
