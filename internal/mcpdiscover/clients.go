package mcpdiscover

import (
	"os"
	"path/filepath"
	"runtime"
)

// ClientDef describes how to find and parse one MCP client's config.
// Add new MCP clients by appending a ClientDef to knownClients below.
type ClientDef struct {
	Client        ClientType
	CLIExecutable string        // optional process basename for agent detection
	ConfigPath    func() string // returns the config file path (empty if unknown)
	Format        ConfigFormat  // FormatJSON (default) or FormatTOML
	ServersKey    string        // key/table holding servers ("mcpServers", "mcp", "mcp_servers")
	URLKeys       []string      // keys for HTTP server URL ("url", "httpUrl", "serverUrl")
}

// ClientName returns the human-readable client name.
func (c ClientDef) ClientName() string { return string(c.Client) }

// homeJoin returns filepath.Join(home, elems...) or "" if home dir is unavailable.
func homeJoin(elems ...string) string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(append([]string{home}, elems...)...)
}

// cliConfig resolves a profile when it is scanned. A relative override would
// depend on the daemon's working directory, so leave that profile untouched.
func cliConfig(env, defaultDir, file string) func() string {
	return func() string {
		if dir := os.Getenv(env); dir != "" {
			if !filepath.IsAbs(dir) {
				return ""
			}
			return filepath.Join(dir, file)
		}
		return homeJoin(defaultDir, file)
	}
}

const (
	serversKeyMCP = "mcpServers"
	urlKeyDefault = "url"
)

// knownClients lists MCP clients whose configs are scanned for auto-discovery.
var knownClients = []ClientDef{
	{
		Client: ClientClaudeDesktop,
		ConfigPath: func() string {
			switch runtime.GOOS {
			case "darwin":
				return homeJoin("Library", "Application Support", "Claude", "claude_desktop_config.json")
			case "windows":
				if appdata := os.Getenv("APPDATA"); appdata != "" {
					return filepath.Join(appdata, "Claude", "claude_desktop_config.json")
				}
				return ""
			default:
				return homeJoin(".config", "Claude", "claude_desktop_config.json")
			}
		},
		ServersKey: serversKeyMCP,
		URLKeys:    []string{urlKeyDefault},
	},
	{
		Client:     ClientCursor,
		ConfigPath: func() string { return homeJoin(".cursor", "mcp.json") },
		ServersKey: serversKeyMCP,
		URLKeys:    []string{urlKeyDefault},
	},
	{
		Client:     ClientWindsurf,
		ConfigPath: func() string { return homeJoin(".codeium", "windsurf", "mcp_config.json") },
		ServersKey: serversKeyMCP,
		URLKeys:    []string{urlKeyDefault, "serverUrl"},
	},
	{
		Client:     ClientClaudeCode,
		ConfigPath: func() string { return homeJoin(".claude.json") },
		ServersKey: serversKeyMCP,
		URLKeys:    []string{urlKeyDefault},
	},
	{
		Client:     ClientNeovim,
		ConfigPath: func() string { return homeJoin(".config", "mcphub", "servers.json") },
		ServersKey: serversKeyMCP,
		URLKeys:    []string{urlKeyDefault},
	},
	{
		Client:        ClientGeminiCLI,
		CLIExecutable: "gemini",
		ConfigPath:    func() string { return homeJoin(".gemini", "settings.json") },
		ServersKey:    serversKeyMCP,
		URLKeys:       []string{urlKeyDefault, "httpUrl"},
	},
	{
		Client:        ClientOpenCode,
		CLIExecutable: "opencode",
		ConfigPath:    func() string { return homeJoin(".config", "opencode", "opencode.json") },
		ServersKey:    "mcp",
		URLKeys:       []string{urlKeyDefault},
	},
	{
		Client:        ClientCodexCLI,
		CLIExecutable: "codex",
		ConfigPath:    func() string { return homeJoin(".codex", "config.toml") },
		Format:        FormatTOML,
		ServersKey:    "mcp_servers",
		URLKeys:       []string{urlKeyDefault},
	},
	{
		Client:        ClientCopilotCLI,
		CLIExecutable: "copilot",
		ConfigPath:    cliConfig("COPILOT_HOME", ".copilot", "mcp-config.json"),
		ServersKey:    serversKeyMCP,
		URLKeys:       []string{urlKeyDefault},
	},
	{
		Client:        ClientQwenCode,
		CLIExecutable: "qwen",
		ConfigPath:    func() string { return homeJoin(".qwen", "settings.json") },
		ServersKey:    serversKeyMCP,
		URLKeys:       []string{urlKeyDefault, "httpUrl"},
	},
	{
		Client:        ClientKimiCLI,
		CLIExecutable: "kimi",
		ConfigPath:    cliConfig("KIMI_SHARE_DIR", ".kimi", "mcp.json"),
		ServersKey:    serversKeyMCP,
		URLKeys:       []string{urlKeyDefault},
	},
	{
		Client:        ClientKiroCLI,
		CLIExecutable: "kiro-cli",
		ConfigPath:    cliConfig("KIRO_HOME", ".kiro", "settings/mcp.json"),
		ServersKey:    serversKeyMCP,
		URLKeys:       []string{urlKeyDefault},
	},
	{
		Client:        ClientVibe,
		CLIExecutable: "vibe",
		ConfigPath:    cliConfig("VIBE_HOME", ".vibe", "config.toml"),
		Format:        FormatTOML,
		ServersKey:    "mcp_servers",
		URLKeys:       []string{urlKeyDefault},
	},
}

// BuiltinClients returns all built-in MCP client definitions.
// Used by the daemon registry to register each client as a patch target.
func BuiltinClients() []ClientDef { return knownClients }
