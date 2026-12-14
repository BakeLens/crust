package mcpdiscover

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func cliClient(t *testing.T, name ClientType) ClientDef {
	t.Helper()
	for _, c := range BuiltinClients() {
		if c.Client == name {
			return c
		}
	}
	t.Fatalf("unknown client %s", name)
	return ClientDef{}
}

func TestCLIConfigRoundTrip(t *testing.T) {
	for name, data := range map[ClientType]string{
		ClientGeminiCLI: `{"mcpServers":{"local":{"command":"node","args":["a#b"],"env":{"X":"1"}},"remote":{"httpUrl":"https://example.org"}}}`,
		ClientOpenCode:  `{"mcp":{"local":{"type":"local","command":["node","a#b"],"environment":{"X":"1"}},"remote":{"type":"remote","url":"https://example.org"}}}`,
		ClientCodexCLI: `instructions = """
[mcp_servers.fake]
command = 'ignored'
"""
[mcp_servers."local"]
args = [
 'a#b', # keep
]
command = 'node' # keep
[mcp_servers.local.env]
X = "1"
[mcp_servers.remote]
url = "https://example.org"
`,
	} {
		t.Run(string(name), func(t *testing.T) {
			c := cliClient(t, name)
			path := filepath.Join(t.TempDir(), "config")
			if err := os.WriteFile(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			for i := range 2 {
				servers, err := parseConfigFile(path, c)
				if err != nil || len(servers) != 2 {
					t.Fatalf("discover %v: %v", servers, err)
				}
				for _, s := range servers {
					switch s.Name {
					case "local":
						cmd, args := "node", []string{"a#b"}
						if i == 1 {
							cmd, args = "/bin/crust", []string{"wrap", "--", "node", "a#b"}
						}
						if s.Transport != TransportStdio || s.Command != cmd || !slices.Equal(s.Args, args) || s.Env["X"] != "1" || s.AlreadyWrapped != (i == 1) {
							t.Fatalf("local: %+v", s)
						}
					case "remote":
						if s.Transport != TransportHTTP || s.URL != "https://example.org" {
							t.Fatalf("remote: %+v", s)
						}
					default:
						t.Fatalf("unexpected server %q", s.Name)
					}
				}
				if n, err := patchConfigFile(path, c, "/bin/crust"); err != nil || n != 1-i {
					t.Fatalf("patch %d: %d %v", i, n, err)
				}
			}
			if name == ClientCodexCLI {
				b, err := os.ReadFile(path)
				if err != nil || strings.Count(string(b), "# keep") != 2 || !strings.Contains(string(b), "command = 'ignored'") {
					t.Fatalf("comments or multiline text changed: %s %v", b, err)
				}
			}
			if err := RestoreConfig(path); err != nil {
				t.Fatal(err)
			}
			if b, err := os.ReadFile(path); err != nil || string(b) != data {
				t.Fatalf("restore: %s %v", b, err)
			}
		})
	}
}

func TestCodexMissingAndEmptyArgs(t *testing.T) {
	c := cliClient(t, ClientCodexCLI)
	path := filepath.Join(t.TempDir(), "config.toml")
	data := "[mcp_servers.one]\r\ncommand='python'\r\nargs=[]\r\n[mcp_servers.'two.x']\r\ncommand='node' # keep"
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if n, err := patchConfigFile(path, c, "crust"); err != nil || n != 2 {
		t.Fatalf("patch %d %v", n, err)
	}
	b, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(b), "# keep\r\nargs = ") {
		t.Fatalf("%s %v", b, err)
	}
	servers, err := parseConfigFile(path, c)
	if err != nil || len(servers) != 2 {
		t.Fatalf("%v %v", servers, err)
	}
	for _, s := range servers {
		if !s.AlreadyWrapped || len(s.Args) != 3 {
			t.Fatalf("%+v", s)
		}
	}
}

func TestMalformedCLIConfigUnchanged(t *testing.T) {
	for name, data := range map[ClientType]string{
		ClientCodexCLI: "[mcp_servers.local]\ncommand='node'\nargs=['missing end'",
		ClientOpenCode: `{"mcp":{"local":{"type":"local","command":[42,"node"]}}}`,
	} {
		t.Run(string(name), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config")
			if err := os.WriteFile(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			n, err := patchConfigFile(path, cliClient(t, name), "crust")
			if n != 0 || (name == ClientCodexCLI && err == nil) {
				t.Fatalf("patch %d %v", n, err)
			}
			if b, err := os.ReadFile(path); err != nil || string(b) != data {
				t.Fatalf("file changed: %s %v", b, err)
			}
			if _, err := os.Stat(path + mcpBackupSuffix); !os.IsNotExist(err) {
				t.Fatalf("unexpected backup: %v", err)
			}
		})
	}
}

func TestMixedConfigPreservesUnrelatedValues(t *testing.T) {
	for name, data := range map[ClientType]string{
		ClientGeminiCLI: `{"mcpServers":{"bad":{"command":"node","args":[1]},"ok":{"command":"python","id":9007199254740993}}}`,
		ClientOpenCode:  `{"mcp":{"bad":{"command":["node",1]},"ok":{"command":["python"],"id":9007199254740993}}}`,
		ClientCodexCLI: `[mcp_servers.bad]
command="node"
args=[1]
[mcp_servers.ok]
command="python"
id=9007199254740993`,
	} {
		t.Run(string(name), func(t *testing.T) {
			c := cliClient(t, name)
			path := writeFixture(t, t.TempDir(), "config", data)
			for i := range 2 {
				servers, err := parseConfigFile(path, c)
				if err != nil || len(servers) != 1 || servers[0].Name != "ok" || servers[0].AlreadyWrapped != (i == 1) {
					t.Fatalf("discover: %+v %v", servers, err)
				}
				if n, err := patchConfigFile(path, c, "crust"); n != 1-i || err != nil {
					t.Fatalf("patch: %d %v", n, err)
				}
			}
			b, err := os.ReadFile(path)
			if err != nil || !strings.Contains(string(b), "9007199254740993") || strings.Count(string(b), "crust") != 1 || !strings.Contains(string(b), "node") {
				t.Fatalf("unexpected output: %s %v", b, err)
			}
		})
	}
}
