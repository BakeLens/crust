package mcpdiscover

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"

	"github.com/pelletier/go-toml/v2"
)

// Keep the source alongside the normalized servers. JSON edits use the
// decoded objects, while TOML edits need byte offsets in the original file.
type configFile struct {
	data        []byte
	root        map[string]any
	definitions map[string]any
	servers     map[string]MCPServer
	tableNames  []string // Vibe array order, including remote and skipped entries
}

func (c ClientDef) readConfig(path string) (*configFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := &configFile{data: data}
	if c.Format == FormatTOML {
		err = toml.Unmarshal(data, &cfg.root)
	} else {
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		err = dec.Decode(&cfg.root)
		if err == nil && len(bytes.Trim(data[dec.InputOffset():], " \r\t\n")) != 0 {
			return nil, fmt.Errorf("trailing data in %s config", c.Client)
		}
	}
	if err != nil {
		return nil, err
	}
	raw := cfg.root[c.ServersKey]
	if raw != nil && c.Client == ClientVibe {
		if err := cfg.indexVibeServers(raw); err != nil {
			return nil, err
		}
	} else if raw != nil {
		var ok bool
		cfg.definitions, ok = raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s must be an object", c.ServersKey)
		}
	}
	cfg.servers = make(map[string]MCPServer, len(cfg.definitions))
	for name, item := range cfg.definitions {
		def, _ := item.(map[string]any)
		if srv, ok := c.server(def); ok {
			srv.Name, srv.Client, srv.ConfigPath = name, c.Client, path
			cfg.servers[name] = srv
		}
	}
	return cfg, nil
}

func (cfg *configFile) patchJSON(bin string) ([]byte, int, error) {
	for name, srv := range cfg.servers {
		def, ok := cfg.definitions[name].(map[string]any)
		if !ok {
			return nil, 0, fmt.Errorf("invalid server %q", name)
		}
		args := append([]string{"wrap", "--", srv.Command}, srv.Args...)
		if _, array := def["command"].([]any); array {
			def["command"] = append([]string{bin}, args...)
		} else {
			def["command"], def["args"] = bin, args
		}
	}
	out, err := json.MarshalIndent(cfg.root, "", "  ")
	return append(out, '\n'), len(cfg.servers), err
}

func (c ClientDef) server(def map[string]any) (MCPServer, bool) {
	var srv MCPServer
	if def["disabled"] == true || def["enabled"] == false {
		return srv, false
	}
	// A remote entry must never be rewritten as a local command.
	for _, key := range c.URLKeys {
		if url, ok := def[key].(string); ok && url != "" {
			return MCPServer{URL: url, Transport: TransportHTTP}, true
		}
	}
	if c.Client == ClientVibe && def["transport"] != "stdio" {
		return srv, false
	}
	if c.Client == ClientCopilotCLI && def["type"] != nil && def["type"] != "local" && def["type"] != "stdio" {
		return srv, false
	}
	switch cmd := def["command"].(type) {
	case string:
		srv.Command = cmd
		if raw, exists := def["args"]; exists {
			args, ok := stringList(raw)
			if !ok {
				return srv, false
			}
			srv.Args = args
		}
	case []any:
		parts, ok := stringList(cmd)
		if c.Client != ClientOpenCode || !ok || len(parts) == 0 {
			return srv, false
		}
		srv.Command, srv.Args = parts[0], parts[1:]
	default:
		return srv, false
	}
	srv.Transport = TransportStdio
	srv.Env = extractEnv(def)
	srv.AlreadyWrapped = isCrustWrapped(srv.Command, srv.Args)
	return srv, srv.Command != ""
}

// An absent args field and an explicit empty array require different TOML edits.
func stringList(value any) ([]string, bool) {
	raw, ok := value.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, len(raw))
	for i, v := range raw {
		s, ok := v.(string)
		if !ok {
			return nil, false
		}
		out[i] = s
	}
	return out, true
}

// extractEnv extracts string key-value pairs from a server's "env" or "environment" map.
func extractEnv(def map[string]any) map[string]string {
	for _, key := range []string{"env", "environment"} {
		envMap, ok := def[key].(map[string]any)
		if !ok || len(envMap) == 0 {
			continue
		}
		out := make(map[string]string, len(envMap))
		for k, v := range envMap {
			if s, ok := v.(string); ok {
				out[k] = s
			}
		}
		return out
	}
	return nil
}
