package mcpdiscover

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/pelletier/go-toml/v2"
	"github.com/pelletier/go-toml/v2/unstable"
)

type codexServer struct {
	Command string            `toml:"command"`
	Args    []string          `toml:"args"`
	URL     string            `toml:"url"`
	Env     map[string]string `toml:"env"`
}

func readCodex(path string) ([]byte, map[string]codexServer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var config struct {
		Servers map[string]codexServer `toml:"mcp_servers"`
	}
	if err := toml.Unmarshal(data, &config); err != nil {
		return nil, nil, err
	}
	return data, config.Servers, nil
}

func parseTOMLConfigFile(path string, client ClientDef) ([]MCPServer, error) {
	_, servers, err := readCodex(path)
	if err != nil {
		return nil, err
	}
	var result []MCPServer
	for name, s := range servers {
		srv := MCPServer{Name: name, Client: client.Client, ConfigPath: path}
		switch {
		case s.Command != "":
			srv.Transport, srv.Command, srv.Args, srv.Env = TransportStdio, s.Command, s.Args, s.Env
			srv.AlreadyWrapped = isCrustWrapped(s.Command, s.Args)
		case s.URL != "":
			srv.Transport, srv.URL = TransportHTTP, s.URL
		default:
			continue
		}
		result = append(result, srv)
	}
	return result, nil
}

// Patch only explicit server tables. Keep original strings, comments, array
// formatting and unrelated settings byte-for-byte, including CRLF endings.
func patchTOMLConfigFile(path string, client ClientDef, crustBin string) (int, error) {
	data, servers, err := readCodex(path)
	if err != nil {
		return 0, err
	}
	newline := "\n"
	if bytes.Contains(data, []byte("\r\n")) {
		newline = "\r\n"
	}
	bin, err := json.Marshal(crustBin)
	if err != nil {
		return 0, err
	}
	var parser unstable.Parser
	parser.Reset(data)
	var out bytes.Buffer
	last, patched := 0, 0
	var srv codexServer
	for parser.NextExpression() {
		n := parser.Expression()
		var keys []string
		for it := n.Key(); it.Next(); {
			keys = append(keys, string(it.Node().Data))
		}
		if n.Kind != unstable.KeyValue {
			srv = codexServer{}
			if n.Kind == unstable.Table && len(keys) == 2 && keys[0] == client.ServersKey {
				srv = servers[keys[1]]
			}
			continue
		}
		if len(keys) != 1 || srv.Command == "" || isCrustWrapped(srv.Command, srv.Args) {
			continue
		}
		cmd, err := json.Marshal(srv.Command)
		if err != nil {
			return 0, err
		}
		prefix := `"wrap", "--", ` + string(cmd)
		switch keys[0] {
		case "command":
			v := n.Value().Raw
			out.Write(data[last:v.Offset])
			out.Write(bin)
			last = int(v.Offset + v.Length)
			if srv.Args == nil {
				// Insert before the original line ending, after any trailing comment.
				end := bytes.IndexByte(data[last:], '\n')
				if end < 0 {
					end = len(data) - last
				}
				if end > 0 && data[last+end-1] == '\r' {
					end--
				}
				out.Write(data[last : last+end])
				last += end
				out.WriteString(newline + "args = [" + prefix + "]")
			}
			patched++
		case "args":
			raw := parser.Raw(n.Raw)
			it := n.Key()
			it.Next()
			key := it.Node().Raw
			start := int(key.Offset + key.Length - n.Raw.Offset)
			pos := bytes.IndexByte(raw[start:], '[')
			if pos < 0 {
				return 0, errors.New("expected TOML args array")
			}
			offset := int(n.Raw.Offset) + start + pos + 1
			out.Write(data[last:offset])
			out.WriteString(prefix)
			if len(srv.Args) > 0 {
				out.WriteString(", ")
			}
			last = offset
		}
	}
	if err := parser.Error(); err != nil {
		return 0, err
	}
	if patched == 0 {
		return 0, nil
	}
	out.Write(data[last:])
	var check map[string]any
	if err := toml.Unmarshal(out.Bytes(), &check); err != nil {
		return 0, fmt.Errorf("invalid patched TOML: %w", err)
	}
	return writePatched(path, data, out.Bytes(), patched)
}
