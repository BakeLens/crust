package mcpdiscover

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/pelletier/go-toml/v2"
	"github.com/pelletier/go-toml/v2/unstable"
)

// Patch only explicit server tables. Keep original strings, comments, array
// formatting and unrelated settings byte-for-byte, including CRLF endings.
func patchTOML(data []byte, serversKey string, servers map[string]MCPServer, crustBin string) ([]byte, int, error) {
	newline := "\n"
	if bytes.Contains(data, []byte("\r\n")) {
		newline = "\r\n"
	}
	bin, err := json.Marshal(crustBin)
	if err != nil {
		return nil, 0, err
	}
	var parser unstable.Parser
	parser.Reset(data)
	var out bytes.Buffer
	last, patched := 0, 0
	var srv MCPServer
	for parser.NextExpression() {
		n := parser.Expression()
		if n == nil {
			return nil, 0, errors.New("missing TOML expression")
		}
		var keys []string
		for it := n.Key(); it.Next(); {
			keys = append(keys, string(it.Node().Data))
		}
		if n.Kind != unstable.KeyValue {
			srv = MCPServer{}
			if n.Kind == unstable.Table && len(keys) == 2 && keys[0] == serversKey {
				srv = servers[keys[1]]
			}
			continue
		}
		if len(keys) != 1 || srv.Command == "" {
			continue
		}
		cmd, err := json.Marshal(srv.Command)
		if err != nil {
			return nil, 0, err
		}
		prefix := `"wrap", "--", ` + string(cmd)
		switch keys[0] {
		case "command":
			value := n.Value()
			if value == nil || value.Kind != unstable.String {
				return nil, 0, errors.New("expected TOML command string")
			}
			v := value.Raw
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
				return nil, 0, errors.New("expected TOML args array")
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
		return nil, 0, err
	}
	if patched == 0 {
		return nil, 0, nil
	}
	out.Write(data[last:])
	var check map[string]any
	if err := toml.Unmarshal(out.Bytes(), &check); err != nil {
		return nil, 0, fmt.Errorf("invalid patched TOML: %w", err)
	}
	return out.Bytes(), patched, nil
}
