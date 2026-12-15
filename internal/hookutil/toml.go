package hookutil

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"

	"github.com/pelletier/go-toml/v2"
)

const vibeHookName = "crust-pre-tool"

type hookTables struct {
	Hooks []object `toml:"hooks"`
}

// Keep the surrounding TOML byte-for-byte, including comments, provider
// settings and unrelated tables. Only append complete [[hooks]] tables.
func (p Profile) table(command string) ([]byte, error) {
	encoded, err := json.Marshal(command)
	if err != nil {
		return nil, err
	}
	fields := `event = "PreToolUse"`
	if p == Vibe {
		fields = `name = "` + vibeHookName + `"
type = "pre_tool"`
	}
	return fmt.Appendf(nil, "# Crust native tool checks\n[[hooks]]\n%s\ncommand = %s\ntimeout = 10\n# End Crust native tool checks\n", fields, encoded), nil
}

func (p Profile) stripTOML(data []byte) ([]byte, bool, error) {
	var config hookTables
	if err := toml.Unmarshal(data, &config); err != nil {
		return nil, false, errors.New("invalid hook settings TOML")
	}
	for i, h := range config.Hooks {
		command, _ := h["command"].(string)
		ours := p.owns(object{"type": "command", "command": command})
		if p == Vibe && h["name"] == vibeHookName && !ours {
			return nil, false, errors.New("existing Vibe hook uses the Crust name")
		}
		if !ours {
			continue
		}
		table, err := p.table(command)
		if err != nil {
			return nil, false, err
		}
		// A file created by Crust has no separator before its first table.
		if p == Vibe && bytes.Equal(data, table) {
			return nil, true, nil
		}
		if !bytes.HasPrefix(data, table) {
			table = append([]byte{'\n'}, table...)
		}
		if bytes.Count(data, table) != 1 {
			return nil, false, errors.New("cannot remove edited Crust hook table")
		}
		rest := bytes.Replace(data, table, nil, 1)
		// Appended settings may now belong to this table. Only remove it
		// if all other hook definitions will retain their original meaning.
		var managed, check hookTables
		if err := toml.Unmarshal(table, &managed); err != nil || len(managed.Hooks) != 1 || !reflect.DeepEqual(managed.Hooks[0], h) {
			return nil, false, errors.New("cannot remove modified Crust hook")
		}
		remaining := slices.Delete(config.Hooks, i, i+1)
		if err := toml.Unmarshal(rest, &check); err != nil || !slices.EqualFunc(check.Hooks, remaining, func(a, b object) bool { return reflect.DeepEqual(a, b) }) {
			return nil, false, errors.New("cannot safely remove Crust hook table")
		}
		return rest, true, nil
	}
	return data, false, nil
}

func (p Profile) updateTOML(original []byte, missing bool, bin string, opts *Options) error {
	if missing && p == Kimi {
		return errors.New("missing Kimi configuration")
	}
	rest, found, err := p.stripTOML(original)
	if err != nil {
		return err
	}
	if bin == "" {
		if !found {
			return nil
		}
		return p.replace(original, rest)
	}
	table, err := p.table(p.command(bin, opts))
	if err != nil {
		return err
	}
	var out []byte
	if !missing && rest != nil {
		out = append(out, rest...)
		out = append(out, '\n')
	}
	out = append(out, table...)
	// An inline hooks array cannot be extended by an array-of-tables header.
	if _, ok, err := p.stripTOML(out); err != nil || !ok {
		return errors.New("cannot safely append Crust hook table")
	}
	return p.save(original, out, missing)
}
