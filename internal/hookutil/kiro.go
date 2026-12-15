package hookutil

import (
	"encoding/json"
	"errors"
	"reflect"
)

// Kiro CLI v3 loads standalone global hooks. Leave any user changes to
// this dedicated file intact, even if the command still refers to Crust.
func kiroFile(command string) object {
	return object{"version": "v1", "hooks": []any{object{
		"name": "Crust", "trigger": "PreToolUse",
		"action": object{"type": "command", "command": command},
	}}}
}

func (p Profile) ownsKiroFile(data []byte) bool {
	root, err := decodeSettings(data)
	if err != nil {
		return false
	}
	hooks, _ := root["hooks"].([]any)
	if len(hooks) != 1 {
		return false
	}
	hook, _ := hooks[0].(object)
	action, _ := hook["action"].(object)
	command, _ := action["command"].(string)
	return p.owns(action) && reflect.DeepEqual(root, kiroFile(command))
}

func (p Profile) updateKiro(original []byte, missing bool, bin string, opts *Options) error {
	if !missing && !p.ownsKiroFile(original) {
		if bin == "" {
			return nil
		}
		return errors.New("existing Kiro crust.json belongs to another configuration")
	}
	if bin == "" {
		return p.replace(original, nil)
	}
	data, err := json.MarshalIndent(kiroFile(p.command(bin, opts)), "", "  ")
	if err != nil {
		return err
	}
	return p.save(original, append(data, '\n'), missing)
}
