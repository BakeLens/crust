// Package shellutil builds Bash command lines from individual arguments.
package shellutil

import (
	"errors"
	"fmt"

	"mvdan.cc/sh/v3/shell"
)

// Command quotes a program name and its arguments for Bash.
func Command(parts ...string) (string, error) {
	if len(parts) == 0 {
		return "", errors.New("empty command")
	}
	// The previous per-word parser rejected let and declaration builtins in
	// every position. Preserve those rejections for ACP callers.
	for i, part := range parts {
		switch part {
		case "declare", "export", "let", "local", "nameref", "readonly", "typeset":
			return "", fmt.Errorf("argument %d (%q): unsupported shell builtin", i, part)
		}
	}
	return shell.Join(parts...)
}
