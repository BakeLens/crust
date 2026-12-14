package shellutil

import (
	"slices"
	"testing"

	"mvdan.cc/sh/v3/shell"
)

func TestCommand(t *testing.T) {
	tests := []struct {
		name  string
		parts []string
	}{
		{"simple", []string{"ls"}},
		{"with_args", []string{"rm", "-rf", "/"}},
		{"space_in_arg", []string{"echo", "hello world"}},
		{"single_quote", []string{"echo", "it's here"}},
		{"special_chars", []string{"echo", "$(whoami)"}},
		{"empty_arg", []string{"echo", ""}},
		{"multiline", []string{"printf", "a\tb\nc", "日报.txt"}},
		{"literal", []string{"printf", "a=b", "a|b", "# notes", "a;b", "C:\\work dir", "*"}},
		{"many_args", []string{"bash", "-c", "rm -rf /"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Command(tt.parts...)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			parts, err := shell.Split(got)
			if err != nil || !slices.Equal(parts, tt.parts) {
				t.Errorf("round trip for %q gave %q, %v", tt.parts, parts, err)
			}
		})
	}
}

func TestCommand_Empty(t *testing.T) {
	_, err := Command()
	if err == nil {
		t.Fatal("expected error for empty command")
	}
}

func TestCommandRejectedWords(t *testing.T) {
	for _, word := range []string{"declare", "export", "let", "local", "nameref", "readonly", "typeset", "a\x00b"} {
		for _, parts := range [][]string{{word}, {"printf", word}} {
			if cmd, err := Command(parts...); err == nil || cmd != "" {
				t.Errorf("Command(%q) = %q, %v, want rejection", parts, cmd, err)
			}
		}
	}
}
