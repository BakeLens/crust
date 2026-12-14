package logger

import (
	"io"
	"testing"
)

func TestParseLevel(t *testing.T) {
	// Verify boundary cases and error handling.
	tests := []struct {
		input   string
		want    Level
		wantErr bool
	}{
		{"", LevelInfo, false},        // empty defaults to info
		{"TRACE", LevelTrace, false},  // case-insensitive
		{"warning", LevelWarn, false}, // alias
		{"invalid", 0, true},
		{"verbose", 0, true},
		{"fatal", 0, true},
	}
	for _, tt := range tests {
		got, err := ParseLevel(tt.input)
		if tt.wantErr {
			if err == nil {
				t.Errorf("ParseLevel(%q) should return error", tt.input)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseLevel(%q) unexpected error: %v", tt.input, err)
			continue
		}
		if got != tt.want {
			t.Errorf("ParseLevel(%q) = %d, want %d", tt.input, got, tt.want)
		}
	}
}

func TestColorRenderer(t *testing.T) {
	oldColored, oldRenderer := globalColored, colorRenderer
	t.Cleanup(func() {
		SetColorRenderer(oldRenderer)
		SetColored(oldColored)
	})
	var rendered []string
	SetColorRenderer(func(_ io.Writer, _, level, prefix, msg string) {
		rendered = append(rendered, level+" "+prefix+" "+msg)
	})
	log := New("test")
	SetColored(true)
	log.Info("value %d", 1)
	SetColored(false)
	log.Info("plain")
	SetColorRenderer(nil)
	SetColored(true)
	log.Info("no renderer")
	if len(rendered) != 1 || rendered[0] != "INFO test value 1" {
		t.Errorf("renderer calls = %v", rendered)
	}
}
