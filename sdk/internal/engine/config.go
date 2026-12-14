package engine

import (
	"fmt"
	"os"

	"github.com/BakeLens/crust/internal/configscan"
)

// ConfigFinding identifies a setting to review. It omits the setting's value.
type ConfigFinding struct {
	File     string `json:"file"`
	Variable string `json:"variable"`
	Risk     string `json:"risk"`
}

// ScanConfig checks known configuration files in dir without walking its
// parents or starting a monitor. Use a trusted directory. File symlinks and
// Git worktree pointers can reference files outside dir.
//
// An invalid directory returns an error. Checks of individual files are
// best effort, so an empty result does not guarantee complete coverage.
func ScanConfig(dir string) ([]ConfigFinding, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("sdk: %q is not a directory", dir)
	}
	found := configscan.ScanDirOnly(dir)
	out := make([]ConfigFinding, len(found))
	for i, f := range found {
		out[i] = ConfigFinding{File: f.File, Variable: f.Variable, Risk: f.Risk}
	}
	return out, nil
}
