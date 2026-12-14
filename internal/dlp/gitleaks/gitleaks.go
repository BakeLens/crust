// Package gitleaks adapts the Gitleaks detector to Crust's DLP scanner.
package gitleaks

import (
	"fmt"

	"github.com/BakeLens/crust/internal/dlp"
	"github.com/BakeLens/crust/internal/logger"
	"github.com/zricethezav/gitleaks/v8/detect"
)

// New loads the default rules once for this engine.
func New() (*dlp.Scanner, error) {
	det, err := detect.NewDetectorDefaultConfig()
	if err != nil {
		return nil, fmt.Errorf("gitleaks detector init: %w", err)
	}
	logger.New("rules").Info("DLP enabled: gitleaks library loaded (in-process)")
	return dlp.NewScanner(func(content string) []dlp.Finding {
		results := det.DetectString(content)
		if len(results) == 0 {
			return nil
		}
		findings := make([]dlp.Finding, len(results))
		for i, f := range results {
			findings[i] = dlp.Finding{RuleID: f.RuleID, Description: f.Description}
		}
		return findings
	}), nil
}
