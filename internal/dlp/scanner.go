// Package dlp connects the rule engine to an optional third-party scanner.
package dlp

import (
	"sync/atomic"

	"github.com/BakeLens/crust/internal/logger"
)

var log = logger.New("rules")

// Factory constructs one scanner per engine.
type Factory func() (*Scanner, error)

// Finding contains only the metadata needed to explain a decision.
type Finding struct {
	RuleID, Description string
}

// Scanner counts calls to an external detector and isolates detector panics.
type Scanner struct {
	detect func(string) []Finding
	scans  atomic.Int64
	blocks atomic.Int64
}

func NewScanner(detect func(string) []Finding) *Scanner {
	return &Scanner{detect: detect}
}

func (s *Scanner) Scan(content string) (findings []Finding) {
	if s == nil || content == "" {
		return nil
	}
	s.scans.Add(1)
	defer func() {
		if r := recover(); r != nil {
			log.Warn("DLP detector panic (recovered): %v", r)
			findings = nil
		}
	}()
	findings = s.detect(content)
	s.blocks.Add(int64(len(findings)))
	return findings
}

func (s *Scanner) Stats() (scans, blocks int64) {
	return s.scans.Load(), s.blocks.Load()
}
