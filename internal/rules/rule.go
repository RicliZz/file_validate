package rules

import (
	"fmt"
	"io"
)

type Danger string

const (
	DangerLow    Danger = "LOW"
	DangerMedium Danger = "MEDIUM"
	DangerHigh   Danger = "HIGH"
)

type AllFinding struct {
	Finding []Finding
}

type Finding struct {
	Severity       Danger
	Path           string
	Message        string
	Recommendation string
}

type Rule interface {
	Keys() []string
	Evaluate(path string, key string, value interface{}) []Finding
}

type Registry struct {
	index map[string][]Rule
}

var Global = &Registry{index: make(map[string][]Rule)}

func Register(r Rule) {
	for _, k := range r.Keys() {
		Global.index[k] = append(Global.index[k], r)
	}
}

func (reg *Registry) Match(key string) []Rule {
	return reg.index[key]
}

func (f *AllFinding) PrintFindings(w io.Writer) {
	for _, f := range f.Finding {
		fmt.Fprintf(w, "[%s] %s\n", f.Severity, f.Path)
		fmt.Fprintf(w, "  %s\n", f.Message)
		fmt.Fprintf(w, "  Recommendation: %s\n\n", f.Recommendation)
	}

	counts := map[Danger]int{}
	for _, f := range f.Finding {
		counts[f.Severity]++
	}

	fmt.Fprintf(w, "Found %d issue(s): %d HIGH, %d MEDIUM, %d LOW\n",
		len(f.Finding),
		counts[DangerHigh],
		counts[DangerMedium],
		counts[DangerLow],
	)
}
