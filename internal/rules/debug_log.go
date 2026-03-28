package rules

import "strings"

type debugLogRule struct{}

func init() {
	Register(&debugLogRule{})
}

func (r *debugLogRule) Keys() []string {
	return []string{"level", "log_level"}
}

func (r *debugLogRule) Evaluate(path string, key string, value interface{}) []Finding {
	str, ok := value.(string)
	if !ok || strings.ToLower(str) != "debug" {
		return nil
	}

	return []Finding{{
		Severity:       DangerLow,
		Path:           path,
		Message:        "Debug logging is enabled",
		Recommendation: "Set log level to 'info' or higher in production",
	}}
}
