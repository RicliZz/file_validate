package rules

import (
	"fmt"
	"strings"
)

type tlsDisabledRule struct{}

func init() {
	Register(&tlsDisabledRule{})
}

func (r *tlsDisabledRule) Keys() []string {
	return []string{"tls", "ssl", "tls_verify"}
}

func (r *tlsDisabledRule) Evaluate(path string, key string, value interface{}) []Finding {
	if isFalsy(value) {
		return []Finding{{
			Severity:       DangerHigh,
			Path:           path,
			Message:        fmt.Sprintf("TLS/SSL is disabled (%s=%v)", key, value),
			Recommendation: "Enable TLS to encrypt traffic in transit",
		}}
	}

	return nil
}

func isFalsy(value interface{}) bool {
	switch v := value.(type) {
	case bool:
		return !v
	case string:
		lower := strings.ToLower(v)
		return lower == "false" || lower == "disabled"
	}
	return false
}
