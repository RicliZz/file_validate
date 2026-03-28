package rules

type openBindRule struct{}

func init() {
	Register(&openBindRule{})
}

func (r *openBindRule) Keys() []string {
	return []string{"host", "bind", "address", "listen"}
}

func (r *openBindRule) Evaluate(path string, key string, value interface{}) []Finding {
	str, ok := value.(string)
	if !ok || str != "0.0.0.0" {
		return nil
	}

	return []Finding{{
		Severity:       DangerMedium,
		Path:           path,
		Message:        "Service is bound to all network interfaces",
		Recommendation: "Bind to a specific interface (e.g. '127.0.0.1') unless public access is required",
	}}
}
