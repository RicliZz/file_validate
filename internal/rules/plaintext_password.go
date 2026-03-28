package rules

type plaintextPasswordRule struct{}

func init() {
	Register(&plaintextPasswordRule{})
}

func (r *plaintextPasswordRule) Keys() []string {
	return []string{"password", "passwd", "secret", "token", "api_key"}
}

func (r *plaintextPasswordRule) Evaluate(path string, key string, value interface{}) []Finding {
	str, ok := value.(string)
	if !ok || len(str) == 0 {
		return nil
	}

	return []Finding{{
		Severity:       DangerHigh,
		Path:           path,
		Message:        "Plaintext credential found in configuration",
		Recommendation: "Use environment variables or a secrets manager instead of hardcoded credentials",
	}}
}
