package rules

import (
	"fmt"
	"strings"
)

var weakAlgorithms = map[string]bool{
	"MD5":  true,
	"SHA1": true,
	"DES":  true,
	"RSA":  true,
}

type weakAlgorithmRule struct{}

func init() {
	Register(&weakAlgorithmRule{})
}

func (r *weakAlgorithmRule) Keys() []string {
	return []string{"algorithm", "hash", "cipher", "digest", "digest-algorithm"}
}

func (r *weakAlgorithmRule) Evaluate(path string, key string, value interface{}) []Finding {
	str, ok := value.(string)
	if !ok || !weakAlgorithms[strings.ToUpper(str)] {
		return nil
	}

	return []Finding{{
		Severity:       DangerHigh,
		Path:           path,
		Message:        fmt.Sprintf("Weak cryptographic algorithm: %s", strings.ToUpper(str)),
		Recommendation: "Use a modern algorithm such as SHA-256, AES-256, or ChaCha20",
	}}
}
