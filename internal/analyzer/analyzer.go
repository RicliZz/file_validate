package analyzer

import (
	"fmt"
	"strings"

	"github.com/RicliZz/json_parser/internal/rules"
)

func Analyze(config map[string]interface{}) *rules.AllFinding {
	findings := walk(config, "", rules.Global)
	sortFindings(findings)
	return &rules.AllFinding{
		Finding: findings,
	}
}

func walk(node map[string]interface{}, prefix string, reg *rules.Registry) []rules.Finding {
	var findings []rules.Finding

	for key, value := range node {
		path := key
		if prefix != "" {
			path = prefix + "." + key
		}

		lowerKey := strings.ToLower(key)
		for _, rule := range reg.Match(lowerKey) {
			findings = append(findings, rule.Evaluate(path, key, value)...)
		}

		switch v := value.(type) {
		case map[string]interface{}:
			findings = append(findings, walk(v, path, reg)...)
		case []interface{}:
			findings = append(findings, walkSlice(v, path, reg)...)
		}
	}

	return findings
}

func walkSlice(slice []interface{}, prefix string, reg *rules.Registry) []rules.Finding {
	var findings []rules.Finding

	for i, item := range slice {
		if nested, ok := item.(map[string]interface{}); ok {
			findings = append(findings, walk(nested, fmt.Sprintf("%s[%d]", prefix, i), reg)...)
		}
	}

	return findings
}

func sortFindings(findings []rules.Finding) {
	weight := map[rules.Danger]int{
		rules.DangerHigh:   0,
		rules.DangerMedium: 1,
		rules.DangerLow:    2,
	}

	for i := 1; i < len(findings); i++ {
		for j := i; j > 0 && weight[findings[j].Severity] < weight[findings[j-1].Severity]; j-- {
			findings[j], findings[j-1] = findings[j-1], findings[j]
		}
	}
}
