package parser

import (
	"encoding/json"
	"errors"
	"gopkg.in/yaml.v3"
	"strings"
)

var ErrUnsupportedFormat = errors.New("unsupported format")

func Parse(data []byte, filename string, isStdin bool) (map[string]interface{}, error) {
	if !isStdin {
		return parseFromFile(data, filename)
	} else {
		return parseFromStdin(data)
	}
}

func parseFromStdin(data []byte) (map[string]interface{}, error) {
	var parsed map[string]interface{}
	err := json.Unmarshal(data, &parsed)
	if err == nil {
		return parsed, nil
	}

	err = yaml.Unmarshal(data, &parsed)
	if err == nil {
		return parsed, nil
	}
	return nil, ErrUnsupportedFormat
}

func parseFromFile(data []byte, filename string) (map[string]interface{}, error) {
	arrFilename := strings.Split(filename, ".")
	var parsed map[string]interface{}
	formatFile := arrFilename[len(arrFilename)-1]
	switch formatFile {
	case "yaml", "yml":
		err := yaml.Unmarshal(data, &parsed)
		if err != nil {
			return nil, err
		}
	case "json":
		err := json.Unmarshal(data, &parsed)
		if err != nil {
			return nil, err
		}
	default:
		return nil, ErrUnsupportedFormat
	}
	return parsed, nil
}
