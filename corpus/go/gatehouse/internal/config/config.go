// Package config loads the gatehouse's runtime settings.
//
// Only flat scalars and one level of nesting are read; a full YAML parser is
// not worth the dependency for a dozen keys.
package config

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

// Config is the parsed contents of configs/gatehouse.yaml.
type Config struct {
	Store     string
	Cipher    string
	Signature string
	KeyFile   string
}

// Load reads a gatehouse config from disk.
func Load(path string) (*Config, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("config: open %s: %w", path, err)
	}
	defer file.Close()

	values := map[string]string{}
	var section string

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		key, value, found := strings.Cut(trimmed, ":")
		if !found {
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		if value == "" {
			section = key
			continue
		}
		values[section+"."+key] = value
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("config: read %s: %w", path, err)
	}

	return &Config{
		Store:     values["gatehouse.store"],
		Cipher:    values["crypto.pass_cipher"],
		Signature: values["crypto.sheet_signature"],
		KeyFile:   values["crypto.key_file"],
	}, nil
}
