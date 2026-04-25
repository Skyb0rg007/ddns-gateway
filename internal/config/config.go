package config

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"codeberg.org/miekg/dns"
)

// Config is the top-level configuration for the proxy server.
type Config struct {
	// TSIGs maps TSIG key names to their base64-encoded shared secrets.
	TSIGs map[string]string `json:"tsigs"`
	// Rules lists per-TSIG authorization rules.
	Rules []Rule `json:"rules"`
}

// Rule authorizes a TSIG key to update records at a specific name.
//
// Type lists are resolved in order of specificity:
//   - "add" applies to add operations; falls back to "type" if absent.
//   - "delete" applies to delete operations; falls back to "type" if absent.
//   - "type" is the fallback for whichever of the above is not set.
//
// In any type list, "ANY" is a wildcard that authorizes all record types.
type Rule struct {
	Key    string   `json:"key"`
	Name   string   `json:"name"`
	Types  []string `json:"type"`   // fallback for both adds and deletes
	Add    []string `json:"add"`    // types allowed for add operations
	Delete []string `json:"delete"` // types allowed for delete operations
}

// typeList returns the type list to consult for an add or delete operation.
func (r Rule) typeList(isAdd bool) []string {
	if isAdd && len(r.Add) > 0 {
		return r.Add
	}
	if !isAdd && len(r.Delete) > 0 {
		return r.Delete
	}
	return r.Types
}

// Load reads and parses a JSON config file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	return &cfg, nil
}

// validate checks that all rule type strings are known DNS type names.
func (c *Config) validate() error {
	for i, r := range c.Rules {
		for _, list := range [][]string{r.Types, r.Add, r.Delete} {
			for _, t := range list {
				if _, ok := dns.StringToType[strings.ToUpper(t)]; !ok {
					return fmt.Errorf("rules[%d]: unknown DNS type %q", i, t)
				}
			}
		}
	}
	return nil
}

// TSIGKeys decodes the TSIG secrets and returns a map of fully-qualified key
// name to HmacTSIG signer, ready for use by the server.
func (c *Config) TSIGKeys() (map[string]dns.HmacTSIG, error) {
	keys := make(map[string]dns.HmacTSIG, len(c.TSIGs))
	for name, b64 := range c.TSIGs {
		secret, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return nil, fmt.Errorf("TSIG key %q: invalid base64: %w", name, err)
		}
		if !strings.HasSuffix(name, ".") {
			name += "."
		}
		keys[name] = dns.HmacTSIG{Secret: secret}
	}
	return keys, nil
}

// Authorized reports whether keyName may perform an operation of the given
// type at rrName. isAdd distinguishes add operations from all delete variants.
// Both keyName and rrName are matched after normalizing to a trailing dot.
// "ANY" in a type list is a wildcard that authorizes all record types.
// Returns true if no rules are configured (authorization is not enforced).
func (c *Config) Authorized(keyName, rrName string, rrType uint16, isAdd bool) bool {
	if len(c.Rules) == 0 {
		return true
	}
	keyName = fqdn(keyName)
	rrName = fqdn(rrName)
	for _, rule := range c.Rules {
		if fqdn(rule.Key) != keyName || fqdn(rule.Name) != rrName {
			continue
		}
		for _, t := range rule.typeList(isAdd) {
			upper := strings.ToUpper(t)
			if upper == "ANY" {
				return true
			}
			if dns.StringToType[upper] == rrType {
				return true
			}
		}
	}
	return false
}

// fqdn ensures s ends with a dot.
func fqdn(s string) string {
	if strings.HasSuffix(s, ".") {
		return s
	}
	return s + "."
}
