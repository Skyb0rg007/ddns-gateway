package config

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"codeberg.org/miekg/dns"
)

// Action is a DNS UPDATE operation kind as used in authorization rules.
type Action string

const (
	ActionAdd          Action = "add"           // add an RR to an RRset
	ActionDeleteRecord Action = "delete-record" // delete a specific RR from an RRset
	ActionDeleteRRSet  Action = "delete-rrset"  // delete an entire RRset (all records of a type)
	ActionDeleteName   Action = "delete-name"   // delete all RRsets for a name
)

var validActions = map[Action]bool{
	ActionAdd:          true,
	ActionDeleteRecord: true,
	ActionDeleteRRSet:  true,
	ActionDeleteName:   true,
}

// Config is the top-level configuration for the proxy server.
type Config struct {
	// Zones lists the DNS zones this proxy handles (e.g. ["example.com."]).
	Zones []string `json:"zones"`
	// TSIGs maps TSIG key names to their raw shared secrets.
	// JSON values are base64-encoded and decoded automatically at parse time.
	TSIGs map[string][]byte `json:"tsigs"`
	// Rules lists per-TSIG authorization rules.
	Rules []Rule `json:"rules"`
}

// Rule authorizes a TSIG key to perform specific actions on specific record
// types at a specific name. Each rule entry corresponds to one allowed action.
// "ANY" in the type list is a wildcard that authorizes all record types.
//
// By default, subset inference applies across delete actions:
// delete-name implicitly covers delete-rrset and delete-record (any type);
// delete-rrset implicitly covers delete-record for the same types.
// Set Strict to true to disable this inference and match only what is listed.
type Rule struct {
	Key     string   `json:"key"`
	Name    string   `json:"name"`
	Types   []string `json:"type"`
	Actions []string `json:"action"`
	Strict  bool     `json:"strict"` // disable subset inference when true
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

	cfg.loadCredentials()

	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	return &cfg, nil
}

func (c *Config) loadCredentials() {
	credsDir, ok := os.LookupEnv("CREDENTIALS_DIRECTORY")
	if !ok || !filepath.IsAbs(credsDir) {
		return
	}
	creds, err := os.ReadDir(credsDir)
	if err != nil {
		return
	}
	for _, entry := range creds {
		if entry.IsDir() {
			continue
		}
		if strings.HasPrefix(entry.Name(), "auth-dns-proxy.tsig.") {
			credName := strings.TrimPrefix(entry.Name(), "auth-dns-proxy.tsig.")
			fullPath := filepath.Join(credsDir, entry.Name())
			credValue, err := os.ReadFile(fullPath)
			if err != nil {
				log.Printf("unable to load credential '%s': %v\n", entry.Name(), err)
				continue
			}
			secret, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(credValue)))
			if err != nil {
				log.Printf("unable to decode TSIG credential '%s': %v\n", entry.Name(), err)
				continue
			}
			log.Printf("loaded TSIG '%s'\n", credName)
			c.TSIGs[credName] = secret
		}
	}
}

// validate checks that required fields are present and all rule type and
// action strings are known values.
func (c *Config) validate() error {
	if len(c.Zones) == 0 {
		return fmt.Errorf("zones: at least one zone is required")
	}
	for i, r := range c.Rules {
		if _, ok := c.TSIGs[r.Key]; !ok {
			log.Printf("rules[%d]: TSIG key %s is missing\n", i, r.Key)
		}
		for _, t := range r.Types {
			if _, ok := dns.StringToType[strings.ToUpper(t)]; !ok {
				return fmt.Errorf("rules[%d]: unknown DNS type %q", i, t)
			}
		}
		for _, a := range r.Actions {
			if !validActions[Action(a)] {
				return fmt.Errorf("rules[%d]: unknown action %q (want: add, delete-record, delete-rrset, delete-name)", i, a)
			}
		}
	}
	return nil
}

// TSIGKeys returns a map of fully-qualified key name to HmacTSIG signer,
// ready for use by the server.
func (c *Config) TSIGKeys() map[string]dns.HmacTSIG {
	keys := make(map[string]dns.HmacTSIG, len(c.TSIGs))
	for name, secret := range c.TSIGs {
		if !strings.HasSuffix(name, ".") {
			name += "."
		}
		keys[name] = dns.HmacTSIG{Secret: secret}
	}
	return keys
}

// Authorized reports whether keyName may perform action on records of rrType
// at rrName. Both keyName and rrName are matched after normalizing to a
// trailing dot. "ANY" in a type list is a wildcard authorizing all record types.
// Returns true if no rules are configured (authorization is not enforced).
func (c *Config) Authorized(keyName, rrName string, rrType uint16, action Action) bool {
	if len(c.Rules) == 0 {
		return true
	}
	keyName = fqdn(keyName)
	rrName = fqdn(rrName)
	for _, rule := range c.Rules {
		if fqdn(rule.Key) != keyName || fqdn(rule.Name) != rrName {
			continue
		}
		if rule.Strict {
			if ruleAllowsAction(rule, action) && ruleAllowsType(rule, rrType) {
				return true
			}
		} else {
			if ruleCovers(rule, action, rrType) {
				return true
			}
		}
	}
	return false
}

// ruleCovers checks direct authorization and, for delete operations, whether a
// more-permissive action in the rule implicitly covers the requested action:
//   - delete-name covers delete-rrset and delete-record for any type
//   - delete-rrset covers delete-record for the same types
func ruleCovers(rule Rule, action Action, rrType uint16) bool {
	if ruleAllowsAction(rule, action) && ruleAllowsType(rule, rrType) {
		return true
	}
	switch action {
	case ActionDeleteRecord:
		if ruleAllowsAction(rule, ActionDeleteRRSet) && ruleAllowsType(rule, rrType) {
			return true
		}
		fallthrough
	case ActionDeleteRRSet:
		// delete-name is type-agnostic: if it is authorized for this name, it
		// covers any more-specific delete regardless of the type being deleted.
		if ruleAllowsAction(rule, ActionDeleteName) {
			return true
		}
	}
	return false
}

func ruleAllowsAction(rule Rule, action Action) bool {
	for _, a := range rule.Actions {
		if Action(a) == action {
			return true
		}
	}
	return false
}

func ruleAllowsType(rule Rule, rrType uint16) bool {
	for _, t := range rule.Types {
		if strings.ToUpper(t) == "ANY" {
			return true
		}
		if dns.StringToType[strings.ToUpper(t)] == rrType {
			return true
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
