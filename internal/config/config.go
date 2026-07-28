package config

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// Action is a DNS UPDATE operation kind as used in authorization rules.
type Action string

const (
	ActionAdd    Action = "add"    // add an RR to an RRset
	ActionDelete Action = "delete" // delete an RR (specific, all of a type, or all of a name)
)

// Config is the top-level configuration for the proxy server.
type Config struct {
	// Zones lists the DNS zones this proxy handles (e.g. ["example.com."]).
	Zones []string `json:"zones"`
	// TSIGs maps TSIG key names to shared-secret configuration.
	TSIGs map[string]TSIG `json:"tsigs"`
	// Rules lists per-TSIG authorization rules.
	Rules []Rule `json:"rules"`
}

// TSIG configures one shared TSIG key. For compatibility, its JSON value may
// be either a base64 string or an object containing secret and algorithm.
type TSIG struct {
	Secret    []byte `json:"secret"`
	Algorithm string `json:"algorithm,omitempty"`
}

func (t *TSIG) UnmarshalJSON(data []byte) error {
	var legacy string
	if err := json.Unmarshal(data, &legacy); err == nil {
		secret, err := base64.StdEncoding.DecodeString(legacy)
		if err != nil {
			return fmt.Errorf("decode secret: %w", err)
		}
		t.Secret = secret
		t.Algorithm = dns.HmacSHA256
		return nil
	}
	type plain TSIG
	var value struct {
		Secret    string `json:"secret"`
		Algorithm string `json:"algorithm"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&value); err != nil {
		return err
	}
	secret, err := base64.StdEncoding.DecodeString(value.Secret)
	if err != nil {
		return fmt.Errorf("decode secret: %w", err)
	}
	*t = TSIG(plain{Secret: secret, Algorithm: value.Algorithm})
	return nil
}

// Key is a validated TSIG key ready for request verification.
type Key struct {
	Signer    dns.HmacTSIG
	Algorithm string
}

// Rule authorizes a TSIG key to perform specific actions on specific record
// types at a specific name. Each rule entry corresponds to one allowed action.
// "ANY" in the type list is a wildcard that authorizes all record types.
type Rule struct {
	Key     string   `json:"key"`
	Name    string   `json:"name"`
	Types   []string `json:"type"`
	Actions []string `json:"action"`
}

// Load reads and parses a JSON config file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if err := ensureJSONEOF(dec); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if cfg.TSIGs == nil {
		cfg.TSIGs = make(map[string]TSIG)
	}

	if err := cfg.loadCredentials(); err != nil {
		return nil, fmt.Errorf("load systemd credentials: %w", err)
	}

	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	return &cfg, nil
}

func ensureJSONEOF(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return fmt.Errorf("multiple JSON values")
		}
		return err
	}
	return nil
}

// Load TSIGs from systemd credentials ddns-gateway.tsig.*
func (c *Config) loadCredentials() error {
	credsDir, ok := os.LookupEnv("CREDENTIALS_DIRECTORY")
	if !ok || !filepath.IsAbs(credsDir) {
		return nil
	}
	creds, err := os.ReadDir(credsDir)
	if err != nil {
		return err
	}
	for _, entry := range creds {
		if entry.IsDir() {
			continue
		}
		if strings.HasPrefix(entry.Name(), "ddns-gateway.tsig.") {
			credName := strings.TrimPrefix(entry.Name(), "ddns-gateway.tsig.")
			fullPath := filepath.Join(credsDir, entry.Name())
			credValue, err := os.ReadFile(fullPath)
			if err != nil {
				return fmt.Errorf("read %s: %w", entry.Name(), err)
			}
			secret, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(credValue)))
			if err != nil {
				return fmt.Errorf("decode %s: %w", entry.Name(), err)
			}
			log.Printf("loaded TSIG '%s'\n", credName)
			key := c.TSIGs[credName]
			key.Secret = secret
			if key.Algorithm == "" {
				key.Algorithm = dns.HmacSHA256
			}
			c.TSIGs[credName] = key
		}
	}
	return nil
}

// validate checks that required fields are present, all rule type and action
// strings are known values, and emits warnings for suspicious rule patterns.
func (c *Config) validate() error {
	if len(c.Zones) == 0 {
		return fmt.Errorf("zones: at least one zone is required")
	}
	if len(c.TSIGs) == 0 {
		return fmt.Errorf("tsigs: at least one key is required")
	}
	if len(c.Rules) == 0 {
		return fmt.Errorf("rules: at least one authorization rule is required")
	}

	zones := make([]string, len(c.Zones))
	seenZones := make(map[string]struct{}, len(c.Zones))
	for i, zone := range c.Zones {
		canonical := dnsutil.Canonical(zone)
		if zone == "" || !validDNSName(canonical) {
			return fmt.Errorf("zones[%d]: invalid DNS name %q", i, zone)
		}
		if _, exists := seenZones[canonical]; exists {
			return fmt.Errorf("zones[%d]: duplicate zone %q", i, canonical)
		}
		seenZones[canonical] = struct{}{}
		zones[i] = canonical
	}
	c.Zones = zones

	keys := make(map[string]TSIG, len(c.TSIGs))
	for name, key := range c.TSIGs {
		canonical := dnsutil.Canonical(name)
		if name == "" || !validDNSName(canonical) {
			return fmt.Errorf("tsigs[%q]: invalid key name", name)
		}
		if len(key.Secret) == 0 {
			return fmt.Errorf("tsigs[%q]: secret is empty", name)
		}
		if key.Algorithm == "" {
			key.Algorithm = dns.HmacSHA256
		}
		key.Algorithm = dnsutil.Canonical(key.Algorithm)
		switch key.Algorithm {
		case dns.HmacSHA256, dns.HmacSHA384, dns.HmacSHA512:
		default:
			return fmt.Errorf("tsigs[%q]: unsupported algorithm %q", name, key.Algorithm)
		}
		if _, exists := keys[canonical]; exists {
			return fmt.Errorf("tsigs[%q]: canonical key name collides with %q", name, canonical)
		}
		keys[canonical] = key
	}
	c.TSIGs = keys

	for i, r := range c.Rules {
		prefix := fmt.Sprintf("rules[%d]", i)

		if r.Key == "" {
			return fmt.Errorf("%s: key is empty", prefix)
		}
		if r.Name == "" {
			return fmt.Errorf("%s: name is empty", prefix)
		}
		r.Key = dnsutil.Canonical(r.Key)
		r.Name = dnsutil.Canonical(r.Name)
		if _, ok := c.TSIGs[r.Key]; !ok {
			return fmt.Errorf("%s: TSIG key %s is missing", prefix, r.Key)
		}
		if !validDNSName(r.Name) {
			return fmt.Errorf("%s: invalid DNS name %q", prefix, r.Name)
		}

		// Error: unknown type or action strings.
		for _, t := range r.Types {
			if _, ok := dns.StringToType[strings.ToUpper(t)]; !ok {
				return fmt.Errorf("%s: unknown DNS type %q", prefix, t)
			}
		}
		for _, a := range r.Actions {
			if Action(a) != ActionAdd && Action(a) != ActionDelete {
				return fmt.Errorf("%s: unknown action %q (want: add or delete)", prefix, a)
			}
		}

		// Error: missing or empty type list — rule can never match.
		if len(r.Types) == 0 {
			return fmt.Errorf("%s: type is missing or empty", prefix)
		}
		if len(r.Actions) == 0 {
			return fmt.Errorf("%s: action is missing or empty", prefix)
		}

		// Error: "ANY" alongside other types
		hasAny := false
		for _, t := range r.Types {
			if strings.ToUpper(t) == "ANY" {
				hasAny = true
				break
			}
		}
		if hasAny && len(r.Types) > 1 {
			return fmt.Errorf("%s: type contains \"ANY\" alongside other types", prefix)
		}

		// Warning: name is outside every configured zone.
		if !nameInZones(r.Name, c.Zones) {
			return fmt.Errorf("%s: name %q is not within any configured zone", prefix, r.Name)
		}
		c.Rules[i] = r
	}
	return nil
}

func validDNSName(name string) bool {
	_, err := dns.New(name + " 0 IN A 192.0.2.1")
	return err == nil
}

// nameInZones reports whether name falls within at least one of the given zones.
func nameInZones(name string, zones []string) bool {
	n := dnsutil.Canonical(name)
	for _, z := range zones {
		zone := dnsutil.Canonical(z)
		if n == zone || strings.HasSuffix(n, "."+zone) {
			return true
		}
	}
	return false
}

// TSIGKeys returns a map of fully-qualified key name to HmacTSIG signer,
// ready for use by the server.
func (c *Config) TSIGKeys() map[string]Key {
	keys := make(map[string]Key, len(c.TSIGs))
	for name, key := range c.TSIGs {
		keys[dnsutil.Canonical(name)] = Key{
			Signer:    dns.HmacTSIG{Secret: key.Secret},
			Algorithm: key.Algorithm,
		}
	}
	return keys
}

// Authorized reports whether keyName may perform action on records of rrType
// at rrName. Both keyName and rrName are matched after normalizing to a
// trailing dot. "ANY" in a type list is a wildcard authorizing all record types.
func (c *Config) Authorized(keyName, rrName string, rrType uint16, action Action) bool {
	if len(c.Rules) == 0 {
		return false
	}
	keyName = dnsutil.Canonical(keyName)
	rrName = dnsutil.Canonical(rrName)
	for _, rule := range c.Rules {
		if dnsutil.Canonical(rule.Key) != keyName || dnsutil.Canonical(rule.Name) != rrName {
			continue
		}
		if ruleAllowsAction(rule, action) && ruleAllowsType(rule, rrType) {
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
