package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"codeberg.org/miekg/dns"
)

const exampleConfig = `{
    "zones": ["example.com."],
    "tsigs": { "key1": {"secret":"YXNkZmFzZGYK"} },
    "rules": [
        {"key":"key1","name":"foo.example.com","type":["A","AAAA"],"action":["add"]},
        {"key":"key1","name":"foo.example.com","type":["ANY"],"action":["delete"]}
    ]
}`

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadValid(t *testing.T) {
	cfg, err := Load(writeConfig(t, exampleConfig))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.Zones) != 1 || cfg.Zones[0] != "example.com." {
		t.Errorf("zones = %v", cfg.Zones)
	}
	// base64 "YXNkZmFzZGYK" decodes to "asdfasdf\n".
	if got := string(cfg.TSIGs["key1."].Secret); got != "asdfasdf\n" {
		t.Errorf("secret = %q, want %q", got, "asdfasdf\n")
	}
	keys := cfg.TSIGKeys()
	if _, ok := keys["key1."]; !ok {
		t.Errorf("TSIGKeys() missing fully-qualified key %q; got %v", "key1.", keys)
	}
}

func TestAuthorize(t *testing.T) {
	cfg, err := Load(writeConfig(t, exampleConfig))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	cases := []struct {
		name   string
		key    string
		rrName string
		rrType uint16
		action Action
		want   bool
	}{
		{"add A authorized", "key1", "foo.example.com", dns.TypeA, ActionAdd, true},
		{"add AAAA authorized", "key1", "foo.example.com", dns.TypeAAAA, ActionAdd, true},
		{"add TXT not in type list", "key1", "foo.example.com", dns.TypeTXT, ActionAdd, false},
		{"delete via ANY wildcard", "key1", "foo.example.com", dns.TypeANY, ActionDelete, true},
		{"delete typed via ANY wildcard", "key1", "foo.example.com", dns.TypeA, ActionDelete, true},
		{"delete not allowed by add rule", "key1", "foo.example.com", dns.TypeTXT, ActionDelete, true}, // matches ANY-delete rule
		{"wrong name", "key1", "bar.example.com", dns.TypeA, ActionAdd, false},
		{"unknown key", "key2", "foo.example.com", dns.TypeA, ActionAdd, false},
		{"names normalized (trailing dot)", "key1.", "foo.example.com.", dns.TypeA, ActionAdd, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := cfg.Authorized(tc.key, tc.rrName, tc.rrType, tc.action); got != tc.want {
				t.Errorf("Authorized(%q,%q,%s,%s) = %v, want %v",
					tc.key, tc.rrName, dns.TypeToString[tc.rrType], tc.action, got, tc.want)
			}
		})
	}
}

func TestAuthorizeNoRulesDeniesAll(t *testing.T) {
	cfg := &Config{Zones: []string{"example.com."}}
	if cfg.Authorized("anykey", "anything.example.com", dns.TypeA, ActionAdd) {
		t.Error("with no rules, Authorized should return false")
	}
}

func TestLoadValidationErrors(t *testing.T) {
	cases := map[string]string{
		"no zones": `{"zones":[],"tsigs":{},"rules":[]}`,
		"unknown action": `{"zones":["example.com."],"tsigs":{},
			"rules":[{"key":"k","name":"foo.example.com","type":["A"],"action":["frobnicate"]}]}`,
		"unknown type": `{"zones":["example.com."],"tsigs":{},
			"rules":[{"key":"k","name":"foo.example.com","type":["NOTATYPE"],"action":["add"]}]}`,
		"empty type list": `{"zones":["example.com."],"tsigs":{},
			"rules":[{"key":"k","name":"foo.example.com","type":[],"action":["add"]}]}`,
		"ANY with other types": `{"zones":["example.com."],"tsigs":{},
			"rules":[{"key":"k","name":"foo.example.com","type":["ANY","A"],"action":["add"]}]}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(writeConfig(t, body)); err == nil {
				t.Errorf("Load(%s): expected error, got nil", name)
			}
		})
	}
}

func TestLoadRejectsUnknownAndTrailingJSON(t *testing.T) {
	for name, body := range map[string]string{
		"unknown field": strings.Replace(exampleConfig, `"zones":`, `"unknown":true,"zones":`, 1),
		"trailing JSON": exampleConfig + `{}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(writeConfig(t, body)); err == nil {
				t.Fatal("Load succeeded, want error")
			}
		})
	}
}

func TestLoadCanonicalizesNamesAndAlgorithm(t *testing.T) {
	body := `{
		"zones":["EXAMPLE.COM"],
		"tsigs":{"KEY":{"secret":"` + base64.StdEncoding.EncodeToString([]byte("long-enough-secret")) + `","algorithm":"HMAC-SHA384"}},
		"rules":[{"key":"Key","name":"HOST.Example.Com","type":["a"],"action":["add"]}]
	}`
	cfg, err := Load(writeConfig(t, body))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Zones[0] != "example.com." {
		t.Errorf("zone = %q", cfg.Zones[0])
	}
	key, ok := cfg.TSIGs["key."]
	if !ok || key.Algorithm != dns.HmacSHA384 {
		t.Errorf("key = %+v, present=%v", key, ok)
	}
	if !cfg.Authorized("KEY", "host.EXAMPLE.com.", dns.TypeA, ActionAdd) {
		t.Error("canonical authorization did not match")
	}
}

func TestLoadSystemdCredentialWithoutTSIGMap(t *testing.T) {
	dir := t.TempDir()
	secret := base64.StdEncoding.EncodeToString([]byte("credential-secret"))
	if err := os.WriteFile(filepath.Join(dir, "ddns-gateway.tsig.key"), []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	body := `{
		"zones":["example.com."],
		"rules":[{"key":"key","name":"host.example.com.","type":["A"],"action":["add"]}]
	}`
	cfg, err := Load(writeConfig(t, body))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := string(cfg.TSIGs["key."].Secret); got != "credential-secret" {
		t.Errorf("credential secret = %q", got)
	}
}

func TestLoadRejectsCanonicalCollisions(t *testing.T) {
	body := `{
		"zones":["example.com.","EXAMPLE.COM"],
		"tsigs":{"key":{"secret":"` + base64.StdEncoding.EncodeToString([]byte("secret")) + `"}},
		"rules":[{"key":"key","name":"host.example.com.","type":["A"],"action":["add"]}]
	}`
	if _, err := Load(writeConfig(t, body)); err == nil {
		t.Fatal("Load succeeded, want duplicate-zone error")
	}
}
