package provider

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNewPorkbunReadsSystemdCredentials(t *testing.T) {
	dir := t.TempDir()
	for name, value := range map[string]string{
		"ddns-gateway.porkbun-api-key":        "api-key",
		"ddns-gateway.porkbun-secret-api-key": "secret-key",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	t.Setenv("PORKBUN_API_KEY", "")
	t.Setenv("PORKBUN_SECRET_API_KEY", "")
	if _, err := New("porkbun"); err != nil {
		t.Fatalf("New(porkbun): %v", err)
	}
}

func TestNewRejectsUnknownProvider(t *testing.T) {
	if _, err := New("unknown"); err == nil {
		t.Fatal("New(unknown) succeeded")
	}
}
