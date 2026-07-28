// Package provider constructs configured DNS API provider implementations.
package provider

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Skyb0rg007/ddns-gateway/internal/dnsapi"
	"github.com/Skyb0rg007/ddns-gateway/internal/dnsapi/logging"
	"github.com/Skyb0rg007/ddns-gateway/internal/dnsapi/porkbun"
	"github.com/Skyb0rg007/ddns-gateway/internal/dnsapi/rfc2136"
)

// New constructs a provider by its command-line name.
func New(name string) (dnsapi.Provider, error) {
	switch name {
	case "log":
		return logging.NewDefault(), nil
	case "porkbun":
		apiKey, err := credentialOrEnv("ddns-gateway.porkbun-api-key", "PORKBUN_API_KEY")
		if err != nil {
			return nil, err
		}
		secretKey, err := credentialOrEnv("ddns-gateway.porkbun-secret-api-key", "PORKBUN_SECRET_API_KEY")
		if err != nil {
			return nil, err
		}
		if apiKey == "" || secretKey == "" {
			return nil, fmt.Errorf("porkbun: API key and secret must be supplied through systemd credentials or environment variables")
		}
		return porkbun.New(apiKey, secretKey), nil
	case "rfc2136":
		return rfc2136.NewFromEnv()
	default:
		return nil, fmt.Errorf("unknown provider %q (available: log, porkbun, rfc2136)", name)
	}
}

func credentialOrEnv(credentialName, environmentName string) (string, error) {
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if filepath.IsAbs(dir) {
		value, err := os.ReadFile(filepath.Join(dir, credentialName))
		switch {
		case err == nil:
			return strings.TrimSpace(string(value)), nil
		case !os.IsNotExist(err):
			return "", fmt.Errorf("read systemd credential %s: %w", credentialName, err)
		}
	}
	return os.Getenv(environmentName), nil
}
