// Package dnsapi defines a common interface for DNS record management APIs.
package dnsapi

import (
	"context"
	"errors"

	"codeberg.org/miekg/dns"
	"github.com/Skyb0rg007/ddns-gateway/internal/update"
)

// Record is a DNS resource record.
// Name, Type, and Content identify the record; TTL is optional for writes.
// Content holds the full RDATA in zone-file form, including any leading
// priority value for types such as MX ("10 mail.example.com.") and SRV
// ("10 20 5060 sip.example.com."). Providers that use a separate priority
// field in their API (e.g. Porkbun) must parse and construct it themselves.
type Record struct {
	Name    string // fully qualified record name, e.g. "host.example.com."
	Type    string // DNS record type, e.g. "A", "AAAA", "MX"
	Content string // full RDATA value in zone-file form
	TTL     string // time-to-live in seconds; optional for writes
}

// Provider applies a complete parsed DNS UPDATE. Keeping the batch intact lets
// transactional providers preserve RFC 2136 atomicity and lets HTTP providers
// preflight and serialize the full mutation plan.
type Provider interface {
	Apply(ctx context.Context, update *update.Update) error

	// Retrieve returns all DNS records for domain.
	Retrieve(ctx context.Context, domain string) ([]Record, error)
}

// ResponseError lets a provider select a protocol-appropriate response code.
type ResponseError struct {
	Code uint16
	Err  error
}

func (e *ResponseError) Error() string { return e.Err.Error() }
func (e *ResponseError) Unwrap() error { return e.Err }

// Rcode maps provider errors to a DNS response code.
func Rcode(err error) uint16 {
	var responseErr *ResponseError
	if errors.As(err, &responseErr) {
		return responseErr.Code
	}
	return dns.RcodeServerFailure
}
