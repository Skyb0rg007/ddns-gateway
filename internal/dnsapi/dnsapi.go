// Package dnsapi defines a common interface for DNS record management APIs.
package dnsapi

import "context"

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

// Provider is an abstract DNS record management API. The methods correspond
// directly to the four update operations defined in RFC 2136 §3.4.2, plus
// Retrieve for inspection.
type Provider interface {
	// AddRecord adds a single RR to an RRset. (RFC 2136 §3.4.2.2)
	AddRecord(ctx context.Context, domain string, rec Record) error

	// DeleteRecord removes the specific RR from its RRset, matched by
	// Name, Type, and Content. (RFC 2136 §3.4.2.5)
	DeleteRecord(ctx context.Context, domain string, rec Record) error

	// DeleteRRSet removes all records of the given type at name.
	// (RFC 2136 §3.4.2.4)
	DeleteRRSet(ctx context.Context, domain, name, recordType string) error

	// DeleteName removes all records at name. (RFC 2136 §3.4.2.3)
	DeleteName(ctx context.Context, domain, name string) error

	// Retrieve returns all DNS records for domain.
	Retrieve(ctx context.Context, domain string) ([]Record, error)
}
