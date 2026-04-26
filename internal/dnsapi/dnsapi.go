// Package dnsapi defines a common interface for DNS record management APIs.
package dnsapi

import "context"

// Record is a DNS resource record.
// When passed to write methods, ID is ignored; Name, Type, and Content identify
// the record, and TTL and Prio are optional.
type Record struct {
	ID      string // provider-assigned; populated in Retrieve results
	Name    string // fully qualified record name, e.g. "host.example.com."
	Type    string // DNS record type, e.g. "A", "AAAA", "MX"
	Content string // record value
	TTL     string // time-to-live in seconds; optional for writes
	Prio    string // priority; optional, used for MX and SRV records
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
