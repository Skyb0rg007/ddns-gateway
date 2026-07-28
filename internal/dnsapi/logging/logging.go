// Package logging provides a dnsapi.Provider implementation that prints every
// operation to a logger and performs no real DNS changes. Useful for
// development and integration testing.
package logging

import (
	"context"
	"io"
	"log"
	"os"

	"github.com/Skyb0rg007/ddns-gateway/internal/dnsapi"
	"github.com/Skyb0rg007/ddns-gateway/internal/update"
)

// Provider is a dnsapi.Provider that logs each operation and returns empty
// success responses.
type Provider struct {
	log *log.Logger
}

func (p *Provider) Apply(_ context.Context, upd *update.Update) error {
	p.log.Printf("Apply zone=%q operations=%d", upd.Zone, len(upd.Ops))
	for _, op := range upd.Ops {
		p.log.Printf("%s", op.String())
	}
	return nil
}

// New returns a Provider that writes to w.
func New(w io.Writer) *Provider {
	return &Provider{log: log.New(w, "", log.LstdFlags)}
}

// NewDefault returns a Provider that writes to stderr.
func NewDefault() *Provider {
	return New(os.Stderr)
}

func (p *Provider) AddRecord(_ context.Context, domain string, rec dnsapi.Record) error {
	p.log.Printf("AddRecord    domain=%q name=%q type=%s content=%q ttl=%s",
		domain, rec.Name, rec.Type, rec.Content, rec.TTL)
	return nil
}

func (p *Provider) DeleteRecord(_ context.Context, domain string, rec dnsapi.Record) error {
	p.log.Printf("DeleteRecord domain=%q name=%q type=%s content=%q",
		domain, rec.Name, rec.Type, rec.Content)
	return nil
}

func (p *Provider) DeleteRRSet(_ context.Context, domain, name, recordType string) error {
	p.log.Printf("DeleteRRSet  domain=%q name=%q type=%s",
		domain, name, recordType)
	return nil
}

func (p *Provider) DeleteName(_ context.Context, domain, name string) error {
	p.log.Printf("DeleteName   domain=%q name=%q",
		domain, name)
	return nil
}

func (p *Provider) Retrieve(_ context.Context, domain string) ([]dnsapi.Record, error) {
	p.log.Printf("Retrieve     domain=%q -> (empty)",
		domain)
	return nil, nil
}
