// Package logging provides a dnsapi.Provider implementation that prints every
// operation to a logger and performs no real DNS changes. Useful for
// development and integration testing.
package logging

import (
	"context"
	"io"
	"log"
	"os"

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
		p.log.Printf("%-12s %s", op.Kind, op.RR)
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
