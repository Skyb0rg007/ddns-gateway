// Package dnsapi defines the interface implemented by DNS update backends.
package dnsapi

import (
	"context"
	"errors"

	"codeberg.org/miekg/dns"
	"github.com/Skyb0rg007/ddns-gateway/internal/update"
)

// Provider applies one complete, validated DNS UPDATE.
type Provider interface {
	Apply(ctx context.Context, update *update.Update) error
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
