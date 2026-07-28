// Package rfc2136 implements the dnsapi.Provider interface by forwarding
// DNS UPDATE operations to an upstream RFC 2136 server.
//
// Environment variables (matching lego's DNSUPDATE_* namespace):
//
//	DNSUPDATE_NAMESERVER     upstream server, "host" or "host:port" (required)
//	DNSUPDATE_TSIG_KEY       TSIG key name (optional)
//	DNSUPDATE_TSIG_SECRET    TSIG shared secret, base64-encoded (optional)
//	DNSUPDATE_TSIG_ALGORITHM TSIG algorithm name (default: hmac-sha256.)
package rfc2136

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/rdata"

	"github.com/Skyb0rg007/ddns-gateway/internal/dnsapi"
	"github.com/Skyb0rg007/ddns-gateway/internal/update"
)

// Client forwards DNS record operations to an upstream RFC 2136 server.
type Client struct {
	nameserver string
	tsigKey    string
	tsigAlgo   string
	tsigSigner *dns.HmacTSIG
	timeout    time.Duration
}

// NewFromEnv creates a Client from environment variables.
func NewFromEnv() (*Client, error) {
	nameserver := os.Getenv("DNSUPDATE_NAMESERVER")
	if nameserver == "" {
		return nil, errors.New("rfc2136: DNSUPDATE_NAMESERVER is required")
	}

	// Append default DNS port if none is specified.
	if _, _, err := net.SplitHostPort(nameserver); err != nil {
		if strings.Contains(err.Error(), "missing port") {
			nameserver = net.JoinHostPort(nameserver, "53")
		} else {
			return nil, fmt.Errorf("rfc2136: invalid nameserver %q: %w", nameserver, err)
		}
	}

	c := &Client{
		nameserver: nameserver,
		timeout:    10 * time.Second,
	}

	tsigKey := os.Getenv("DNSUPDATE_TSIG_KEY")
	tsigSecret := os.Getenv("DNSUPDATE_TSIG_SECRET")
	tsigAlgorithm := os.Getenv("DNSUPDATE_TSIG_ALGORITHM")
	if (tsigKey == "") != (tsigSecret == "") {
		return nil, errors.New("rfc2136: DNSUPDATE_TSIG_KEY and DNSUPDATE_TSIG_SECRET must be set together")
	}
	if tsigKey == "" && tsigAlgorithm != "" {
		return nil, errors.New("rfc2136: DNSUPDATE_TSIG_ALGORITHM requires a TSIG key and secret")
	}
	if tsigKey != "" {
		secret, err := base64.StdEncoding.DecodeString(tsigSecret)
		if err != nil {
			return nil, fmt.Errorf("rfc2136: decode DNSUPDATE_TSIG_SECRET: %w", err)
		}
		if len(secret) == 0 {
			return nil, errors.New("rfc2136: DNSUPDATE_TSIG_SECRET decodes to an empty secret")
		}
		algo := tsigAlgorithm
		if algo == "" {
			algo = dns.HmacSHA256
		}
		algo = dnsutil.Canonical(algo)
		switch algo {
		case dns.HmacSHA256, dns.HmacSHA384, dns.HmacSHA512:
		default:
			return nil, fmt.Errorf("rfc2136: unsupported TSIG algorithm %q", algo)
		}
		c.tsigKey = dnsutil.Canonical(tsigKey)
		c.tsigAlgo = algo
		c.tsigSigner = &dns.HmacTSIG{Secret: secret}
	}

	return c, nil
}

// Apply forwards the complete operation list in one upstream transaction.
func (c *Client) Apply(ctx context.Context, upd *update.Update) error {
	records := make([]dns.RR, len(upd.Ops))
	for i, op := range upd.Ops {
		records[i] = op.RR
	}
	return c.sendUpdate(ctx, upd.Zone, records)
}

// AddRecord adds a single RR to an RRset.
func (c *Client) AddRecord(ctx context.Context, domain string, rec dnsapi.Record) error {
	rr, err := parseRR(rec)
	if err != nil {
		return fmt.Errorf("rfc2136: AddRecord: %w", err)
	}
	return c.sendUpdate(ctx, domain, []dns.RR{rr})
}

// DeleteRecord removes the specific RR from its RRset.
func (c *Client) DeleteRecord(ctx context.Context, domain string, rec dnsapi.Record) error {
	rr, err := parseRR(rec)
	if err != nil {
		return fmt.Errorf("rfc2136: DeleteRecord: %w", err)
	}
	// RFC 2136 §3.4.2.5: CLASS=NONE, TTL=0
	hdr := rr.Header()
	hdr.Class = dns.ClassNONE
	hdr.TTL = 0
	return c.sendUpdate(ctx, domain, []dns.RR{rr})
}

// DeleteRRSet removes all records of the given type at name.
func (c *Client) DeleteRRSet(ctx context.Context, domain, name, recordType string) error {
	rrType, ok := dns.StringToType[strings.ToUpper(recordType)]
	if !ok {
		return fmt.Errorf("rfc2136: DeleteRRSet: unknown type %q", recordType)
	}
	// RFC 2136 §3.4.2.4: CLASS=ANY, TTL=0, no RDATA
	rr := &dns.RFC3597{
		Hdr: dns.Header{
			Name:  dnsutil.Fqdn(name),
			Class: dns.ClassANY,
		},
		RFC3597: rdata.RFC3597{RRType: rrType},
	}
	return c.sendUpdate(ctx, domain, []dns.RR{rr})
}

// DeleteName removes all records at name.
func (c *Client) DeleteName(ctx context.Context, domain, name string) error {
	// RFC 2136 §3.4.2.3: CLASS=ANY, TYPE=ANY, TTL=0, no RDATA
	rr := &dns.ANY{
		Hdr: dns.Header{
			Name:  dnsutil.Fqdn(name),
			Class: dns.ClassANY,
		},
	}
	return c.sendUpdate(ctx, domain, []dns.RR{rr})
}

// Retrieve is not supported over RFC 2136.
func (c *Client) Retrieve(_ context.Context, _ string) ([]dnsapi.Record, error) {
	return nil, errors.ErrUnsupported
}

// sendUpdate builds and sends a DNS UPDATE message.
func (c *Client) sendUpdate(ctx context.Context, zone string, updates []dns.RR) error {
	zone = dnsutil.Fqdn(zone)
	msg := dns.NewMsg(zone, dns.TypeSOA)
	msg.Opcode = dns.OpcodeUpdate
	msg.Ns = append(msg.Ns, updates...)

	var requestMAC string
	if c.tsigSigner != nil {
		msg.Pseudo = append(msg.Pseudo, dns.NewTSIG(c.tsigKey, c.tsigAlgo, 300))
		opts := &dns.TSIGOption{}
		if err := dns.TSIGSign(msg, c.tsigSigner, opts); err != nil {
			return fmt.Errorf("rfc2136: TSIGSign: %w", err)
		}
		requestMAC = opts.RequestMAC
	}

	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	reply, err := dns.Exchange(ctx, msg, "tcp", c.nameserver)
	if err != nil {
		return fmt.Errorf("rfc2136: exchange: %w", err)
	}

	if c.tsigSigner != nil {
		opts := &dns.TSIGOption{RequestMAC: requestMAC}
		if err := dns.TSIGVerify(reply, c.tsigSigner, opts); err != nil {
			return fmt.Errorf("rfc2136: TSIG verify on reply: %w", err)
		}
	}

	if reply.Rcode != dns.RcodeSuccess {
		return fmt.Errorf("rfc2136: server replied %s", dns.RcodeToString[reply.Rcode])
	}

	return nil
}

// parseRR builds a dns.RR from a dnsapi.Record using zone-file syntax.
func parseRR(rec dnsapi.Record) (dns.RR, error) {
	ttl := rec.TTL
	if ttl == "" {
		ttl = "0"
	}
	name := dnsutil.Fqdn(rec.Name)
	line := fmt.Sprintf("%s %s IN %s %s", name, ttl, rec.Type, rec.Content)
	rr, err := dns.New(line)
	if err != nil {
		return nil, fmt.Errorf("parse record %q: %w", line, err)
	}
	if rr == nil {
		return nil, fmt.Errorf("parse record %q: no record returned", line)
	}
	return rr, nil
}
