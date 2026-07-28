// Command dnsapi is a CLI for testing DNS API provider implementations.
//
// Usage:
//
//	dnsapi <provider> <command> [args...]
//
// Providers:
//
//	porkbun    Porkbun DNS API
//	             Required env vars: PORKBUN_API_KEY, PORKBUN_SECRET_API_KEY
//
// Commands (all providers):
//
//	retrieve        <domain>
//	add             <domain> -name NAME -type TYPE -content CONTENT [-ttl TTL]
//	delete-record   <domain> -name NAME -type TYPE -content CONTENT
//	delete-rrset    <domain> -name NAME -type TYPE
//	delete-name     <domain> -name NAME
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/rdata"

	"github.com/Skyb0rg007/ddns-gateway/internal/dnsapi"
	"github.com/Skyb0rg007/ddns-gateway/internal/provider"
	"github.com/Skyb0rg007/ddns-gateway/internal/update"
)

func main() {
	if len(os.Args) < 3 {
		printUsage()
		os.Exit(1)
	}

	providerName := os.Args[1]
	command := os.Args[2]
	args := os.Args[3:]

	provider, err := provider.New(providerName)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	ctx := context.Background()
	if err := run(ctx, provider, command, args); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, p dnsapi.Provider, command string, args []string) error {
	// Commands available for all providers via the dnsapi.Provider interface.
	switch command {
	case "retrieve":
		return cmdRetrieve(ctx, p, args)
	case "add":
		return cmdAdd(ctx, p, args)
	case "delete-record":
		return cmdDeleteRecord(ctx, p, args)
	case "delete-rrset":
		return cmdDeleteRRSet(ctx, p, args)
	case "delete-name":
		return cmdDeleteName(ctx, p, args)
	}

	return fmt.Errorf("unknown command %q", command)
}

// ---- commands: all providers ----

func cmdRetrieve(ctx context.Context, p dnsapi.Provider, args []string) error {
	fs := flag.NewFlagSet("retrieve", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: retrieve <domain>")
	}
	records, err := p.Retrieve(ctx, fs.Arg(0))
	if err != nil {
		return err
	}
	printRecords(records)
	return nil
}

func cmdAdd(ctx context.Context, p dnsapi.Provider, args []string) error {
	fs := flag.NewFlagSet("add", flag.ContinueOnError)
	var name, recordType, content, ttl string
	fs.StringVar(&name, "name", "", "fully qualified record name (required)")
	fs.StringVar(&recordType, "type", "", "DNS record type, e.g. A, AAAA (required)")
	fs.StringVar(&content, "content", "", "record value (required)")
	fs.StringVar(&ttl, "ttl", "0", "time to live in seconds")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: add <domain> -name NAME -type TYPE -content CONTENT [-ttl TTL]")
	}
	if name == "" || recordType == "" || content == "" {
		return fmt.Errorf("add: -name, -type, and -content are required")
	}
	rr, err := dns.New(fmt.Sprintf("%s %s IN %s %s", dnsutil.Fqdn(name), ttl, recordType, content))
	if err != nil {
		return fmt.Errorf("add: parse record: %w", err)
	}
	return applyOne(ctx, p, fs.Arg(0), update.OpAdd, rr)
}

func cmdDeleteRecord(ctx context.Context, p dnsapi.Provider, args []string) error {
	fs := flag.NewFlagSet("delete-record", flag.ContinueOnError)
	var name, recordType, content string
	fs.StringVar(&name, "name", "", "fully qualified record name (required)")
	fs.StringVar(&recordType, "type", "", "DNS record type (required)")
	fs.StringVar(&content, "content", "", "record value to match (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: delete-record <domain> -name NAME -type TYPE -content CONTENT")
	}
	if name == "" || recordType == "" || content == "" {
		return fmt.Errorf("delete-record: -name, -type, and -content are required")
	}
	rr, err := dns.New(fmt.Sprintf("%s 0 IN %s %s", dnsutil.Fqdn(name), recordType, content))
	if err != nil {
		return fmt.Errorf("delete-record: parse record: %w", err)
	}
	rr.Header().Class = dns.ClassNONE
	return applyOne(ctx, p, fs.Arg(0), update.OpDeleteRecord, rr)
}

func cmdDeleteRRSet(ctx context.Context, p dnsapi.Provider, args []string) error {
	fs := flag.NewFlagSet("delete-rrset", flag.ContinueOnError)
	var name, recordType string
	fs.StringVar(&name, "name", "", "fully qualified record name (required)")
	fs.StringVar(&recordType, "type", "", "DNS record type (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: delete-rrset <domain> -name NAME -type TYPE")
	}
	if name == "" || recordType == "" {
		return fmt.Errorf("delete-rrset: -name and -type are required")
	}
	rrType, ok := dns.StringToType[strings.ToUpper(recordType)]
	if !ok || rrType >= dns.TypeIXFR {
		return fmt.Errorf("delete-rrset: unsupported type %q", recordType)
	}
	rr := &dns.RFC3597{
		Hdr:     dns.Header{Name: dnsutil.Fqdn(name), Class: dns.ClassANY},
		RFC3597: rdata.RFC3597{RRType: rrType},
	}
	return applyOne(ctx, p, fs.Arg(0), update.OpDeleteRRSet, rr)
}

func cmdDeleteName(ctx context.Context, p dnsapi.Provider, args []string) error {
	fs := flag.NewFlagSet("delete-name", flag.ContinueOnError)
	var name string
	fs.StringVar(&name, "name", "", "fully qualified name to delete all records for (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: delete-name <domain> -name NAME")
	}
	if name == "" {
		return fmt.Errorf("delete-name: -name is required")
	}
	rr := &dns.ANY{Hdr: dns.Header{Name: dnsutil.Fqdn(name), Class: dns.ClassANY}}
	return applyOne(ctx, p, fs.Arg(0), update.OpDeleteName, rr)
}

func applyOne(ctx context.Context, p dnsapi.Provider, zone string, kind update.OpKind, rr dns.RR) error {
	return p.Apply(ctx, &update.Update{
		Zone: dnsutil.Canonical(zone),
		Ops:  []update.Op{{Kind: kind, RR: rr}},
	})
}

// ---- output ----

func printRecords(records []dnsapi.Record) {
	if len(records) == 0 {
		fmt.Println("(no records)")
		return
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "TYPE\tTTL\tNAME\tCONTENT")
	for _, r := range records {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n",
			r.Type, r.TTL, r.Name, r.Content)
	}
	w.Flush()
}

func printUsage() {
	fmt.Fprint(os.Stderr, `Usage: dnsapi <provider> <command> [args...]

Providers:
  log        Logging-only provider — prints each operation to stderr, no real changes
  porkbun    Porkbun DNS API
               Env: PORKBUN_API_KEY, PORKBUN_SECRET_API_KEY
  rfc2136    RFC 2136 dynamic DNS update
               Env: DNSUPDATE_NAMESERVER (required), DNSUPDATE_TSIG_KEY,
                    DNSUPDATE_TSIG_SECRET, DNSUPDATE_TSIG_ALGORITHM

Commands (all providers):
  retrieve        <domain>
  add             <domain> -name NAME -type TYPE -content CONTENT [-ttl TTL]
  delete-record   <domain> -name NAME -type TYPE -content CONTENT
  delete-rrset    <domain> -name NAME -type TYPE
  delete-name     <domain> -name NAME

`)
}
