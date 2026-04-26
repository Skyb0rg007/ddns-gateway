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
//	add             <domain> -name NAME -type TYPE -content CONTENT [-ttl TTL] [-prio PRIO]
//	delete-record   <domain> -name NAME -type TYPE -content CONTENT
//	delete-rrset    <domain> -name NAME -type TYPE
//	delete-name     <domain> -name NAME
//
// Commands (porkbun only):
//
//	retrieve-id       <domain> <id>
//	retrieve-by-type  <domain> <type>
//	edit              <domain> <id> -name NAME -type TYPE -content CONTENT [-ttl TTL] [-prio PRIO]
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"text/tabwriter"

	"github.com/Skyb0rg/authoritative-dns-proxy/internal/dnsapi"
	"github.com/Skyb0rg/authoritative-dns-proxy/internal/dnsapi/logging"
	"github.com/Skyb0rg/authoritative-dns-proxy/internal/dnsapi/porkbun"
	"github.com/Skyb0rg/authoritative-dns-proxy/internal/dnsapi/rfc2136"
)

func main() {
	if len(os.Args) < 3 {
		printUsage()
		os.Exit(1)
	}

	providerName := os.Args[1]
	command := os.Args[2]
	args := os.Args[3:]

	provider, err := newProvider(providerName)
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

func newProvider(name string) (dnsapi.Provider, error) {
	switch name {
	case "log":
		return logging.NewDefault(), nil
	case "porkbun":
		apiKey := os.Getenv("PORKBUN_API_KEY")
		secretKey := os.Getenv("PORKBUN_SECRET_API_KEY")
		if apiKey == "" || secretKey == "" {
			return nil, fmt.Errorf("porkbun: PORKBUN_API_KEY and PORKBUN_SECRET_API_KEY must be set")
		}
		return porkbun.New(apiKey, secretKey), nil
	case "rfc2136":
		return rfc2136.NewFromEnv()
	default:
		return nil, fmt.Errorf("unknown provider %q (available: log, porkbun, rfc2136)", name)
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

	// Commands that require provider-specific methods.
	switch pb := p.(type) {
	case *porkbun.Client:
		return runPorkbun(ctx, pb, command, args)
	}

	return fmt.Errorf("unknown command %q", command)
}

func runPorkbun(ctx context.Context, c *porkbun.Client, command string, args []string) error {
	switch command {
	case "retrieve-id":
		return cmdRetrieveByID(ctx, c, args)
	case "retrieve-by-type":
		return cmdRetrieveByType(ctx, c, args)
	case "edit":
		return cmdEdit(ctx, c, args)
	default:
		return fmt.Errorf("unknown command %q", command)
	}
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
	var rec dnsapi.Record
	fs.StringVar(&rec.Name, "name", "", "fully qualified record name (required)")
	fs.StringVar(&rec.Type, "type", "", "DNS record type, e.g. A, AAAA (required)")
	fs.StringVar(&rec.Content, "content", "", "record value (required)")
	fs.StringVar(&rec.TTL, "ttl", "", "time to live in seconds (optional)")
	fs.StringVar(&rec.Prio, "prio", "", "priority for MX/SRV records (optional)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: add <domain> -name NAME -type TYPE -content CONTENT [-ttl TTL] [-prio PRIO]")
	}
	if rec.Name == "" || rec.Type == "" || rec.Content == "" {
		return fmt.Errorf("add: -name, -type, and -content are required")
	}
	return p.AddRecord(ctx, fs.Arg(0), rec)
}

func cmdDeleteRecord(ctx context.Context, p dnsapi.Provider, args []string) error {
	fs := flag.NewFlagSet("delete-record", flag.ContinueOnError)
	var rec dnsapi.Record
	fs.StringVar(&rec.Name, "name", "", "fully qualified record name (required)")
	fs.StringVar(&rec.Type, "type", "", "DNS record type (required)")
	fs.StringVar(&rec.Content, "content", "", "record value to match (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: delete-record <domain> -name NAME -type TYPE -content CONTENT")
	}
	if rec.Name == "" || rec.Type == "" || rec.Content == "" {
		return fmt.Errorf("delete-record: -name, -type, and -content are required")
	}
	return p.DeleteRecord(ctx, fs.Arg(0), rec)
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
	return p.DeleteRRSet(ctx, fs.Arg(0), name, recordType)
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
	return p.DeleteName(ctx, fs.Arg(0), name)
}

// ---- commands: porkbun-specific ----

func cmdRetrieveByID(ctx context.Context, c *porkbun.Client, args []string) error {
	fs := flag.NewFlagSet("retrieve-id", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		return fmt.Errorf("usage: retrieve-id <domain> <id>")
	}
	records, err := c.RetrieveByID(ctx, fs.Arg(0), fs.Arg(1))
	if err != nil {
		return err
	}
	printRecords(records)
	return nil
}

func cmdRetrieveByType(ctx context.Context, c *porkbun.Client, args []string) error {
	fs := flag.NewFlagSet("retrieve-by-type", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		return fmt.Errorf("usage: retrieve-by-type <domain> <type>")
	}
	records, err := c.RetrieveByNameType(ctx, fs.Arg(0), fs.Arg(1))
	if err != nil {
		return err
	}
	printRecords(records)
	return nil
}

func cmdEdit(ctx context.Context, c *porkbun.Client, args []string) error {
	fs := flag.NewFlagSet("edit", flag.ContinueOnError)
	var rec dnsapi.Record
	fs.StringVar(&rec.Name, "name", "", "fully qualified record name (required)")
	fs.StringVar(&rec.Type, "type", "", "DNS record type (required)")
	fs.StringVar(&rec.Content, "content", "", "record value (required)")
	fs.StringVar(&rec.TTL, "ttl", "", "time to live in seconds (optional)")
	fs.StringVar(&rec.Prio, "prio", "", "priority (optional)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		return fmt.Errorf("usage: edit <domain> <id> -name NAME -type TYPE -content CONTENT [-ttl TTL] [-prio PRIO]")
	}
	if rec.Name == "" || rec.Type == "" || rec.Content == "" {
		return fmt.Errorf("edit: -name, -type, and -content are required")
	}
	return c.Edit(ctx, fs.Arg(0), fs.Arg(1), rec)
}

// ---- output ----

func printRecords(records []dnsapi.Record) {
	if len(records) == 0 {
		fmt.Println("(no records)")
		return
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tTYPE\tTTL\tPRIO\tNAME\tCONTENT")
	for _, r := range records {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
			r.ID, r.Type, r.TTL, r.Prio, r.Name, r.Content)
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
  add             <domain> -name NAME -type TYPE -content CONTENT [-ttl TTL] [-prio PRIO]
  delete-record   <domain> -name NAME -type TYPE -content CONTENT
  delete-rrset    <domain> -name NAME -type TYPE
  delete-name     <domain> -name NAME

Commands (porkbun only):
  retrieve-id       <domain> <id>
  retrieve-by-type  <domain> <type>
  edit              <domain> <id> -name NAME -type TYPE -content CONTENT [-ttl TTL] [-prio PRIO]
`)
}
