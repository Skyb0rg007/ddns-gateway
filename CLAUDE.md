# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

This implements an "Authoritative DNS Server Proxy" — it accepts DNS UPDATE requests (RFC 2136), validates them via TSIG or SIG(0), then translates the updates into upstream HTTP API calls (e.g. Cloudflare, Porkbun). The goal is to enable secure TSIG-authenticated dynamic DNS updates against providers that only expose unauthenticated HTTP APIs.

## Development Environment

Uses Nix + direnv (`shell.nix` / `.envrc`). Enter the environment with `direnv allow` or `nix-shell`.

## Common Commands

```sh
# Build all commands
go build ./...

# Build a specific command
go build ./cmd/nsupdate/

# Run tests
go test ./...

# Run a single test
go test ./path/to/package -run TestName

# Run the nsupdate example
go run ./cmd/nsupdate/ -zone example.com. -interface eth0 [-hostname foo] [-key <base64-tsig-key>]
```

## Architecture

The DNS library in use is `codeberg.org/miekg/dns` (not the more commonly seen `github.com/miekg/dns`). These are different packages with different APIs.

### DNS UPDATE message structure (RFC 2136)

DNS UPDATE reuses the DNS wire format with a remapped section layout:

| Section | DNS field     | Role               |
|---------|---------------|--------------------|
| Zone    | `msg.Question`| SOA record for the zone being updated |
| Prerequisite | `msg.Answer` | Conditions that must hold |
| Update  | `msg.Ns`     | RRs to add or delete |
| Additional | `msg.Extra` | Extra data (e.g. TSIG lives in `msg.Pseudo`) |

Update section semantics:
- **Add RR to RRset**: normal RR with class INET
- **Delete RRset**: class ANY, TTL 0, no RDATA
- **Delete all RRsets for a name**: class ANY, type ANY, TTL 0, no RDATA
- **Delete one RR from RRset**: class NONE, TTL 0, with RDATA

### Current code

`cmd/nsupdate/` — standalone CLI that constructs a DNS UPDATE message to replace all A/AAAA records for a hostname with the current addresses of a named network interface. TSIG signing is optional. Currently only prints the message; the actual client send is commented out.

The intended server (accepting inbound DNS UPDATE and proxying to HTTP APIs) is not yet implemented.
