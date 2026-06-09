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

# Run tests
go test ./...

# Run a single test
go test ./path/to/package -run TestName

# Run the server (log provider, no real changes)
go run ./cmd/ddns-gateway -config example.json -addr :8053

# Exercise a provider directly without the DNS layer
go run ./cmd/dnsapi log retrieve example.com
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

The server (`cmd/ddns-gateway`) is the product. The request flow is:

1. `cmd/ddns-gateway/main.go` — listens for UDP/TCP DNS UPDATE (directly via
   `-addr` or via systemd socket activation), verifies TSIG against the keys in
   the config, parses the request, checks per-key authorization, then dispatches
   each operation to a `dnsapi.Provider`. The `-provider` flag selects the
   backend (`log`, `porkbun`, or `rfc2136`).
2. `internal/config` — loads the JSON config, loads TSIG secrets (including from
   systemd credentials `ddns-gateway.tsig.<key>`), and answers authorization
   queries against the `rules`.
3. `internal/update` — classifies the RFC 2136 Update section into typed `Op`s
   (Add, DeleteRecord, DeleteRRSet, DeleteName).
4. `internal/dnsapi` — the `Provider` interface, with implementations:
   `logging` (no-op logger), `porkbun` (HTTP API), and `rfc2136` (forward to
   another RFC 2136 server).

`cmd/dnsapi` is a CLI for exercising a `Provider` implementation directly,
without the DNS layer.

The authorization model in `internal/config` is intentionally coarse: actions
are just `add` and `delete` (every delete form maps to `delete`). Prerequisites
and SIG(0) are not implemented.

Superseded prototypes and non-essential extras (the portable systemd image, the
PowerShell nsupdate port, the fail2ban configs, an earlier monolithic server
prototype, and a Go nsupdate client) live untracked under `./_old` (the `_`
prefix keeps them out of both git and the Go module build).
