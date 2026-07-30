
# DDNS Gateway

This project implements an RFC 2136 server, which proxies
all of its requests to a backend dynamic DNS implementation.
The backend can be HTTP-based.

The purpose of this server is to allow for complex TSIG-based authentication,
while still synchronizing the resource records with a public DNS service.
Cloudflare and Porkbun require a paid subscription to act as a DNS secondary,
but allow API access for free.
Provider API credentials are highly privileged. The gateway keeps those
credentials server-side and exposes a narrower, per-key DNS UPDATE policy.
Provider-side domain and source-IP restrictions should still be enabled as
defense in depth.

This DNS server only accepts DNS UPDATE requests.
After mandatory validation using TSIG,
it then converts the update into the configured upstream HTTP API,
authenticated with its own API key.
The response will be received once the upstream update is confirmed.

## Configuration

`ddns-gateway` is configured via a JSON config file (see `example.json`):

```json
{
    "zones": ["example.com."],
    "tsigs": {
        "key1": {
            "secret": "YXNkZmFzZGYK",
            "algorithm": "hmac-sha256."
        }
    },
    "rules": [
        {
            "key": "key1",
            "name": "foo.example.com",
            "type": ["A", "AAAA"]
        }
    ]
}
```

Fields:

- **`zones`** — the DNS zones this server is authoritative for. Updates outside
  these zones are refused.
- **`tsigs`** — maps a TSIG key name to a base64-encoded shared secret and
  allowed algorithm. SHA-256, SHA-384, and SHA-512 are accepted. Secrets may instead be supplied as
  systemd credentials named `ddns-gateway.tsig.<key>`; credentials take
  precedence.
- **`rules`** — authorization rules. An UPDATE operation is permitted only if some
  rule matches its key, name, and record type. A matching rule permits both
  additions and deletions. At least one key and rule are required; an empty
  policy is rejected.
  - `type` — a list of record types. Prefer explicit types such as
    `["A", "AAAA"]`.

`["ANY"]` authorizes every record type at the configured name. It is broader
than “delete the types this key may add”: the key can add or delete A, AAAA,
TXT, MX, CAA, and every other type. RFC 2136 also represents deletion of all
records at a name with record type `ANY`, so a whole-name deletion requires
this broad permission. Prefer explicit types and typed deletions unless the key
is intentionally trusted to control the entire name.

## Running

```sh
ddns-gateway -config example.json -addr :8053 [-provider PROVIDER]
```

Build with `nix build`, or enter the development environment with
`nix develop`. `nix flake check` runs the Go package tests and a
systemd-nspawn NixOS integration test against the packaged binary.

The `-provider` flag selects the upstream backend that validated updates are
proxied to:

- **`log`** (default) — logs each operation and makes no real changes; useful
  for testing.
- **`porkbun`** — the Porkbun HTTP API. Reads `PORKBUN_API_KEY` and
  `PORKBUN_SECRET_API_KEY` from the environment.
- **`rfc2136`** — forwards to another RFC 2136 server. Reads `DNSUPDATE_*`
  environment variables (see `internal/dnsapi/rfc2136`).

`-addr` may be repeated to listen on multiple addresses. Under systemd socket
activation the listeners are inherited and `-addr` is not required.
`-max-concurrent-updates` bounds simultaneous provider calls and defaults to 32.

Unsigned UPDATE requests are always rejected. A TSIG record must be unique and
must be the final additional record.

Clients use the standard `nsupdate` tool. For example, against the config above:

```sh
nsupdate -p 8053 -y hmac-sha256:key1:YXNkZmFzZGYK <<EOF
zone example.com
update delete foo.example.com A
update delete foo.example.com AAAA
update add foo.example.com 300 A 10.0.0.1
send
EOF
```

## Provider behavior

### Porkbun

The Porkbun backend supports A, AAAA, MX, CNAME, TXT, NS, SRV, TLSA,
CAA, SSHFP, HTTPS, and SVCB records exposed by the Porkbun API. It:

- validates and plans the complete update before the first mutation;
- serializes update batches to prevent them from interleaving;
- suppresses duplicate additions;
- compares typed, canonical DNS records for specific-record deletion; and
- attaches deterministic idempotency keys to writes.

Porkbun does not expose a transaction spanning multiple API calls. A batch can
therefore be partially applied if a later HTTP operation fails. The gateway
returns `SERVFAIL` in that case and logs the provider error and request ID.

Credentials are read from `PORKBUN_API_KEY` and
`PORKBUN_SECRET_API_KEY`. Under systemd, prefer credentials named
`ddns-gateway.porkbun-api-key` and
`ddns-gateway.porkbun-secret-api-key`. Restrict the Porkbun key to the managed
domains and, where practical, the gateway's egress IP.

### RFC 2136

The RFC 2136 backend forwards the entire operation list as one TCP UPDATE,
preserving upstream transaction semantics. If configured, the upstream request
and response are authenticated with TSIG. `DNSUPDATE_TSIG_KEY` and
`DNSUPDATE_TSIG_SECRET` must either both be present or both be absent;
`DNSUPDATE_TSIG_ALGORITHM` defaults to `hmac-sha256.`.

## Protocol limitations

Prerequisite records are not yet implemented. Requests containing them are
rejected with `NOTIMPL`; they are never silently ignored. SIG(0) and UPDATE
leases are also not implemented.

RFC 2136 requires `CLASS=ANY` deletion records to have empty RDATA. The DNS
library does not retain the original RDLENGTH, so the gateway deliberately
accepts and ignores RDATA on these records instead of reparsing the wire
message solely to reject malformed requests. CLASS and TYPE still determine
the deletion operation, and forwarded deletions are normalized to empty RDATA.

HTTP-backed providers cannot guarantee RFC 2136 atomicity across multiple
upstream API calls. Use the RFC 2136 provider when strict transaction semantics
are required.
