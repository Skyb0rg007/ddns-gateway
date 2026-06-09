
# DDNS Gateway

This project implements an RFC 2136 server, which proxies
all of its requests to a backend dynamic DNS implementation.
The backend can be HTTP-based.

The purpose of this server is to allow for complex TSIG-based authentication,
while still synchronizing the resource records with a public DNS service.
Cloudflare and Porkbun require a paid subscription to act as a DNS secondary,
but allow API access for free.
The issue is that this API access is not secure --
there are limits to the number of API keys, and each key has full
access to make arbitrary edits.

This DNS server only accepts DNS UPDATE requests.
After validation (using TSIG),
it then converts the update into the configured upstream HTTP API,
authenticated with its own API key.
The response will be received once the upstream update is confirmed.

## Configuration

`ddns-gateway` is configured via a JSON config file (see `example.json`):

```json
{
    "zones": ["example.com."],
    "tsigs": {
        "key1": "YXNkZmFzZGYK"
    },
    "rules": [
        {
            "key": "key1",
            "name": "foo.example.com",
            "type": ["A", "AAAA"],
            "action": ["add"]
        },
        {
            "key": "key1",
            "name": "foo.example.com",
            "type": ["ANY"],
            "action": ["delete"]
        }
    ]
}
```

Fields:

- **`zones`** — the DNS zones this server is authoritative for. Updates outside
  these zones are refused.
- **`tsigs`** — maps a TSIG key name to its base64-encoded shared secret. Secrets
  may also be supplied as systemd credentials named `ddns-gateway.tsig.<key>`,
  which take precedence and keep secrets out of the config file.
- **`rules`** — authorization rules. An UPDATE operation is permitted only if some
  rule matches its key, name, record type, and action. If `rules` is empty,
  every authenticated key is allowed (not recommended for production).
  - `type` — a list of record types, or `["ANY"]` to match all types.
  - `action` — `add` and/or `delete`. A single `delete` covers all RFC 2136
    delete forms (delete one record, delete an RRset, and delete all records at
    a name); a full-name delete carries record type `ANY`, so authorizing it
    requires a rule with `"type": ["ANY"]`.

## Running

```sh
ddns-gateway -config example.json -addr :8053 [-provider PROVIDER]
```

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

Clients use the standard `nsupdate` tool. For example, against the config above:

```sh
nsupdate -p 8053 -y hmac-sha256:key1:YXNkZmFzZGYK <<EOF
zone example.com
update delete foo.example.com
update add foo.example.com 300 A 10.0.0.1
send
EOF
```
