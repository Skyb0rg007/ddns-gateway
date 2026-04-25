
# authoritative-dns-proxy

This project implements an "Authoritative DNS Server Proxy" --
it pretends to be an authoritative DNS server, but is actually proxying
all incoming requests to a backend HTTP API.

The purpose of this server is to allow for complex TSIG-based authentication,
while still synchronizing the resource records with a public DNS service.
Cloudflare and Porkbun require a paid subscription to act as a DNS secondary,
but allow API access for free.
The issue is that this API access is not secure.

This DNS server only accepts DNS UPDATE requests.
After validation (TSIG or SIG(0)),
it then converts the update into the configured upstream HTTP API,
authenticated with its own API key.
The response will be received once the upstream update is confirmed.
