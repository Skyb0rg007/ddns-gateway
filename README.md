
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

`ddns-gateway` is configured via JSON config file.
This file includes the following settings:

```
{
    "zones": ["example.com."],
    "tsigs": {
        "key1": "YXNkZmFzZGYK"
    },
    "rules": [
        {
            "key": "key1",
            "name": "key1.example.com",
            "type": ["A", "AAAA"],
            "action": ["add"]
        },
        {
            "key": "key1",
            "name": "key1.example.com",
            "type": ["ANY"],
            "action": ["delete-name"]
        },
        {
            "key": "key2",
            "name": "key2.example.com",
            "type": ["A", "AAAA"],
            "action": ["add", "delete-rrset"]
        },
        {
            "key": "key2",
            "name": "_acme-challenge.key2.example.com",
            "type": ["TXT"],
            "action": ["add", "delete-rrset"]
        }
    ]
}
```
