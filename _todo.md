# DDNS Gateway Improvement Checklist

Items are checked only after implementation and relevant verification pass.

## Security and protocol correctness

- [x] Require TSIG authentication for every DNS UPDATE by default.
- [x] Make authorization fail closed when no rules are configured.
- [x] Validate that exactly one TSIG is present and that it is the final additional record.
- [x] Validate the UPDATE zone name, class, and SOA question shape.
- [x] Validate that every prerequisite and update owner name belongs to the selected zone.
- [x] Validate RFC 2136 class, TTL, RDATA, and metatype constraints.
- [x] Bound the number of operations accepted in one request.
- [x] Return appropriate DNS RCODEs for malformed, unsupported, unauthorized, and backend-failure cases.
- [x] Reject prerequisites explicitly until their semantics can be implemented safely.

## Atomicity and provider architecture

- [x] Replace per-operation provider dispatch with a batch-oriented update API.
- [x] Preserve an entire UPDATE as one transaction in the RFC 2136 provider.
- [x] Prevent concurrent HTTP updates for the same zone from interleaving.
- [x] Preflight HTTP-backed update batches before mutation.
- [x] Document the remaining atomicity limitations of HTTP provider APIs.

## RFC 2136 provider

- [x] Encode delete-RRset operations without constructing invalid empty type-specific RRs.
- [x] Carry the request MAC into TSIG verification of the upstream response.
- [x] Validate TSIG environment configuration as an all-or-none set.
- [x] Validate configured TSIG algorithms.
- [x] Use TCP for upstream UPDATE transactions.
- [x] Add focused tests for every operation, batching, TSIG, errors, and malformed configuration.

## Porkbun provider

- [x] Parse and emit priority only for MX and SRV records.
- [x] Validate record types against Porkbun's supported type set.
- [x] Canonicalize record content before matching deletions.
- [x] Make repeated RFC additions idempotent rather than creating duplicate records.
- [x] Reject record names outside the provider domain.
- [x] Validate and convert TTL values using the current Porkbun API schema.
- [x] Bound HTTP response body reads.
- [x] Preserve Porkbun request IDs and rate-limit information in errors/logging.
- [x] Add idempotency keys to mutating Porkbun requests.
- [x] Add focused tests for TXT/CAA/SRV/MX conversion, duplicates, errors, and bounds.

## Configuration

- [x] Initialize maps safely before merging systemd credentials.
- [x] Reject unknown JSON fields and trailing JSON documents.
- [x] Require nonempty zones, keys, names, type lists, action lists, and TSIG secrets.
- [x] Treat rules referencing missing TSIG keys as configuration errors.
- [x] Canonicalize DNS names and TSIG key names case-insensitively.
- [x] Detect duplicate/colliding zones and key names.
- [x] Store and enforce an allowed TSIG algorithm per key.
- [x] Add configuration tests for credentials, malformed JSON, canonicalization, and safe defaults.

## Service reliability and operations

- [x] Send systemd READY only after all listeners have started.
- [x] Handle SIGTERM as well as interactive interruption.
- [x] Put a deadline on graceful shutdown and report shutdown errors.
- [x] Report systemd notification errors.
- [x] Ensure one listener failure shuts down the remaining listeners.
- [x] Add bounded request/provider concurrency.
- [x] Add structured request logging with request ID, RCODE, operation count, and latency.

## Tests, CI, and packaging

- [x] Fix and commit the existing untracked test suite.
- [x] Add direct unit tests for `internal/update`.
- [x] Add unsigned, prerequisite, malformed UPDATE, out-of-zone, and operation-limit tests.
- [x] Add TCP gateway integration coverage.
- [x] Add partial-failure and concurrent-update coverage.
- [x] Add fuzz tests for UPDATE parsing.
- [x] Add CI for formatting, vet, tests, race tests, and Nix builds.
- [x] Ensure the Nix source and build include all versioned tests and commands.

## Maintainability and documentation

- [x] Keep typed DNS records through the provider boundary instead of lossy string round-trips.
- [x] Remove duplicated provider construction between commands.
- [x] Implement or stop advertising unsupported `dnsapi` CLI commands.
- [x] Document authentication defaults, prerequisites, atomicity limitations, and supported record types.
- [x] Recommend Porkbun domain/IP-restricted API keys and systemd credentials.
- [x] Update outdated project claims and operational guidance.
- [x] Run `gofmt`, `go vet`, `go test`, `go test -race`, and the Nix build successfully.

## Repository simplification

- [x] Remove the auxiliary provider CLI and its parallel execution path.
- [x] Reduce providers to the batch API used by the gateway.
- [x] Remove custom configuration compatibility code in favor of standard JSON decoding.
- [x] Make server and provider tests assert typed batches directly.
- [x] Remove presentation helpers that are not part of runtime behavior.
- [x] Update repository documentation to describe the smaller project.
- [ ] Verify formatting, tests, race detection, vet, and Nix builds.
