# Changelog

All notable changes are listed here, breaking changes first.

## v0.1.0 (2026-12-26)

First release.

- `trueque serve` exchanges tokens as RFC 8693 describes: impersonation and delegation, with JWTs from configured issuers, and rules in a JSON file. It issues RFC 9068 access tokens and publishes RFC 8414 metadata and a JWK Set.
- `trueque check` checks a configuration without starting.
