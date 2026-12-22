# Design

## Request path

```mermaid
flowchart LR
    C[client] -->|POST /token| P[parse<br/>RFC 8693 §2.1]
    P --> A[authenticate client]
    A --> V[verify subject and actor tokens<br/>against configured issuers]
    V --> D[decide<br/>local policy or AuthZEN PDP]
    D --> I[issue JWT<br/>aud, act, exp]
    P -. invalid_request / invalid_target .-> R[refuse]
    A -. invalid_client .-> R
    V -. invalid_request .-> R
    D -. invalid_request / invalid_target .-> R
```

Each step either returns a value the next step needs or refuses. No step has a default allow.

## Decisions so far

- **Token types are policy, not syntax.** The parser accepts any absolute URI as a token type, because RFC 8693 §3 lets other specifications define them (ID-JAG does). Whether a type is supported is decided after parsing.
- **Bounds are refusals.** A body over 64 KiB, more than 32 parameters, a token over 16 KiB or more than 8 `resource` or `audience` values is refused, never truncated.
- **A bad or unacceptable token is `invalid_request`.** RFC 8693 §2.2.2 requires it whether the subject or actor token fails verification or policy refuses it; `invalid_target` is for a `resource` or `audience` we will not issue for. The token exchange grant does not use `invalid_grant` or `access_denied`.
- **Empty parameters are omitted** (RFC 6749 §3.1), so `actor_token_type=` without an `actor_token` is accepted.
- **Keys come from configuration only.** Each issuer pins `iss`, the expected `aud`, the allowed `alg` values and a JWK Set. `jku`, `jwk`, `x5u` and `x5c` in a token header are never used to find a key (RFC 8725 §3.10). `none` and HMAC are not supported at all: trueque shares no secret with an issuer.
- **`exp`, `sub` and `aud` are required.** RFC 7519 §4.1 makes them optional, but a token that never expires, names no subject or names no audience is refused. `exp` and `nbf` get 60 seconds of clock skew.
- **JWS compact only.** JWE, nested JWTs (`cty: JWT`) and any `crit` header are refused; none of them is needed for phase 1.
- **Duplicate JSON member names are refused** in headers, claims and JWK Sets, as RFC 7515 §5.2 and RFC 7519 §4 allow, so there is no question of which copy was checked.
- **JWS verification uses Go's crypto packages**, not a JOSE library. RS, PS, ES (P-256, P-384, P-521) and EdDSA / Ed25519 are what issuers sign with, and each is a few lines over `crypto/rsa`, `crypto/ecdsa` and `crypto/ed25519`.
- **`typ` is checked when it is configured.** An issuer can list the `typ` values it sends (RFC 8725 §3.11), compared as media types (RFC 7515 §4.1.9). A subject or actor token of type `access_token` must be typed `at+jwt` (RFC 9068 §4) unless its issuer is marked as sending untyped access tokens.
- **Unusable keys are skipped, private keys refuse the set.** A malformed or out-of-range JWK is left out of the set, as RFC 7517 §5 does for unknown key types. A key given in code gets the same limits.
- **The `act` chain is carried, never rebuilt.** The actor token's `sub` and `iss` become the outermost `act`, and the subject token's `act` nests under it (RFC 8693 §4.1). Impersonation keeps the subject token's `act` as it is, so exchanging a delegated token cannot drop its actors. An actor that is already outermost is not added again. Only `sub`, `iss` and the nested `act` are kept; a chain over 8 actors is refused.
- **`may_act` is checked when present, not required.** It must name the actor by `sub`, and by `iss` if it lists one (RFC 8693 §4.4). A member other than `sub` or `iss` is a condition trueque cannot check, so the request is refused. Without `may_act`, whether the actor may act is left to the decide step. An impersonation request (no `actor_token`) whose subject token carries `may_act` is refused, because there is no actor to compare it with.
- **An actor token that carries `act` is refused.** It names someone acting for the actor, and RFC 8693 does not say whose chain that joins.
- **Supported token types are `jwt`, `access_token` and `id_token`**, all verified as JWTs. ID-JAG waits for phase 2.

## Open work

- `Parse` allocates 21 times per request (`go test ./internal/exchange -bench . -benchmem`, measured 2026-12-05 on the first commit). The decision path must reach 0 allocs/op or say why not before phase 1 ends.
- `Verify` allocates 120 times per ES256 token (`go test ./internal/jwt -bench . -benchmem`, measured 2026-12-18), almost all of it decoding the header and claims into maps. A decoder that reads only the claims we check would remove most of it.
- JWK Sets are passed in already parsed. Fetching an issuer's `jwks_uri`, caching it and picking up rotated keys comes with the server.
- The token exchange code in [dyokto/omega](https://github.com/dyokto/omega) (nested `act`, ID-JAG grant) is the starting point for phase 1 and 2; omega's version assumes SPIFFE clients in its own trust domain, which trueque does not.
