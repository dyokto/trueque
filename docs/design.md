# Design

## Why a separate server

Services and AI agents that call other services need a token for the next hop, not the one they were given. RFC 8693 is the standard way to get it, but there is no general-purpose open-source token exchange server in Go or Rust to run in front of an existing identity provider:

- Ory Hydra ships token exchange only in its commercial editions; [ory/hydra#1218](https://github.com/ory/hydra/issues/1218) has been open since 2018.
- Delegation in Keycloak and Zitadel is still an open request ([keycloak/keycloak#12076](https://github.com/keycloak/keycloak/issues/12076), [zitadel/zitadel#7900](https://github.com/zitadel/zitadel/issues/7900)).
- agentgateway's open-source build is a token exchange client and expects a standards-compliant STS to exist ([docs](https://agentgateway.dev/docs/standalone/latest/documentation/configuration/security/backend-authn/token-exchange/)).
- The Go servers that do implement RFC 8693 delegation, [highflame-ai/zeroid](https://github.com/highflame-ai/zeroid) and [zalando-incubator/agentic-identity-broker](https://github.com/zalando-incubator/agentic-identity-broker), are agent identity platforms: agents and services are registered in their own PostgreSQL database before a token can be exchanged. trueque has no database.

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
- **The `act` chain is carried, never rebuilt.** The actor token's `sub` and `iss` become the outermost `act`, and the subject token's `act` nests under it (RFC 8693 §4.1). Impersonation keeps the subject token's `act` as it is, so exchanging a delegated token cannot drop its actors. An actor that is already outermost is not added again. A prior actor without `iss` gets the subject token's issuer. Only `sub`, `iss` and the nested `act` are kept; a chain over 8 actors is refused.
- **`may_act` is checked when present, not required.** It must name the actor by `sub`, and by `iss` if it lists one (RFC 8693 §4.4). A member other than `sub` or `iss` is a condition trueque cannot check, so the request is refused. Without `may_act`, whether the actor may act is left to the decide step. An impersonation request (no `actor_token`) whose subject token carries `may_act` is refused, because there is no actor to compare it with. A `may_act` without `iss` names a subject of the subject token's own issuer, so for another issuer's actor `actors_from_may_act` does not apply.
- **An actor token that carries `act` is refused.** It names someone acting for the actor, and RFC 8693 does not say whose chain that joins.
- **Supported token types are `jwt`, `access_token` and `id_token`**, all verified as JWTs. ID-JAG waits for phase 2.

- **Policy is a list of allow rules.** The first rule that allows the client, subject, actor, every target and the scope decides. Grants are never put together from several rules, and an empty list in a rule matches nothing.
- **A limit we cannot carry is a refusal.** A token with `cnf` (RFC 7800) is refused, because the issued token would work without the key, and so is a subject token with `authorization_details` (RFC 9396).
- **A target is required.** Without `audience` or `resource` we would have to guess who the token is for.
- **Scope is capped twice**, by the rule and by the subject token's `scope` claim (RFC 8693 §4.2), or `scp` from issuers that send that instead. A resource server can read a token without `scope` as unrestricted, so one is only issued when neither the rule nor the subject token has any.
- **One `sub`, one origin.** Issued tokens carry our `iss`, so subjects of two issuers could collide. The configuration is refused unless each such issuer has a `subject_prefix` and none is the start of another.
- **An issued token lives no longer than the tokens it came from.**
- **Clients always authenticate**, with `client_secret_basic` or `private_key_jwt`. Only the SHA-256 of a secret is configured. That is enough for a random secret and not for a password.
- **Keys are fetched in the background**, every 5 minutes, never because of a request, so a token cannot make the server fetch anything. The server does not start until every `jwks_uri` has answered. If one cannot be reached later, its last keys are used for an hour, then its tokens are refused. An answer without a usable key drops them at once.
- **Plain HTTP stays on loopback** unless the configuration says a proxy terminates TLS (RFC 6749 §3.2).

## Open work

- `Parse` allocates 21 times per request (`go test ./internal/exchange -bench . -benchmem`, measured 2026-12-05 on the first commit).
- `Verify` allocates 120 times per ES256 token (`go test ./internal/jwt -bench . -benchmem`, measured 2026-12-18), almost all of it decoding the header and claims into maps. A decoder that reads only the claims we check would remove most of it.
- A whole request allocates 297 times (`go test ./internal/server -run '^$' -bench .`, measured 2026-12-26, including the test's own request and recorder). `net/http`, the claim maps and the log line make up most of it; the target of 0 was not reached and only the parser and verifier above are worth pursuing.
- Ask an AuthZEN 1.0 PDP instead of the local rules.
- The ID-JAG grant in [dyokto/omega](https://github.com/dyokto/omega) is the starting point for phase 2; it assumes SPIFFE clients in its own trust domain, which trueque does not.
