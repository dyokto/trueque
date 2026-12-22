<img src="https://raw.githubusercontent.com/dyokto/.github/main/assets/projects/trueque.png" width="96" alt="">

# trueque

An OAuth 2.0 Token Exchange server ([RFC 8693](https://www.rfc-editor.org/rfc/rfc8693)) in one Go binary. It takes a token from an issuer you trust, decides whether the caller may exchange it, and issues a token for the next hop with the audience narrowed and the delegation chain recorded in `act`. Apache-2.0.

> **Status: pre-alpha.** Only the request parser, token verification and the `act` claim exist. The server does not start yet. Do not deploy it.

## Why

Services and AI agents that call other services need a token for the next hop, not the one they were given. RFC 8693 is the standard way to get it, but there is no general-purpose open-source token exchange server in Go or Rust to run in front of an existing identity provider:

- Ory Hydra ships token exchange only in its commercial editions; [ory/hydra#1218](https://github.com/ory/hydra/issues/1218) has been open since 2018.
- Delegation in Keycloak and Zitadel is still an open request ([keycloak/keycloak#12076](https://github.com/keycloak/keycloak/issues/12076), [zitadel/zitadel#7900](https://github.com/zitadel/zitadel/issues/7900)).
- agentgateway's open-source build is a token exchange client and expects a standards-compliant STS to exist ([docs](https://agentgateway.dev/docs/standalone/latest/documentation/configuration/security/backend-authn/token-exchange/)).
- The Go servers that do implement RFC 8693 delegation, [highflame-ai/zeroid](https://github.com/highflame-ai/zeroid) and [zalando-incubator/agentic-identity-broker](https://github.com/zalando-incubator/agentic-identity-broker), are agent identity platforms: agents and services are registered in their own PostgreSQL database before a token can be exchanged. trueque has no database.

## What it will do

| Phase | Scope | Specs |
| --- | --- | --- |
| 1 | Impersonation and delegation. Subject and actor tokens as JWTs from configured issuers (OIDC ID tokens, access tokens, JWT-SVIDs, Kubernetes service account tokens). `may_act`, nested `act`, audience from `resource` / `audience`. Signed JWT out, metadata and JWKS published | RFC 8693, RFC 8707, RFC 7519, RFC 8414 |
| 2 | JWT bearer grant, ID-JAG, identity chaining across trust domains | RFC 7523, [draft-ietf-oauth-identity-assertion-authz-grant-06](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06), [draft-ietf-oauth-identity-chaining-17](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-chaining-17) |
| 3 | Transaction Token issuance | [draft-ietf-oauth-transaction-tokens-11](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-transaction-tokens-11) |

Which exchanges are allowed is decided by a local policy file, or by asking an [OpenID AuthZEN 1.0](https://openid.net/specs/authorization-api-1_0.html) PDP. Anything that cannot be parsed, verified or decided is refused.

## What it does not do

- It is not an identity provider. It does not log users in, store users, or run authorization code flows.
- It does not issue opaque tokens or keep a token database. Revocation is short lifetimes.
- It does not accept SAML tokens (`saml1`, `saml2`) or refresh tokens as subject tokens.

## What exists today

- `internal/exchange`: parses a token exchange request body (RFC 8693 §2.1) with fixed bounds on size, parameter count and target count, refuses repeated parameters (RFC 6749 §3.2), and checks `resource` against RFC 8707 §2. It has table tests for each refusal and a fuzz target that runs in CI.
- `internal/jwt`: verifies a JWS-signed JWT against configured issuers (RFC 7519 §7.2, RFC 7515 §5.2). Each issuer pins `iss`, the expected `aud`, the allowed `alg` values and a JWK Set. `exp`, `sub` and `aud` are required, `nbf` is checked when present, an issuer can pin `typ`, an `access_token` must be typed `at+jwt` (RFC 9068 §4), and `none`, HMAC, `crit`, JWE and nested JWTs are refused. `exchange.VerifyTokens` runs it on `subject_token` and `actor_token` and refuses with `invalid_request` (RFC 8693 §2.2.2). Only Go's standard library is used. Fuzz targets cover the token and the JWK Set.
- `exchange.Delegate` builds the `act` claim for the issued token (RFC 8693 §4.1): the actor goes outermost and the subject token's own `act` nests under it, so earlier actors are kept; impersonation carries the subject token's `act` unchanged. A `may_act` claim in the subject token (RFC 8693 §4.4) must name the actor by `sub`, and by `iss` when it lists one. A chain over 8 actors, an actor token that carries `act`, a `may_act` member other than `sub` and `iss`, and `may_act` on an impersonation request are refused.

## Build and test

```sh
make build   # CGO_ENABLED=0 go build
make test    # go test -race ./...
make fuzz    # FuzzParse, FuzzVerify and FuzzParseJWKS for 30s each
make lint    # gofmt, go vet, golangci-lint
```

## Deviations from the specs

- A JWK Set member that is malformed or out of range (an RSA key under 2048 bits or with an even exponent, an EC point off its curve, a key whose `alg` does not fit its type) is skipped like a key of an unknown type. RFC 7517 §5 only says to ignore unknown key types. A set with private or symmetric key material, or a member of the wrong JSON type, is refused.

## Security

Report vulnerabilities through GitHub private vulnerability reporting, as described in [SECURITY.md](https://github.com/dyokto/.github/blob/main/SECURITY.md).

## License

[Apache-2.0](LICENSE)
