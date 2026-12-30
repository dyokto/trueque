<img src="https://raw.githubusercontent.com/dyokto/.github/main/assets/projects/trueque.png" alt="" width="150" align="right">

# trueque

trueque is an OAuth 2.0 Token Exchange server ([RFC 8693](https://www.rfc-editor.org/rfc/rfc8693)) in one Go binary, with no database. It takes a token from an issuer you trust, decides whether the caller may exchange it, and issues a token for the next hop with a narrower audience and the delegation chain in `act`. It runs in front of an identity provider you already have.

> [!IMPORTANT]
> trueque is alpha. The configuration format can change.

## Scope

Phase 1 is implemented except the AuthZEN PDP. Phases 2 and 3 are not started.

| Phase | Scope | Specs |
| --- | --- | --- |
| 1 | Impersonation and delegation. Subject and actor tokens as JWTs from configured issuers (OIDC ID tokens, access tokens, JWT-SVIDs, Kubernetes service account tokens). `may_act`, nested `act`, audience from `resource` / `audience`. Signed JWT out, metadata and JWKS published | RFC 8693, RFC 8707, RFC 7519, RFC 8414 |
| 2a | Identity chaining across trust domains: issue a JWT authorization grant for another domain's authorization server, and accept one from it with the JWT bearer grant. Not before 1.0, and only if a deployment needs it ([#15](https://github.com/dyokto/trueque/issues/15)) | [RFC 10092](https://www.rfc-editor.org/rfc/rfc10092), RFC 7523 |
| 2b | ID-JAG issuance, if a deployment needs it that its identity provider or Dex cannot cover | [draft-ietf-oauth-identity-assertion-authz-grant-06](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06) |
| 3 | Transaction Token issuance | [draft-ietf-oauth-transaction-tokens-11](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-transaction-tokens-11) |

Which exchanges are allowed is decided by the rules in the configuration file. Asking an [OpenID AuthZEN 1.0](https://openid.net/specs/authorization-api-1_0.html) PDP about what the rules allow is planned. Anything that cannot be parsed, verified or decided is refused.

## What it does not do

- It is not an identity provider. It does not log users in, store users, or run authorization code flows.
- It does not issue opaque tokens or keep a token database. Revocation is short lifetimes.
- It does not accept SAML tokens (`saml1`, `saml2`) or refresh tokens as subject tokens.

## Run it

Needs Go 1.26 or later. [examples/config.json](examples/config.json) lets the client `gateway` (secret `change-me`) exchange a Google ID token for a token addressed to `https://api.example.com`.

```sh
make build
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out examples/signing-key.pem
./trueque check -config examples/config.json
./trueque serve -config examples/config.json
```

```sh
curl -u gateway:change-me http://127.0.0.1:8080/token \
  --data-urlencode grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  --data-urlencode subject_token="$ID_TOKEN" \
  --data-urlencode subject_token_type=urn:ietf:params:oauth:token-type:id_token \
  --data-urlencode audience=https://api.example.com \
  --data-urlencode scope=read
```

The answer is a JWT access token (RFC 9068) signed with your key. Resource servers find the public key through `/.well-known/oauth-authorization-server` and `/jwks`. `GET /healthz` answers `ok` while at least one issuer has keys.

## Configuration

One JSON file lists the token issuers you trust, the clients, and the rules that say which exchanges are allowed. [docs/configuration.md](docs/configuration.md) has every member, and what Kubernetes and SPIRE issuers need.

## Build and test

```sh
make build   # CGO_ENABLED=0 go build
make test    # go test -race ./...
make fuzz    # every fuzz target for 30s each
make lint    # gofmt, go vet, golangci-lint
```

## Deviations from the specs

- A request without `audience` and `resource` is refused with `invalid_target`. RFC 8693 §2.1 makes both optional.
- `requested_token_type` other than `access_token` is refused, and so are `client_secret` in the body and a query string on the token endpoint.
- A client assertion (RFC 7523 §3) must have this server's `issuer` as its only `aud`, not the token endpoint URL, and expire within 5 minutes. A used `jti` is not remembered.
- A subject or actor token with `cnf` and a subject token with `authorization_details` are refused: the issued token could not keep the limit.
- A subject token's `may_act` is checked but not copied to the issued token.
- A JWK Set member that is malformed or out of range (an RSA key under 2048 bits or with an even exponent, an EC point off its curve, a key whose `alg` does not fit its type) is skipped like a key of an unknown type. RFC 7517 §5 only says to ignore unknown key types. A set with private or symmetric key material, or a member of the wrong JSON type, is refused.

## Verify a release

Each release has archives for Linux and macOS (amd64, arm64), an SBOM per archive, and a checksum file signed with cosign.

```sh
tag=v0.1.0
gh release download "$tag" -R dyokto/trueque
cosign verify-blob \
  --bundle "trueque-${tag#v}-checksums.txt.sigstore.json" \
  --certificate-identity "https://github.com/dyokto/trueque/.github/workflows/release.yml@refs/tags/$tag" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "trueque-${tag#v}-checksums.txt"
shasum -a 256 -c "trueque-${tag#v}-checksums.txt"
gh attestation verify "trueque-${tag#v}-linux-amd64.tar.gz" -R dyokto/trueque
```

## Security

Report vulnerabilities through GitHub private vulnerability reporting, as described in [SECURITY.md](https://github.com/dyokto/.github/blob/main/SECURITY.md).

## License

[Apache-2.0](LICENSE)
