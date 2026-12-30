# Configuration

The configuration is one JSON file; [examples/config.json](../examples/config.json) is a working one, and `trueque check -config <file>` checks it without starting. A member it does not know, a repeated member or a rule that names an unknown client or issuer stops the start. Paths are relative to the file.

| Member | Meaning |
| --- | --- |
| `issuer` | This server's URL: `iss` of issued tokens, and the `aud` a client assertion must have. `https`, or `http` on a loopback address |
| `listen` | `host:port`. Off loopback it needs `tls_cert_file` and `tls_key_file`, or `behind_tls_proxy: true` |
| `signing_key_files` | PKCS #8 PEM keys, P-256 (ES256) or Ed25519 (EdDSA). The first signs, all are published. To rotate, add the new key second, then swap |
| `token_lifetime_seconds` | Default 300, at most 3600. A token never outlives the tokens it was made from |
| `issuers[]` | Issuers of subject and actor tokens: `issuer`, `audience`, `algorithms`, one of `jwks_uri` and `jwks_file`, and optionally `types`, `untyped_access_tokens` and `subject_prefix` |
| `clients[]` | `client_id` with `secret_sha256` (`client_secret_basic`; hash a random secret, not a password) or with `jwks_file` and `algorithms` (`private_key_jwt`) |
| `rules[]` | What is allowed, below |

An exchange is allowed when one rule allows all of it:

| Member | Matches |
| --- | --- |
| `clients` | The authenticated client |
| `subject_issuer`, `subjects` | `iss` and `sub` of the subject token. `["*"]` is any subject of that issuer |
| `impersonation` | A request without an actor token |
| `actors`, `actors_from_may_act` | `issuer` and `subject` of the actor token, or whoever the subject token's `may_act` names |
| `audiences` | Every `audience` and `resource` in the request, compared as strings. At least one is required |
| `scopes` | The most an issued token can have. A `scope` or `scp` claim in the subject token limits it further |

When rules accept subjects from more than one issuer, each of those issuers needs a `subject_prefix`. Issued tokens name trueque as `iss`, so without it a resource server could not tell two issuers' `alice` apart.

To let an issued token be exchanged again for the next hop, list this server's own `issuer` in `issuers` with an `audience` and no keys.

Two issuers need more than their URL:

- Kubernetes service account tokens: the API server does not serve its keys to anonymous clients by default. Save them with `kubectl get --raw /openid/v1/jwks` and use `jwks_file`. The file is read at start, so save it again and restart when the cluster's key changes.
- SPIRE JWT-SVIDs: set `jwt_issuer` on the SPIRE server, because a token without `iss` is refused. Use the keys from the SPIRE OIDC Discovery Provider (`/keys`). A SPIFFE bundle is refused: its keys have `use: jwt-svid`, not `sig`.
