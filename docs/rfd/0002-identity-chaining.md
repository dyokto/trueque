# RFD 0002: Identity chaining across trust domains (RFC 10092)

- State: draft
- Author: @kanywst
- Repository: dyokto/trueque
- Discussion: <https://github.com/dyokto/trueque/issues/15>

## Problem

trueque issues tokens for resource servers that trust it. A service in domain A that calls an API in domain B needs a token from domain B's authorization server, and trueque can neither issue the grant that server takes nor accept one. [RFC 10092](https://www.rfc-editor.org/rfc/rfc10092) defines both halves.

No deployment has asked for this in trueque. This RFD stays a `draft` until one does, and becomes `abandoned` if phase 2 is dropped. Nothing is built before 1.0.

## Decision

### Domain A: issue a grant (RFC 10092 §2.3)

- `requested_token_type=urn:ietf:params:oauth:token-type:jwt` asks for a grant. Leaving it out still means an access token.
- A new rule member, `authorization_servers`, lists the authorization servers a grant may be issued for. It is separate from `audiences`, so no existing rule starts to issue grants, and an access token is never issued for a value that is only in `authorization_servers`. A rule needs at least one of the two members.
- The request names exactly one authorization server, in `resource` or `audience`, and it becomes the only `aud`. §2.3.3 allows several and recommends one.
- The grant has the claims of an issued access token (`iss`, `sub`, `aud`, `exp`, `iat`, `jti`, `client_id`, `scope`, `act`), `typ: JWT` instead of `at+jwt`, and lives at most 60 seconds.
- The response has `issued_token_type` `urn:ietf:params:oauth:token-type:jwt` and `token_type` `N_A`, as in the example in §2.3.4.
- When a rule has `authorization_servers`, the metadata document lists the `jwt` type in `identity_chaining_requested_token_types_supported` (§3).

### Domain B: accept a grant (RFC 10092 §2.4, RFC 7523 §2.1)

- `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` with one `assertion`, at least one `resource`, and optionally `scope`. The bounds of the token exchange parser apply.
- A new issuer member, `authorization_grants: true`, says that an issuer's tokens may be used as grants. Without it they are refused. This server's own issuer cannot have it.
- The grant's only `aud` is this server's `issuer`, whatever `audience` the issuer entry has. A grant typed `at+jwt`, or one that expires more than 5 minutes from now, is refused.
- `rules` decide as they do for an exchange without an actor token. `subject_prefix`, `act`, `may_act`, `cnf` and `authorization_details` are handled as they are there.
- A grant that is not valid is `invalid_grant` (RFC 7523 §3.1), not the `invalid_request` of token exchange.
- The access token gets the configured lifetime, not what is left of the grant's. The `exp` of a grant limits when it can be redeemed, and a 60-second access token would need a new grant for almost every call. No refresh token is issued (§5.4).

### Deviations

- The client always authenticates to domain B. RFC 7523 §3.1 leaves that to the server.
- RFC 7523 §3 and RFC 10092 §2.4.2 also accept the token endpoint URL as `aud`. trueque takes the issuer identifier only, as it does for client assertions.
- A used `jti` is not remembered.

## Alternatives

- Do nothing. This is the outcome if no deployment turns up. Keycloak supports the main flow of RFC 10092 already ([keycloak/keycloak#56422](https://github.com/keycloak/keycloak/issues/56422)).
- ID-JAG first. Its issuer is the identity provider the resource authorization server already trusts for single sign-on (draft-ietf-oauth-identity-assertion-authz-grant-06 §3), which trueque is not.
- Return a grant whenever the target is an authorization server, without `requested_token_type`, as the example in §2.3.4 does. The type of token would then depend on the configuration and not on the request.
- Put authorization servers in `audiences`. An access token for a resource server and a grant for an authorization server would be allowed by the same line.
- Remember `jti`. It needs state shared between replicas, and trueque has no database.

## Security

- **An access token used as a grant.** `authorization_grants` is off by default, `aud` has to be this server alone, and `at+jwt` is refused.
- **A stolen grant.** It works until it expires, but only for a client that can authenticate to domain B and that a rule allows. The grant's `client_id` is a name in domain A and is not compared with that client, so another allowed client could redeem it.
- **A compromised domain A.** It can name any subject the rules accept from it. `subject_prefix` keeps those subjects apart from other issuers', and a rule with `subjects: ["*"]` trusts all of domain A.
- **Access that outlives the grant.** Domain B does not learn that a session in domain A ended. The access token works until it expires, 300 seconds by default and 3600 at most.

The `assertion` parameter gets a fuzz target, and each refusal above gets a test.

## Compatibility

Both configuration members are optional and off by default. `requested_token_type` `jwt` and the JWT bearer grant are refused today, so no working request changes.
