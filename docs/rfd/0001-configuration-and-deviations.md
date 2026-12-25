# RFD 0001: Configuration format and deviations from RFC 8693

- State: discussion
- Author: @kanywst
- Repository: dyokto/trueque
- Discussion: <https://github.com/dyokto/trueque/pull/13>

## Problem

v0.1.0 shipped a configuration format and refuses some requests RFC 8693 allows. Both were recorded in [docs/design.md](../design.md) and the README, not in an RFD, which the organization asks for before an API shape or a departure from a spec. They have to be settled before 1.0 freezes them.

## Decision

Keep what v0.1.0 does, as 1.0:

- One JSON file. Unknown, repeated or upper-case member names, and rules that name an unknown client or issuer, stop the start. The members are the ones in the README.
- Rules only allow. The first rule that allows the client, subject, actor, every target and the scope decides, and nothing is combined across rules.
- `audience` or `resource` is required. RFC 8693 §2.1 makes both optional.
- Only `access_token` is issued (RFC 8693 §2.1 `requested_token_type`), as an RFC 9068 JWT.
- A client assertion has this server's `issuer` as its only `aud` and expires within 5 minutes. RFC 7523 §3 also allows the token endpoint URL, and lets a server remember `jti`.
- Tokens with `cnf` (RFC 7800), and subject tokens with `authorization_details` (RFC 9396), are refused.
- `may_act` is checked and not copied to the issued token.
- When rules accept subjects from several issuers, each has a `subject_prefix`, and none is the start of another.

Open questions:

- Should an AuthZEN PDP replace `rules` or run after them? If it is added after 1.0, the format needs room for it.
- Is refusing `cnf` right, or should 1.0 check DPoP (RFC 9449) and bind the issued token?

## Alternatives

- YAML. It needs a dependency, and its implicit types are a bad fit for a policy file.
- Rego or Cedar for the rules. More than an allow list needs, and AuthZEN covers whoever already runs a policy engine.
- Remembering `jti`. It needs state shared between replicas, and trueque has no database.
- A claim that names the original issuer instead of `subject_prefix`. Resource servers would have to know to read it, and one that does not would confuse two subjects without noticing.

## Security

The deviations refuse more than the RFCs do. What stays open: a stolen client assertion works until it expires, at most 5 minutes later, and a rule without `scopes` can issue a token without a `scope` claim, which a resource server can read as unrestricted.

## Compatibility

Nothing changes for a v0.1.0 configuration.
