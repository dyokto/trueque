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

## Open work

- `Parse` allocates 21 times per request (`go test ./internal/exchange -bench . -benchmem`, measured 2026-12-05 on the first commit). The decision path must reach 0 allocs/op or say why not before phase 1 ends.
- The token exchange code in [dyokto/omega](https://github.com/dyokto/omega) (nested `act`, ID-JAG grant) is the starting point for phase 1 and 2; omega's version assumes SPIFFE clients in its own trust domain, which trueque does not.
