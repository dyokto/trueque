package exchange

import (
	"errors"
	"time"

	"github.com/dyokto/trueque/internal/jwt"
)

// Tokens are the verified subject and actor tokens of a request.
type Tokens struct {
	Subject *jwt.Claims
	// Actor is nil unless the request is delegation (RFC 8693 §1.1).
	Actor *jwt.Claims
}

// VerifyTokens is the verify step of the request path in docs/design.md.
// It verifies subject_token, and actor_token when present, against the
// configured issuers. Every refusal is an *Error with invalid_request, as
// RFC 8693 §2.2.2 requires for a token that is invalid for any reason.
func VerifyTokens(request *Request, verifier *jwt.Verifier, now time.Time) (*Tokens, error) {
	if request == nil || verifier == nil {
		return nil, invalidRequest("internal: nothing to verify")
	}
	subject, err := verifyToken("subject_token", request.SubjectToken,
		request.SubjectTokenType, verifier, now)
	if err != nil {
		return nil, err
	}
	tokens := &Tokens{Subject: subject}
	if request.Delegation() {
		tokens.Actor, err = verifyToken("actor_token", request.ActorToken,
			request.ActorTokenType, verifier, now)
		if err != nil {
			return nil, err
		}
	}
	// Assert both halves: a delegation request has a verified actor, an
	// impersonation request has none.
	if request.Delegation() && tokens.Actor == nil {
		return nil, invalidRequest("internal: delegation without a verified actor")
	}
	if !request.Delegation() && tokens.Actor != nil {
		return nil, invalidRequest("internal: impersonation with an actor")
	}
	return tokens, nil
}

func verifyToken(name, token, tokenType string, verifier *jwt.Verifier,
	now time.Time) (*jwt.Claims, error) {
	if !jwtTokenType(tokenType) {
		return nil, invalidRequest("%s_type is not a JWT type this server accepts", name)
	}
	verify := verifier.Verify
	if tokenType == TokenTypeAccessToken {
		verify = verifier.VerifyAccessToken
	}
	claims, err := verify(token, now)
	if err != nil {
		// The description is fixed text per reason. Nothing from the token
		// is echoed, since error_description is limited to a small ASCII
		// set (RFC 6749 §5.2) and the token is the caller's credential.
		return nil, invalidRequest("%s %s", name, verifyTokenReason(err))
	}
	// RFC 7800 §3.1: the presenter has to prove it holds a key. This server
	// does not ask for the proof, so the token must not turn into one that
	// works without it.
	if _, ok := claims.Set["cnf"]; ok {
		return nil, invalidRequest("%s is bound to a key, which this server does not check", name)
	}
	return claims, nil
}

// jwtTokenType lists the RFC 8693 §3 token types verified as JWTs. An
// access token is accepted only in JWT form. ID-JAG is phase 2; SAML and
// refresh tokens are not accepted at all.
func jwtTokenType(tokenType string) bool {
	switch tokenType {
	case TokenTypeJWT, TokenTypeAccessToken, TokenTypeIDToken:
		return true
	}
	return false
}

func verifyTokenReason(err error) string {
	switch {
	case errors.Is(err, jwt.ErrIssuer):
		return "is from an issuer that is not configured"
	case errors.Is(err, jwt.ErrAlgorithm):
		return "is signed with an algorithm its issuer is not allowed"
	case errors.Is(err, jwt.ErrSignature):
		return "signature does not verify"
	case errors.Is(err, jwt.ErrExpired):
		return "has expired"
	case errors.Is(err, jwt.ErrNotYetValid):
		return "is not valid yet"
	case errors.Is(err, jwt.ErrAudience):
		return "is not addressed to this server"
	case errors.Is(err, jwt.ErrType):
		return "has a typ header this server does not accept for it"
	case errors.Is(err, jwt.ErrClaimMalformed):
		return "has a missing or malformed claim"
	}
	return "is not a well-formed signed JWT"
}
