package exchange

import (
	"github.com/dyokto/trueque/internal/jwt"
)

// ActorsMax bounds the delegation chain an issued token can carry: the
// current actor plus the prior actors nested under it (RFC 8693 §4.1). A
// longer chain is refused, never cut.
const ActorsMax = 8

// Act is an "act" claim (RFC 8693 §4.1). The outermost Act is the current
// actor; Act.Act is the actor before it, and the first actor is nested
// deepest. Only "sub", "iss" and a nested "act" are carried. RFC 8693 §4.1
// says non-identity claims such as "exp" are not meaningful inside "act".
type Act struct {
	Subject string `json:"sub"`
	// Issuer is empty when the act claim did not name one.
	Issuer string `json:"iss,omitempty"`
	Act    *Act   `json:"act,omitempty"`
}

// Delegation is the "act" claim the issued token will carry.
type Delegation struct {
	// Act is nil for an impersonation request whose subject token has no
	// act claim: the issued token names no actor.
	Act *Act
	// MayAct reports that the subject token's "may_act" claim (RFC 8693
	// §4.4) names the actor. A delegation request without it still needs
	// the decide step to allow the actor.
	MayAct bool
}

// Delegate builds the "act" claim for the issued token from the verified
// tokens. For delegation the actor token's subject becomes the outermost
// act and the subject token's own act, if any, nests under it, so earlier
// actors are kept (RFC 8693 §4.1). For impersonation the subject token's
// act is carried unchanged, so exchanging a delegated token never drops
// the actors it already names. Every refusal is invalid_request, which
// RFC 8693 §2.2.2 uses for a token that is not acceptable.
func Delegate(tokens *Tokens) (*Delegation, error) {
	if tokens == nil || tokens.Subject == nil {
		return nil, invalidRequest("internal: nothing to delegate")
	}
	prior, err := priorAct(tokens.Subject)
	if err != nil {
		return nil, err
	}
	if tokens.Actor == nil {
		// may_act names who may act for the subject (RFC 8693 §4.4). With
		// no actor_token there is nothing to compare it with, and the
		// client is not checked against it, so the request is refused
		// rather than the claim dropped.
		if _, ok := tokens.Subject.Set["may_act"]; ok {
			return nil, invalidRequest("subject_token may_act claim needs an actor_token")
		}
		return &Delegation{Act: prior}, nil
	}
	// An actor token that itself carries act names someone acting for the
	// actor, not the actor. RFC 8693 does not say whose chain it joins, so
	// it is refused rather than guessed.
	if _, ok := tokens.Actor.Set["act"]; ok {
		return nil, invalidRequest("actor_token carries an act claim")
	}
	mayAct, err := checkMayAct(tokens.Subject, tokens.Actor)
	if err != nil {
		return nil, err
	}
	act := &Act{Subject: tokens.Actor.Subject, Issuer: tokens.Actor.Issuer, Act: prior}
	// An actor exchanging a token it already acts on, to narrow its
	// audience say, does not join the chain twice.
	if prior != nil && prior.Subject == act.Subject && prior.Issuer == act.Issuer {
		act = prior
	}
	if act.depth() > ActorsMax {
		return nil, invalidRequest("delegation chain is longer than %d actors", ActorsMax)
	}
	return &Delegation{Act: act, MayAct: mayAct}, nil
}

func (a *Act) depth() int {
	depth := 0
	for current := a; current != nil; current = current.Act {
		depth++
	}
	return depth
}

// priorAct reads the subject token's act claim. It is absent unless the
// subject token was itself issued for a delegation.
func priorAct(subject *jwt.Claims) (*Act, error) {
	value, ok := subject.Set["act"]
	if !ok {
		return nil, nil
	}
	act, err := parseAct(value, 1)
	if err != nil {
		return nil, err
	}
	// An actor without "iss" is a name of the subject token's issuer. In
	// the issued token it would read as one of ours, so it is spelled out.
	for current := act; current != nil; current = current.Act {
		if current.Issuer == "" {
			current.Issuer = subject.Issuer
		}
	}
	return act, nil
}

func parseAct(value any, depth int) (*Act, error) {
	// A prior chain of ActorsMax can still be carried when its outermost
	// actor is the current one; Delegate refuses anything longer after
	// adding the actor.
	if depth > ActorsMax {
		return nil, invalidRequest("subject_token act claim is nested deeper than %d", ActorsMax)
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, invalidRequest("subject_token act claim is not an object")
	}
	subject, ok := object["sub"].(string)
	if !ok || subject == "" {
		return nil, invalidRequest("subject_token act claim has no sub")
	}
	act := &Act{Subject: subject}
	if issuer, ok := object["iss"]; ok {
		act.Issuer, ok = issuer.(string)
		if !ok || act.Issuer == "" {
			return nil, invalidRequest("subject_token act claim has a malformed iss")
		}
	}
	if nested, ok := object["act"]; ok {
		var err error
		act.Act, err = parseAct(nested, depth+1)
		if err != nil {
			return nil, err
		}
	}
	return act, nil
}

// checkMayAct compares the subject token's may_act claim (RFC 8693 §4.4)
// with the actor token. It reports false when there is no may_act. When
// there is one, "sub" is required and "iss" is compared when present; any
// other member is a condition this server cannot check, so the request is
// refused rather than the condition ignored. A "sub" without "iss" is a
// name of the subject token's issuer: a match from another issuer is not
// refused, but it does not count as named, so a rule has to list the actor.
func checkMayAct(subject, actor *jwt.Claims) (bool, error) {
	value, ok := subject.Set["may_act"]
	if !ok {
		return false, nil
	}
	object, ok := value.(map[string]any)
	if !ok {
		return false, invalidRequest("subject_token may_act claim is not an object")
	}
	for name := range object {
		if name != "sub" && name != "iss" {
			return false, invalidRequest("subject_token may_act claim has a member this server does not check")
		}
	}
	allowed, ok := object["sub"].(string)
	if !ok || allowed == "" {
		return false, invalidRequest("subject_token may_act claim has no sub")
	}
	if allowed != actor.Subject {
		return false, invalidRequest("subject_token may_act claim does not name the actor")
	}
	if issuer, ok := object["iss"]; ok {
		allowedIssuer, ok := issuer.(string)
		if !ok || allowedIssuer == "" {
			return false, invalidRequest("subject_token may_act claim has a malformed iss")
		}
		if allowedIssuer != actor.Issuer {
			return false, invalidRequest("subject_token may_act claim does not name the actor")
		}
	}
	if _, ok := object["iss"]; !ok {
		return actor.Issuer == subject.Issuer, nil
	}
	return true, nil
}
