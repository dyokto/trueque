// Package policy decides which token exchanges are allowed. It is the
// decide step of docs/design.md: an exchange no rule allows is refused.
package policy

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/dyokto/trueque/internal/exchange"
)

// RulesMax bounds the policy.
const RulesMax = 1024

// Any, alone in Rule.Subjects, matches every subject of the rule's issuer.
const Any = "*"

// Actor names an actor by the "iss" and "sub" of its token.
type Actor struct {
	Issuer  string `json:"issuer"`
	Subject string `json:"subject"`
}

// Rule allows exchanges. Every field but Scopes narrows what it matches,
// and an empty one matches nothing rather than everything.
type Rule struct {
	// Clients are the client_ids that may use the rule.
	Clients []string `json:"clients"`
	// SubjectIssuer is the "iss" of the subject token.
	SubjectIssuer string `json:"subject_issuer"`
	// Subjects are "sub" values, or Any alone.
	Subjects []string `json:"subjects"`
	// Impersonation allows a request without an actor token.
	Impersonation bool `json:"impersonation"`
	// Actors may act for the subject.
	Actors []Actor `json:"actors"`
	// ActorsFromMayAct also allows the actor the subject token's may_act
	// claim names (RFC 8693 §4.4).
	ActorsFromMayAct bool `json:"actors_from_may_act"`
	// Audiences are the resource and audience values a token may be issued for.
	Audiences []string `json:"audiences"`
	// Scopes caps the scope of the issued token.
	Scopes []string `json:"scopes"`
}

// Policy is a checked list of rules.
type Policy struct {
	rules []Rule
}

// New checks the rules. A rule that could never match is an error, since
// it is more likely a mistake than a wish.
func New(rules []Rule) (*Policy, error) {
	if len(rules) == 0 {
		return nil, errors.New("no rule, so every exchange would be refused")
	}
	if len(rules) > RulesMax {
		return nil, fmt.Errorf("more than %d rules", RulesMax)
	}
	for index := range rules {
		if err := checkRule(&rules[index]); err != nil {
			return nil, fmt.Errorf("rules[%d]: %w", index, err)
		}
	}
	return &Policy{rules: slices.Clone(rules)}, nil
}

func checkRule(rule *Rule) error {
	for name, list := range map[string][]string{"clients": rule.Clients,
		"subjects": rule.Subjects, "audiences": rule.Audiences} {
		if len(list) == 0 {
			return fmt.Errorf("%s is empty", name)
		}
		if slices.Contains(list, "") {
			return fmt.Errorf("%s has an empty value", name)
		}
		// Only subjects has a wildcard. Reading "*" as a literal elsewhere
		// would leave a rule that looks wider than it is.
		if slices.Contains(list, Any) && (name != "subjects" || len(list) != 1) {
			return fmt.Errorf("%q is only allowed alone in subjects", Any)
		}
	}
	if rule.SubjectIssuer == "" {
		return errors.New("subject_issuer is empty")
	}
	if !rule.Impersonation && len(rule.Actors) == 0 && !rule.ActorsFromMayAct {
		return errors.New("allows neither impersonation nor any actor")
	}
	for index, actor := range rule.Actors {
		if actor.Issuer == "" || actor.Subject == "" {
			return fmt.Errorf("actors[%d] needs issuer and subject", index)
		}
		if actor.Subject == Any {
			return fmt.Errorf("actors[%d]: %q is not a wildcard here", index, Any)
		}
	}
	for _, scope := range rule.Scopes {
		if scope == "" || strings.ContainsFunc(scope, notScopeCharacter) {
			return fmt.Errorf("scope %q is not an RFC 6749 §3.3 scope-token", scope)
		}
	}
	return nil
}

func notScopeCharacter(character rune) bool {
	return character < 0x21 || character == '"' || character == '\\' || character > 0x7e
}

// Rules are the checked rules, for checks against the rest of the configuration.
func (p *Policy) Rules() []Rule { return p.rules }

// Input is one exchange to decide. Every token in it has been verified.
type Input struct {
	ClientID   string
	Tokens     *exchange.Tokens
	Delegation *exchange.Delegation
	// Targets are the request's resource and audience values.
	Targets []string
	// Scope is the request's scope parameter, empty when omitted.
	Scope string
}

// Grant is what the issued token may carry.
type Grant struct {
	Audience []string
	Scopes   []string
}

// Decide returns the grant of the first rule that allows all of the
// request. One rule has to allow every target and scope: grants are never
// put together from several rules. Every refusal is an *exchange.Error.
func (p *Policy) Decide(input Input) (*Grant, error) {
	if input.Tokens == nil || input.Tokens.Subject == nil || input.Delegation == nil {
		return nil, refuse(exchange.CodeInvalidRequest, "internal: nothing to decide")
	}
	// RFC 8693 §2.1 makes resource and audience optional. A token whose
	// audience we would have to guess is not issued.
	if len(input.Targets) == 0 {
		return nil, refuse(exchange.CodeInvalidTarget, "audience or resource is required")
	}
	subjectScopes, limited, err := subjectScopes(input.Tokens)
	if err != nil {
		return nil, err
	}
	// The furthest a rule got decides the error, so a client learns that
	// its scope is wrong only when everything else was allowed.
	refusal := refuse(exchange.CodeInvalidRequest, "policy does not allow this client, subject and actor")
	for index := range p.rules {
		rule := &p.rules[index]
		if !rule.matchesParties(&input) {
			continue
		}
		if !containsAll(rule.Audiences, input.Targets) {
			if refusal.Code == exchange.CodeInvalidRequest {
				refusal = refuse(exchange.CodeInvalidTarget, "policy does not allow the requested audience or resource")
			}
			continue
		}
		scopes, ok := rule.grantScopes(input.Scope, subjectScopes, limited)
		if !ok {
			refusal = refuse(exchange.CodeInvalidScope, "scope is missing or more than the policy and the subject_token allow")
			continue
		}
		return &Grant{Audience: unique(input.Targets), Scopes: scopes}, nil
	}
	return nil, refusal
}

func (rule *Rule) matchesParties(input *Input) bool {
	subject, actor := input.Tokens.Subject, input.Tokens.Actor
	if !slices.Contains(rule.Clients, input.ClientID) || rule.SubjectIssuer != subject.Issuer {
		return false
	}
	if rule.Subjects[0] != Any && !slices.Contains(rule.Subjects, subject.Subject) {
		return false
	}
	if actor == nil {
		return rule.Impersonation
	}
	if rule.ActorsFromMayAct && input.Delegation.MayAct {
		return true
	}
	return slices.Contains(rule.Actors, Actor{Issuer: actor.Issuer, Subject: actor.Subject})
}

// grantScopes picks the scope of the issued token. It never exceeds the
// rule, nor the subject token when that has a scope claim. With no scope
// requested, what both allow is granted (RFC 6749 §3.3 lets the server
// pick a default) and the response says what that was.
func (rule *Rule) grantScopes(requested string, subject []string, limited bool) ([]string, bool) {
	if requested = strings.TrimSpace(requested); requested != "" {
		scopes := unique(strings.Fields(requested))
		if !containsAll(rule.Scopes, scopes) || (limited && !containsAll(subject, scopes)) {
			return nil, false
		}
		return scopes, true
	}
	if !limited {
		// A token without a scope claim can read as unrestricted, so a
		// rule that caps the scope wants to be asked for one.
		return nil, len(rule.Scopes) == 0
	}
	var scopes []string
	for _, scope := range unique(subject) {
		if slices.Contains(rule.Scopes, scope) {
			scopes = append(scopes, scope)
		}
	}
	// For the same reason a limited subject token must not turn into one
	// without a scope.
	return scopes, len(scopes) > 0
}

// subjectScopes reads how far the subject token reaches: "scope" (RFC 8693
// §4.2), or "scp", which some issuers send instead as a string or a list.
// limited is false when there is neither. A token with both, or with
// authorization_details (RFC 9396 §9.1), is refused: it has a limit that
// would otherwise be lost.
func subjectScopes(tokens *exchange.Tokens) (scopes []string, limited bool, err error) {
	set := tokens.Subject.Set
	if _, ok := set["authorization_details"]; ok {
		return nil, false, refuse(exchange.CodeInvalidRequest, "subject_token carries authorization_details, which this server cannot narrow")
	}
	scope, hasScope := set["scope"]
	scp, hasScp := set["scp"]
	switch {
	case hasScope && hasScp:
		return nil, false, refuse(exchange.CodeInvalidRequest, "subject_token has both a scope and an scp claim")
	case !hasScope && !hasScp:
		return nil, false, nil
	case hasScope:
		text, ok := scope.(string)
		if !ok {
			return nil, false, refuse(exchange.CodeInvalidRequest, "subject_token scope claim is not a string")
		}
		return strings.Fields(text), true, nil
	}
	if text, ok := scp.(string); ok {
		return strings.Fields(text), true, nil
	}
	list, ok := scp.([]any)
	if !ok {
		return nil, false, refuse(exchange.CodeInvalidRequest, "subject_token scp claim is not a string or a list")
	}
	for _, member := range list {
		text, ok := member.(string)
		if !ok {
			return nil, false, refuse(exchange.CodeInvalidRequest, "subject_token scp claim has a member that is not a string")
		}
		scopes = append(scopes, text)
	}
	return scopes, true, nil
}

func containsAll(allowed, wanted []string) bool {
	for _, value := range wanted {
		if !slices.Contains(allowed, value) {
			return false
		}
	}
	return true
}

// unique drops repeats and keeps the order.
func unique(list []string) []string {
	out := make([]string, 0, len(list))
	for _, value := range list {
		if !slices.Contains(out, value) {
			out = append(out, value)
		}
	}
	return out
}

func refuse(code, description string) *exchange.Error {
	return &exchange.Error{Code: code, Description: description}
}
