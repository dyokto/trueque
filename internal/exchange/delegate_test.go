package exchange

import (
	"strings"
	"testing"

	"github.com/dyokto/trueque/internal/jwt"
)

const (
	agentIssuer = "https://agents.example.com"
	userIssuer  = "https://login.example.com"
)

func claims(subject, issuer string, set map[string]any) *jwt.Claims {
	if set == nil {
		set = map[string]any{}
	}
	set["sub"] = subject
	set["iss"] = issuer
	return &jwt.Claims{Subject: subject, Issuer: issuer, Set: set}
}

// chain flattens an Act outside-in as "sub@iss" strings.
func chain(act *Act) []string {
	var names []string
	for current := act; current != nil; current = current.Act {
		names = append(names, current.Subject+"@"+current.Issuer)
	}
	return names
}

func nestedAct(count int) map[string]any {
	var act map[string]any
	for index := range count {
		next := map[string]any{"sub": "prior" + string(rune('a'+index))}
		if act != nil {
			next["act"] = act
		}
		act = next
	}
	return act
}

func TestDelegate(t *testing.T) {
	agent := claims("agent", agentIssuer, nil)
	cases := []struct {
		name   string
		tokens *Tokens
		want   []string
		mayAct bool
	}{
		{"impersonation", &Tokens{Subject: claims("alice", userIssuer, nil)}, nil, false},
		{"impersonation keeps prior actors", &Tokens{Subject: claims("alice", userIssuer,
			map[string]any{"act": map[string]any{"sub": "bot", "iss": agentIssuer}})},
			[]string{"bot@" + agentIssuer}, false},
		{"delegation", &Tokens{Subject: claims("alice", userIssuer, nil), Actor: agent},
			[]string{"agent@" + agentIssuer}, false},
		{"delegation nests prior actors", &Tokens{Subject: claims("alice", userIssuer,
			map[string]any{"act": map[string]any{"sub": "bot",
				"act": map[string]any{"sub": "first", "exp": 1}}}), Actor: agent},
			[]string{"agent@" + agentIssuer, "bot@" + userIssuer, "first@" + userIssuer}, false},
		{"same actor is not added twice", &Tokens{Subject: claims("alice", userIssuer,
			map[string]any{"act": map[string]any{"sub": "agent", "iss": agentIssuer}}),
			Actor: agent}, []string{"agent@" + agentIssuer}, false},
		{"same sub from another issuer is a new actor", &Tokens{Subject: claims("alice",
			userIssuer, map[string]any{"act": map[string]any{"sub": "agent"}}), Actor: agent},
			[]string{"agent@" + agentIssuer, "agent@" + userIssuer}, false},
		{"may_act without iss names the subject's issuer", &Tokens{Subject: claims("alice", userIssuer,
			map[string]any{"may_act": map[string]any{"sub": "agent"}}),
			Actor: claims("agent", userIssuer, nil)}, []string{"agent@" + userIssuer}, true},
		{"may_act without iss does not name another issuer's actor", &Tokens{Subject: claims("alice",
			userIssuer, map[string]any{"may_act": map[string]any{"sub": "agent"}}), Actor: agent},
			[]string{"agent@" + agentIssuer}, false},
		{"may_act names the actor and issuer", &Tokens{Subject: claims("alice", userIssuer,
			map[string]any{"may_act": map[string]any{"sub": "agent", "iss": agentIssuer}}),
			Actor: agent}, []string{"agent@" + agentIssuer}, true},
		{"longest chain", &Tokens{Subject: claims("alice", userIssuer,
			map[string]any{"act": nestedAct(ActorsMax - 1)}), Actor: agent}, nil, false},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			delegation, err := Delegate(test.tokens)
			if err != nil {
				t.Fatalf("Delegate: %v", err)
			}
			if delegation.MayAct != test.mayAct {
				t.Fatalf("MayAct = %v, want %v", delegation.MayAct, test.mayAct)
			}
			if test.name == "longest chain" {
				if got := len(chain(delegation.Act)); got != ActorsMax {
					t.Fatalf("chain has %d actors, want %d", got, ActorsMax)
				}
				return
			}
			got := chain(delegation.Act)
			if strings.Join(got, ",") != strings.Join(test.want, ",") {
				t.Fatalf("act chain = %v, want %v", got, test.want)
			}
		})
	}
}

// Every refusal is invalid_request (RFC 8693 §2.2.2).
func TestDelegateRefusals(t *testing.T) {
	agent := claims("agent", agentIssuer, nil)
	subject := func(set map[string]any) *jwt.Claims { return claims("alice", userIssuer, set) }
	cases := []struct {
		name   string
		tokens *Tokens
		want   string
	}{
		{"no tokens", nil, "internal"},
		{"no subject", &Tokens{Actor: agent}, "internal"},
		{"act not an object", &Tokens{Subject: subject(map[string]any{"act": "bot"})},
			"not an object"},
		{"act without sub", &Tokens{Subject: subject(map[string]any{
			"act": map[string]any{"iss": agentIssuer}})}, "no sub"},
		{"act with empty sub", &Tokens{Subject: subject(map[string]any{
			"act": map[string]any{"sub": ""}})}, "no sub"},
		{"act with numeric iss", &Tokens{Subject: subject(map[string]any{
			"act": map[string]any{"sub": "bot", "iss": 1}})}, "malformed iss"},
		{"nested act not an object", &Tokens{Subject: subject(map[string]any{
			"act": map[string]any{"sub": "bot", "act": []any{}}})}, "not an object"},
		{"act nested too deep", &Tokens{Subject: subject(map[string]any{
			"act": nestedAct(ActorsMax + 1)})}, "nested deeper"},
		{"chain too long", &Tokens{Subject: subject(map[string]any{
			"act": nestedAct(ActorsMax)}), Actor: agent}, "longer than"},
		{"actor carries act", &Tokens{Subject: subject(nil), Actor: claims("agent",
			agentIssuer, map[string]any{"act": map[string]any{"sub": "x"}})}, "actor_token"},
		{"may_act not an object", &Tokens{Subject: subject(map[string]any{
			"may_act": "agent"}), Actor: agent}, "not an object"},
		{"may_act without sub", &Tokens{Subject: subject(map[string]any{
			"may_act": map[string]any{"iss": agentIssuer}}), Actor: agent}, "no sub"},
		{"may_act names someone else", &Tokens{Subject: subject(map[string]any{
			"may_act": map[string]any{"sub": "other"}}), Actor: agent}, "does not name"},
		{"may_act names another issuer", &Tokens{Subject: subject(map[string]any{
			"may_act": map[string]any{"sub": "agent", "iss": userIssuer}}), Actor: agent},
			"does not name"},
		{"may_act with numeric iss", &Tokens{Subject: subject(map[string]any{
			"may_act": map[string]any{"sub": "agent", "iss": 1}}), Actor: agent},
			"malformed iss"},
		{"impersonation with may_act", &Tokens{Subject: subject(map[string]any{
			"may_act": map[string]any{"sub": "someone-else"}})}, "needs an actor_token"},
		{"impersonation with malformed may_act", &Tokens{Subject: subject(map[string]any{
			"may_act": "not-an-object"})}, "needs an actor_token"},
		{"may_act with an unchecked member", &Tokens{Subject: subject(map[string]any{
			"may_act": map[string]any{"sub": "agent", "client_id": "c"}}), Actor: agent},
			"does not check"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			delegation, err := Delegate(test.tokens)
			if delegation != nil {
				t.Fatalf("refused request returned a delegation: %+v", delegation)
			}
			refusal := AsError(err)
			if refusal == nil || refusal.Code != CodeInvalidRequest {
				t.Fatalf("want invalid_request, got %v", err)
			}
			if !strings.Contains(refusal.Description, test.want) {
				t.Fatalf("want %q in %q", test.want, refusal.Description)
			}
		})
	}
}

// From signed tokens through VerifyTokens to the act claim.
func TestDelegateVerifiedTokens(t *testing.T) {
	request, err := Parse(form("grant_type", GrantType,
		"subject_token", signedToken(t, "may_act", map[string]any{"sub": "agent"},
			"act", map[string]any{"sub": "bot"}),
		"subject_token_type", TokenTypeJWT,
		"actor_token", signedToken(t, "sub", "agent"), "actor_token_type", TokenTypeJWT))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	tokens, err := VerifyTokens(request, verifyVerifier(t), verifyNow)
	if err != nil {
		t.Fatalf("VerifyTokens: %v", err)
	}
	delegation, err := Delegate(tokens)
	if err != nil {
		t.Fatalf("Delegate: %v", err)
	}
	got := strings.Join(chain(delegation.Act), ",")
	if want := "agent@" + verifyIssuer + ",bot@https://issuer.example.com"; got != want || !delegation.MayAct {
		t.Fatalf("act chain = %s mayAct = %v, want %s and true", got, delegation.MayAct, want)
	}
}
