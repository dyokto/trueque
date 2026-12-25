package policy

import (
	"slices"
	"testing"

	"github.com/dyokto/trueque/internal/exchange"
	"github.com/dyokto/trueque/internal/jwt"
)

const (
	idp  = "https://idp.example.com"
	mesh = "https://mesh.example.com"
)

func testRules() []Rule {
	return []Rule{
		{Clients: []string{"gateway"}, SubjectIssuer: idp, Subjects: []string{Any},
			Actors:    []Actor{{Issuer: mesh, Subject: "agent"}},
			Audiences: []string{"https://api.example.com", "https://files.example.com"},
			Scopes:    []string{"read", "write"}},
		{Clients: []string{"batch"}, SubjectIssuer: idp, Subjects: []string{"alice"},
			Impersonation: true, Audiences: []string{"https://api.example.com"}},
		{Clients: []string{"gateway"}, SubjectIssuer: idp, Subjects: []string{Any},
			ActorsFromMayAct: true, Audiences: []string{"https://mail.example.com"}},
	}
}

type testInput struct {
	client, issuer, subject, actor string
	scopeClaim, scp, details       any
	mayAct                         bool
	targets                        []string
	scope                          string
}

func (in testInput) input() Input {
	set := map[string]any{}
	if in.scopeClaim != nil {
		set["scope"] = in.scopeClaim
	}
	if in.scp != nil {
		set["scp"] = in.scp
	}
	if in.details != nil {
		set["authorization_details"] = in.details
	}
	tokens := &exchange.Tokens{Subject: &jwt.Claims{Issuer: in.issuer, Subject: in.subject, Set: set}}
	if in.actor != "" {
		tokens.Actor = &jwt.Claims{Issuer: mesh, Subject: in.actor}
	}
	return Input{ClientID: in.client, Tokens: tokens, Targets: in.targets, Scope: in.scope,
		Delegation: &exchange.Delegation{MayAct: in.mayAct}}
}

func TestDecide(t *testing.T) {
	api, files, mail := "https://api.example.com", "https://files.example.com", "https://mail.example.com"
	delegated := testInput{client: "gateway", issuer: idp, subject: "alice", actor: "agent",
		scopeClaim: "openid read write", targets: []string{api}, scope: "read"}
	change := func(edit func(*testInput)) testInput {
		out := delegated
		edit(&out)
		return out
	}
	cases := []struct {
		name     string
		in       testInput
		code     string
		audience []string
		scopes   []string
	}{
		{"delegation", delegated, "", []string{api}, []string{"read"}},
		{"two targets of one rule", change(func(in *testInput) { in.targets = []string{api, files, api} }),
			"", []string{api, files}, []string{"read"}},
		{"no scope takes what both allow", change(func(in *testInput) { in.scope = "" }),
			"", []string{api}, []string{"read", "write"}},
		{"scope of a token without a scope claim", change(func(in *testInput) { in.scopeClaim = nil }),
			"", []string{api}, []string{"read"}},
		{"impersonation", testInput{client: "batch", issuer: idp, subject: "alice", targets: []string{api}},
			"", []string{api}, nil},
		{"actor named by may_act", testInput{client: "gateway", issuer: idp, subject: "alice",
			actor: "other", mayAct: true, targets: []string{mail}}, "", []string{mail}, nil},

		{"unknown client", change(func(in *testInput) { in.client = "x" }), exchange.CodeInvalidRequest, nil, nil},
		{"other subject issuer", change(func(in *testInput) { in.issuer = mesh }), exchange.CodeInvalidRequest, nil, nil},
		{"unknown actor", change(func(in *testInput) { in.actor = "x" }), exchange.CodeInvalidRequest, nil, nil},
		{"no actor where one is needed", change(func(in *testInput) { in.actor = "" }), exchange.CodeInvalidRequest, nil, nil},
		{"may_act does not open a rule without it", change(func(in *testInput) { in.actor, in.mayAct = "x", true }),
			exchange.CodeInvalidTarget, nil, nil},
		{"actor without may_act", testInput{client: "gateway", issuer: idp, subject: "alice",
			actor: "other", targets: []string{mail}}, exchange.CodeInvalidRequest, nil, nil},
		{"actor where only impersonation is allowed", testInput{client: "batch", issuer: idp,
			subject: "alice", actor: "agent", targets: []string{api}}, exchange.CodeInvalidRequest, nil, nil},
		{"other subject", testInput{client: "batch", issuer: idp, subject: "bob", targets: []string{api}},
			exchange.CodeInvalidRequest, nil, nil},
		{"no target", change(func(in *testInput) { in.targets = nil }), exchange.CodeInvalidTarget, nil, nil},
		{"unknown target", change(func(in *testInput) { in.targets = []string{"https://x"} }), exchange.CodeInvalidTarget, nil, nil},
		{"targets of two rules", change(func(in *testInput) { in.targets, in.mayAct = []string{api, mail}, true }),
			exchange.CodeInvalidTarget, nil, nil},
		{"target with a trailing slash", change(func(in *testInput) { in.targets = []string{api + "/"} }),
			exchange.CodeInvalidTarget, nil, nil},
		{"scope over the rule", change(func(in *testInput) { in.scope = "read openid" }), exchange.CodeInvalidScope, nil, nil},
		{"scope over the subject token", change(func(in *testInput) { in.scopeClaim = "read"; in.scope = "write" }),
			exchange.CodeInvalidScope, nil, nil},
		{"no scope in common", change(func(in *testInput) { in.scopeClaim, in.scope = "openid", "" }),
			exchange.CodeInvalidScope, nil, nil},
		{"capped rule and no scope anywhere", change(func(in *testInput) { in.scopeClaim, in.scope = nil, "" }),
			exchange.CodeInvalidScope, nil, nil},
		{"only spaces as scope", change(func(in *testInput) { in.scopeClaim, in.scope = nil, "  " }),
			exchange.CodeInvalidScope, nil, nil},
		{"scp string over", change(func(in *testInput) { in.scopeClaim, in.scp, in.scope = nil, "read", "write" }),
			exchange.CodeInvalidScope, nil, nil},
		{"scp list over", change(func(in *testInput) { in.scopeClaim, in.scp, in.scope = nil, []any{"read"}, "write" }),
			exchange.CodeInvalidScope, nil, nil},
		{"scp list within", change(func(in *testInput) { in.scopeClaim, in.scp, in.scope = nil, []any{"read", "x"}, "" }),
			"", []string{api}, []string{"read"}},
		{"scp of another type", change(func(in *testInput) { in.scopeClaim, in.scp = nil, 1 }), exchange.CodeInvalidRequest, nil, nil},
		{"scp member of another type", change(func(in *testInput) { in.scopeClaim, in.scp = nil, []any{1} }),
			exchange.CodeInvalidRequest, nil, nil},
		{"scope and scp", change(func(in *testInput) { in.scp = "read" }), exchange.CodeInvalidRequest, nil, nil},
		{"authorization_details", change(func(in *testInput) { in.details = []any{} }), exchange.CodeInvalidRequest, nil, nil},
		{"scope claim is a list", change(func(in *testInput) { in.scopeClaim = []any{"read"} }),
			exchange.CodeInvalidRequest, nil, nil},
	}
	policy, err := New(testRules())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			grant, err := policy.Decide(tc.in.input())
			if tc.code != "" {
				if refusal := exchange.AsError(err); refusal == nil || refusal.Code != tc.code {
					t.Fatalf("grant %+v, err %v, want %s", grant, err, tc.code)
				}
				return
			}
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			if !slices.Equal(grant.Audience, tc.audience) || !slices.Equal(grant.Scopes, tc.scopes) {
				t.Fatalf("grant = %+v", grant)
			}
		})
	}
	if _, err := policy.Decide(Input{}); err == nil {
		t.Fatal("an empty input was allowed")
	}
}

func TestNewRefusals(t *testing.T) {
	for name, edit := range map[string]func(*Rule){
		"no client":           func(r *Rule) { r.Clients = nil },
		"any client":          func(r *Rule) { r.Clients = []string{Any} },
		"no issuer":           func(r *Rule) { r.SubjectIssuer = "" },
		"no subject":          func(r *Rule) { r.Subjects = nil },
		"any among subjects":  func(r *Rule) { r.Subjects = []string{"alice", Any} },
		"no audience":         func(r *Rule) { r.Audiences = nil },
		"any audience":        func(r *Rule) { r.Audiences = []string{Any} },
		"empty audience":      func(r *Rule) { r.Audiences = []string{""} },
		"nobody may act":      func(r *Rule) { r.Actors = nil },
		"actor with no iss":   func(r *Rule) { r.Actors = []Actor{{Subject: "agent"}} },
		"any actor":           func(r *Rule) { r.Actors = []Actor{{Issuer: mesh, Subject: Any}} },
		"scope with a space":  func(r *Rule) { r.Scopes = []string{"read write"} },
		"scope with a quote":  func(r *Rule) { r.Scopes = []string{`"read"`} },
		"scope that is empty": func(r *Rule) { r.Scopes = []string{""} },
	} {
		rules := testRules()
		edit(&rules[0])
		if _, err := New(rules); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := New(nil); err == nil {
		t.Error("no rules: accepted")
	}
	if _, err := New(make([]Rule, RulesMax+1)); err == nil {
		t.Error("too many rules: accepted")
	}
}
