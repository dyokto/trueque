package exchange

import (
	"net/url"
	"strings"
	"testing"
)

const subjectJWT = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2ln"

func form(pairs ...string) []byte {
	values := url.Values{}
	for index := 0; index+1 < len(pairs); index += 2 {
		values.Add(pairs[index], pairs[index+1])
	}
	return []byte(values.Encode())
}

func base(extra ...string) []byte {
	pairs := []string{
		"grant_type", GrantType,
		"subject_token", subjectJWT,
		"subject_token_type", TokenTypeJWT,
	}
	return form(append(pairs, extra...)...)
}

func TestParseImpersonation(t *testing.T) {
	request, err := Parse(base(
		"resource", "https://api.example.com/v1",
		"audience", "orders",
		"scope", "orders:read orders:write",
		"requested_token_type", TokenTypeAccessToken,
	))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if request.Delegation() {
		t.Fatal("a request without actor_token is not delegation")
	}
	if request.SubjectToken != subjectJWT || request.SubjectTokenType != TokenTypeJWT {
		t.Fatalf("subject not kept: %+v", request)
	}
	if len(request.Resources) != 1 || len(request.Audiences) != 1 {
		t.Fatalf("targets not kept: %+v", request)
	}
}

func TestParseDelegation(t *testing.T) {
	request, err := Parse(base(
		"actor_token", subjectJWT,
		"actor_token_type", TokenTypeIDJAG,
		"resource", "https://a.example.com",
		"resource", "https://b.example.com",
	))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !request.Delegation() {
		t.Fatal("a request with actor_token is delegation")
	}
	if len(request.Resources) != 2 {
		t.Fatalf("RFC 8693 §2.1 allows several resource parameters, got %v", request.Resources)
	}
}

// RFC 6749 §3.1: a parameter without a value is treated as omitted.
func TestParseEmptyParameterIsOmitted(t *testing.T) {
	body := append(base(), []byte("&scope=&actor_token_type=")...)
	request, err := Parse(body)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if request.Scope != "" || request.ActorTokenType != "" {
		t.Fatalf("empty parameters must be omitted: %+v", request)
	}
}

func TestParseRefusals(t *testing.T) {
	long := strings.Repeat("a", TokenBytesMax+1)
	manyResources := []string{}
	for index := 0; index <= TargetCountMax; index++ {
		manyResources = append(manyResources, "resource", "https://example.com/"+string(rune('a'+index)))
	}
	cases := []struct {
		name string
		body []byte
		code string
	}{
		{"no grant_type", form("subject_token", subjectJWT, "subject_token_type", TokenTypeJWT),
			CodeInvalidRequest},
		{"other grant_type", form("grant_type", "client_credentials",
			"subject_token", subjectJWT, "subject_token_type", TokenTypeJWT), CodeUnsupportedGrantType},
		{"no subject_token", form("grant_type", GrantType, "subject_token_type", TokenTypeJWT),
			CodeInvalidRequest},
		{"no subject_token_type", form("grant_type", GrantType, "subject_token", subjectJWT),
			CodeInvalidRequest},
		{"actor_token without type", base("actor_token", subjectJWT), CodeInvalidRequest},
		{"actor_token_type without token", base("actor_token_type", TokenTypeJWT),
			CodeInvalidRequest},
		{"repeated subject_token", base("subject_token", "other"), CodeInvalidRequest},
		{"repeated grant_type", base("grant_type", GrantType), CodeInvalidRequest},
		{"repeated scope", base("scope", "a", "scope", "b"), CodeInvalidRequest},
		{"relative token type", form("grant_type", GrantType, "subject_token", subjectJWT,
			"subject_token_type", "jwt"), CodeInvalidRequest},
		{"relative requested type", base("requested_token_type", "access_token"),
			CodeInvalidRequest},
		{"token with space", form("grant_type", GrantType, "subject_token", "a b",
			"subject_token_type", TokenTypeJWT), CodeInvalidRequest},
		{"token too long", form("grant_type", GrantType, "subject_token", long,
			"subject_token_type", TokenTypeJWT), CodeInvalidRequest},
		{"scope with quote", base("scope", `a"b`), CodeInvalidRequest},
		{"scope with non-ASCII", base("scope", "läsa"), CodeInvalidRequest},
		{"relative resource", base("resource", "/v1/orders"), CodeInvalidTarget},
		{"resource with fragment", base("resource", "https://api.example.com/#x"),
			CodeInvalidTarget},
		{"too many resources", base(manyResources...), CodeInvalidTarget},
		{"audience with newline", base("audience", "a\nb"), CodeInvalidTarget},
		{"bad escape", append(base(), []byte("&scope=%zz")...), CodeInvalidRequest},
		{"body too large", make([]byte, BodyBytesMax+1), CodeInvalidRequest},
		{"too many parameters", []byte(strings.Repeat("x=1&", ParameterCountMax+1)),
			CodeInvalidRequest},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			request, err := Parse(test.body)
			if request != nil {
				t.Fatalf("refused request returned a value: %+v", request)
			}
			refusal := AsError(err)
			if refusal == nil {
				t.Fatalf("want *Error %s, got %v", test.code, err)
			}
			if refusal.Code != test.code {
				t.Fatalf("want %s, got %s (%s)", test.code, refusal.Code, refusal.Description)
			}
		})
	}
}

func FuzzParse(f *testing.F) {
	f.Add(base())
	f.Add(base("actor_token", subjectJWT, "actor_token_type", TokenTypeJWT))
	f.Add(base("resource", "https://api.example.com", "audience", "x", "scope", "a b"))
	f.Add([]byte("grant_type=%zz&&&="))
	f.Fuzz(func(t *testing.T, body []byte) {
		request, err := Parse(body)
		if err != nil {
			if request != nil {
				t.Fatal("refusal returned a request")
			}
			if AsError(err) == nil {
				t.Fatalf("refusal is not an *Error: %v", err)
			}
			return
		}
		if request.SubjectToken == "" || request.SubjectTokenType == "" {
			t.Fatalf("accepted a request without a subject: %+v", request)
		}
		if request.Delegation() && request.ActorTokenType == "" {
			t.Fatalf("accepted an actor_token without its type: %+v", request)
		}
		if len(request.Resources) > TargetCountMax || len(request.Audiences) > TargetCountMax {
			t.Fatalf("accepted too many targets: %+v", request)
		}
	})
}

// BenchmarkParse reports allocations on the request path. Parse allocates the
// decoded values; making it allocation-free is tracked in docs/design.md.
func BenchmarkParse(b *testing.B) {
	body := base("actor_token", subjectJWT, "actor_token_type", TokenTypeJWT,
		"resource", "https://api.example.com", "scope", "a b")
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Parse(body); err != nil {
			b.Fatal(err)
		}
	}
}

// RFC 6749 §5.2 limits error_description to a small ASCII set, so a
// parameter name from the caller is quoted only when it is [a-z_].
func TestParseDoesNotEchoParameterNames(t *testing.T) {
	cases := map[string][]byte{
		"repeated odd name":            append(base(), []byte("&%3Cscript%3E=1&%3Cscript%3E=2")...),
		"bad escape in odd name value": append(base(), []byte("&%C3%A9=%zz")...),
		"repeated quote":               append(base(), []byte("&a%22b=1&a%22b=2")...),
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(body)
			refusal := AsError(err)
			if refusal == nil {
				t.Fatalf("want a refusal, got %v", err)
			}
			for _, echoed := range []string{"<", "\"a", "é"} {
				if strings.Contains(refusal.Description, echoed) {
					t.Fatalf("description echoes the name: %q", refusal.Description)
				}
			}
			if !strings.Contains(refusal.Description, "a parameter") {
				t.Fatalf("description: %q", refusal.Description)
			}
		})
	}
	_, err := Parse(base("scope", "a", "scope", "b"))
	refusal := AsError(err)
	if refusal == nil || !strings.Contains(refusal.Description, "'scope'") {
		t.Fatalf("a known name is still quoted: %v", err)
	}
}
