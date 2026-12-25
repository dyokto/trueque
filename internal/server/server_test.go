package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/dyokto/trueque/internal/config"
	"github.com/dyokto/trueque/internal/exchange"
	"github.com/dyokto/trueque/internal/jwt"
	"github.com/dyokto/trueque/internal/testkit"
)

const (
	issuer = "https://sts.example.com/tenant"
	idp    = "https://idp.example.com"
	mesh   = "https://mesh.example.com"
	api    = "https://api.example.com"
	next   = "https://next.example.com"
	secret = "a secret:with a colon & more"
)

var now = time.Unix(1_790_000_000, 0)

type fixture struct {
	handler           http.Handler
	log               *bytes.Buffer
	idp, mesh, client testkit.Key
}

type fixed struct{ verifier *jwt.Verifier }

func (f fixed) Verifier() *jwt.Verifier { return f.verifier }

func newFixture(t testing.TB) *fixture {
	t.Helper()
	directory := t.TempDir()
	f := &fixture{idp: testkit.NewKey(t), mesh: testkit.NewKey(t), client: testkit.NewKey(t), log: &bytes.Buffer{}}
	testkit.Write(t, directory, "sign.pem", testkit.NewKey(t).PEM)
	testkit.Write(t, directory, "idp.json", f.idp.JWKS(t))
	testkit.Write(t, directory, "mesh.json", f.mesh.JWKS(t))
	testkit.Write(t, directory, "client.json", f.client.JWKS(t))
	sum := sha256.Sum256([]byte(secret))
	alg := []string{"EdDSA"}
	path := testkit.Write(t, directory, "config.json", testkit.Marshal(t, map[string]any{
		"issuer": issuer, "listen": "127.0.0.1:0", "signing_key_files": []string{"sign.pem"},
		"issuers": []any{
			map[string]any{"issuer": idp, "audience": issuer, "algorithms": alg, "jwks_file": "idp.json", "subject_prefix": "user:"},
			map[string]any{"issuer": mesh, "audience": issuer, "algorithms": alg, "jwks_file": "mesh.json", "subject_prefix": "svc:"},
			map[string]any{"issuer": issuer, "audience": issuer},
		},
		"clients": []any{
			map[string]any{"client_id": "gate way", "secret_sha256": hex.EncodeToString(sum[:])},
			map[string]any{"client_id": "agent", "jwks_file": "client.json", "algorithms": alg},
		},
		"rules": []any{
			map[string]any{"clients": []string{"gate way", "agent"}, "subject_issuer": idp, "subjects": []string{"*"},
				"actors":    []any{map[string]any{"issuer": mesh, "subject": "agent-1"}},
				"audiences": []string{api, issuer}, "scopes": []string{"read", "write"}},
			map[string]any{"clients": []string{"agent"}, "subject_issuer": issuer, "subjects": []string{"*"},
				"actors":    []any{map[string]any{"issuer": mesh, "subject": "agent-2"}},
				"audiences": []string{next}, "scopes": []string{"read"}},
		},
	}))
	loaded, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	list := make([]jwt.Issuer, 0, len(loaded.Issuers))
	for _, from := range loaded.Issuers {
		list = append(list, from.Issuer)
	}
	verifier, err := jwt.NewVerifier(list)
	if err != nil {
		t.Fatal(err)
	}
	server, err := New(loaded, fixed{verifier}, slog.New(slog.NewJSONHandler(f.log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	server.now = func() time.Time { return now }
	f.handler = server.Handler()
	return f
}

func (f *fixture) subject(t testing.TB, pairs ...any) string {
	t.Helper()
	return f.idp.Token(t, "at+jwt", testkit.With(map[string]any{"iss": idp, "sub": "alice", "aud": issuer,
		"scope": "openid read", "exp": now.Add(time.Hour).Unix()}, pairs...))
}

func (f *fixture) actor(t testing.TB, name string, pairs ...any) string {
	t.Helper()
	return f.mesh.Token(t, "JWT", testkit.With(map[string]any{"iss": mesh, "sub": name, "aud": issuer,
		"exp": now.Add(time.Hour).Unix()}, pairs...))
}

func (f *fixture) assertion(t testing.TB, pairs ...any) string {
	t.Helper()
	return f.client.Token(t, "JWT", testkit.With(map[string]any{"iss": "agent", "sub": "agent", "aud": issuer,
		"exp": now.Add(time.Minute).Unix()}, pairs...))
}

// form is a delegation request without client authentication.
func (f *fixture) form(t testing.TB, pairs ...string) url.Values {
	t.Helper()
	form := url.Values{"grant_type": {exchange.GrantType},
		"subject_token": {f.subject(t)}, "subject_token_type": {exchange.TokenTypeAccessToken},
		"actor_token": {f.actor(t, "agent-1")}, "actor_token_type": {exchange.TokenTypeJWT},
		"audience": {api}}
	for index := 0; index+1 < len(pairs); index += 2 {
		if form.Del(pairs[index]); pairs[index+1] != "" {
			form.Set(pairs[index], pairs[index+1])
		}
	}
	return form
}

func post(form url.Values, edit ...func(*http.Request)) *http.Request {
	request := httptest.NewRequest(http.MethodPost, issuer+"/token", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, change := range edit {
		change(request)
	}
	return request
}

func basic(id, password string) func(*http.Request) {
	return func(request *http.Request) {
		request.SetBasicAuth(url.QueryEscape(id), url.QueryEscape(password))
	}
}

var gateway = basic("gate way", secret)

func (f *fixture) do(request *http.Request) (*httptest.ResponseRecorder, map[string]any) {
	recorder := httptest.NewRecorder()
	f.handler.ServeHTTP(recorder, request)
	var body map[string]any
	_ = json.Unmarshal(recorder.Body.Bytes(), &body)
	return recorder, body
}

func (f *fixture) get(t testing.TB, path string) (int, map[string]any) {
	t.Helper()
	recorder, body := f.do(httptest.NewRequest(http.MethodGet, "https://sts.example.com"+path, nil))
	return recorder.Code, body
}

// verify checks an issued token the way a resource server would: with the
// published JWK Set and its own audience.
func (f *fixture) verify(t testing.TB, body map[string]any, audience string) *jwt.Claims {
	t.Helper()
	_, set := f.get(t, "/tenant/jwks")
	parsed, err := jwt.ParseJWKS(testkit.Marshal(t, set))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := jwt.NewVerifier([]jwt.Issuer{{Issuer: issuer, Audience: audience, Algorithms: []string{"EdDSA"}, Keys: parsed}})
	if err != nil {
		t.Fatal(err)
	}
	text, _ := body["access_token"].(string)
	claims, err := verifier.VerifyAccessToken(text, now)
	if err != nil {
		t.Fatalf("issued token: %v (%v)", err, body)
	}
	return claims
}

func TestDelegation(t *testing.T) {
	f := newFixture(t)
	recorder, body := f.do(post(f.form(t), gateway))
	if recorder.Code != http.StatusOK {
		t.Fatalf("%d %v", recorder.Code, body)
	}
	if recorder.Header().Get("Cache-Control") != "no-store" || body["token_type"] != "Bearer" ||
		body["issued_token_type"] != exchange.TokenTypeAccessToken || body["scope"] != "read" ||
		body["expires_in"] != float64(300) {
		t.Fatalf("response = %v %v", recorder.Header(), body)
	}
	claims := f.verify(t, body, api)
	act, _ := claims.Set["act"].(map[string]any)
	if claims.Subject != "user:alice" || act["sub"] != "agent-1" || act["iss"] != mesh ||
		claims.Set["client_id"] != "gate way" || claims.Set["scope"] != "read" ||
		len(claims.Audience) != 1 || claims.Set["jti"] == "" {
		t.Fatalf("claims = %v", claims.Set)
	}
	line := f.log.String()
	if !strings.Contains(line, `"outcome":"issued"`) || !strings.Contains(line, `"subject":"alice"`) {
		t.Fatalf("log = %s", line)
	}
	if text, _ := body["access_token"].(string); strings.Contains(line, text) {
		t.Fatal("the token is in the log")
	}
}

// A second hop exchanges the token of the first and keeps both actors.
func TestSecondHop(t *testing.T) {
	f := newFixture(t)
	_, first := f.do(post(f.form(t, "audience", issuer), gateway))
	text, _ := first["access_token"].(string)
	form := f.form(t, "subject_token", text, "actor_token", f.actor(t, "agent-2"), "audience", "", "resource", next,
		"client_assertion", f.assertion(t), "client_assertion_type", assertionType)
	recorder, body := f.do(post(form))
	if recorder.Code != http.StatusOK {
		t.Fatalf("%d %v", recorder.Code, body)
	}
	claims := f.verify(t, body, next)
	outer, _ := claims.Set["act"].(map[string]any)
	inner, _ := outer["act"].(map[string]any)
	if claims.Subject != "user:alice" || outer["sub"] != "agent-2" || inner["sub"] != "agent-1" {
		t.Fatalf("claims = %v", claims.Set)
	}
}

func TestExpiryIsCapped(t *testing.T) {
	f := newFixture(t)
	for name, form := range map[string]url.Values{
		"subject": f.form(t, "subject_token", f.subject(t, "exp", now.Add(40*time.Second).Unix())),
		"actor":   f.form(t, "actor_token", f.actor(t, "agent-1", "exp", now.Add(40*time.Second).Unix())),
	} {
		_, body := f.do(post(form, gateway))
		if body["expires_in"] != float64(40) {
			t.Errorf("%s: %v", name, body)
		}
	}
}

func TestRefusals(t *testing.T) {
	f := newFixture(t)
	none := func(*http.Request) {}
	other := testkit.NewKey(t)
	assert := func(pairs ...any) url.Values {
		return f.form(t, "client_assertion", f.assertion(t, pairs...), "client_assertion_type", assertionType)
	}
	repeated := f.form(t)
	repeated.Add("subject_token", "x")
	cases := []struct {
		name string
		form url.Values
		edit func(*http.Request)
		code string
	}{
		{"no client authentication", f.form(t), none, codeInvalidClient},
		{"client_id alone", f.form(t, "client_id", "agent"), none, codeInvalidClient},
		{"wrong secret", f.form(t), basic("gate way", "x"), codeInvalidClient},
		{"empty secret", f.form(t), basic("gate way", ""), codeInvalidClient},
		{"unknown client", f.form(t), basic("x", secret), codeInvalidClient},
		{"key client with a secret", f.form(t), basic("agent", ""), codeInvalidClient},
		{"bearer", f.form(t), func(r *http.Request) { r.Header.Set("Authorization", "Bearer x") }, codeInvalidClient},
		{"two Authorization headers", f.form(t), func(r *http.Request) {
			gateway(r)
			r.Header.Add("Authorization", "Basic eDp4")
		}, codeInvalidClient},
		{"secret in the body", f.form(t, "client_id", "gate way", "client_secret", secret), none, codeInvalidClient},
		{"secret in the body beside Basic", f.form(t, "client_secret", secret), gateway, codeInvalidClient},
		{"other client_id", f.form(t, "client_id", "agent"), gateway, exchange.CodeInvalidRequest},
		{"two methods", assert(), gateway, exchange.CodeInvalidRequest},
		{"assertion for another server", assert("aud", api), none, codeInvalidClient},
		{"assertion for two servers", assert("aud", []string{issuer, api}), none, codeInvalidClient},
		{"assertion with another sub", assert("sub", "gate way"), none, codeInvalidClient},
		{"assertion of an unknown client", assert("iss", "x", "sub", "x"), none, codeInvalidClient},
		{"assertion that lives too long", assert("exp", now.Add(time.Hour).Unix()), none, codeInvalidClient},
		{"expired assertion", assert("exp", now.Add(-time.Hour).Unix()), none, codeInvalidClient},
		{"assertion signed by another key", f.form(t, "client_assertion", other.Token(t, "JWT", map[string]any{
			"iss": "agent", "sub": "agent", "aud": issuer, "exp": now.Add(time.Minute).Unix()}),
			"client_assertion_type", assertionType), none, codeInvalidClient},
		{"assertion without its type", f.form(t, "client_assertion", f.assertion(t)), none, codeInvalidClient},
		{"actor token as assertion", f.form(t, "client_assertion", f.actor(t, "agent-1"),
			"client_assertion_type", assertionType), none, codeInvalidClient},

		{"other grant", f.form(t, "grant_type", "client_credentials"), gateway, exchange.CodeUnsupportedGrantType},
		{"repeated parameter", repeated, gateway, exchange.CodeInvalidRequest},
		{"token in the query", f.form(t), func(r *http.Request) { gateway(r); r.URL.RawQuery = "subject_token=x" },
			exchange.CodeInvalidRequest},
		{"JSON body", f.form(t), func(r *http.Request) { gateway(r); r.Header.Set("Content-Type", "application/json") },
			exchange.CodeInvalidRequest},
		{"body too large", f.form(t, "x", strings.Repeat("a", exchange.BodyBytesMax)), gateway, exchange.CodeInvalidRequest},
		{"refresh token wanted", f.form(t, "requested_token_type", exchange.TokenTypeRefreshToken), gateway,
			exchange.CodeInvalidRequest},
		{"subject token signed by another key", f.form(t, "subject_token", other.Token(t, "at+jwt", map[string]any{
			"iss": idp, "sub": "alice", "aud": issuer, "exp": now.Add(time.Hour).Unix()})), gateway, exchange.CodeInvalidRequest},
		{"subject token for someone else", f.form(t, "subject_token", f.subject(t, "aud", api)), gateway,
			exchange.CodeInvalidRequest},
		{"subject token expired within the skew", f.form(t, "subject_token", f.subject(t, "exp", now.Unix())), gateway,
			exchange.CodeInvalidRequest},
		{"no actor", f.form(t, "actor_token", "", "actor_token_type", ""), gateway, exchange.CodeInvalidRequest},
		{"actor that is not allowed", f.form(t, "actor_token", f.actor(t, "agent-2")), gateway, exchange.CodeInvalidRequest},
		{"may_act names another actor", f.form(t, "subject_token", f.subject(t, "may_act",
			map[string]any{"sub": "agent-2"})), gateway, exchange.CodeInvalidRequest},
		{"key-bound subject token", f.form(t, "subject_token", f.subject(t, "cnf", map[string]any{"jkt": "x"})),
			gateway, exchange.CodeInvalidRequest},
		{"key-bound actor token", f.form(t, "actor_token", f.actor(t, "agent-1", "cnf", map[string]any{"jkt": "x"})),
			gateway, exchange.CodeInvalidRequest},
		{"no audience", f.form(t, "audience", ""), gateway, exchange.CodeInvalidTarget},
		{"audience that is not allowed", f.form(t, "audience", next), gateway, exchange.CodeInvalidTarget},
		{"scope over the subject token", f.form(t, "scope", "write"), gateway, exchange.CodeInvalidScope},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f.log.Reset()
			recorder, body := f.do(post(tc.form, tc.edit))
			want := http.StatusBadRequest
			if tc.code == codeInvalidClient {
				want = http.StatusUnauthorized
				if recorder.Header().Get("WWW-Authenticate") == "" {
					t.Error("no WWW-Authenticate")
				}
			}
			if recorder.Code != want || body["error"] != tc.code || body["access_token"] != nil {
				t.Fatalf("%d %v, want %d %s", recorder.Code, body, want, tc.code)
			}
			if !strings.Contains(f.log.String(), `"outcome":"refused"`) {
				t.Fatalf("log = %s", f.log)
			}
			if strings.Contains(f.log.String(), secret) || strings.Contains(f.log.String(), "eyJ") {
				t.Fatalf("a credential is in the log: %s", f.log)
			}
		})
	}
}

func TestNoVerifierRefuses(t *testing.T) {
	f := newFixture(t)
	directoryless := *f
	server := &Server{config: &config.Config{Issuer: issuer}, verifiers: fixed{}, log: slog.New(slog.DiscardHandler), now: time.Now}
	directoryless.handler = server.Handler()
	if code, _ := directoryless.get(t, "/healthz"); code != http.StatusServiceUnavailable {
		t.Fatalf("healthz = %d", code)
	}
	if code, _ := f.get(t, "/healthz"); code != http.StatusOK {
		t.Fatalf("healthz = %d", code)
	}
}

func TestMetadata(t *testing.T) {
	f := newFixture(t)
	// RFC 8414 §3: the well-known path goes before the issuer's own.
	code, document := f.get(t, "/.well-known/oauth-authorization-server/tenant")
	if code != http.StatusOK || document["issuer"] != issuer || document["token_endpoint"] != issuer+"/token" ||
		document["jwks_uri"] != issuer+"/jwks" {
		t.Fatalf("%d %v", code, document)
	}
	if types, ok := document["response_types_supported"].([]any); !ok || len(types) != 0 {
		t.Fatalf("response_types_supported = %v", document["response_types_supported"])
	}
	_, set := f.get(t, "/tenant/jwks")
	if text := string(testkit.Marshal(t, set)); strings.Contains(text, `"d"`) || !strings.Contains(text, `"kid"`) {
		t.Fatalf("jwks = %s", text)
	}
	if code, _ := f.get(t, "/tenant/token"); code != http.StatusMethodNotAllowed {
		t.Fatalf("GET token = %d", code)
	}
}

// FuzzToken sends any body as an authenticated client. Whatever it is, the
// answer is a well-formed refusal or a token, never a server error.
func FuzzToken(f *testing.F) {
	fixture := newFixture(f)
	f.Add(fixture.form(f).Encode())
	f.Add(fixture.form(f, "scope", "read \"x\"").Encode())
	f.Add("grant_type=" + url.QueryEscape(exchange.GrantType) + "&%ff=1")
	f.Fuzz(func(t *testing.T, body string) {
		fixture.log.Reset()
		request := httptest.NewRequest(http.MethodPost, issuer+"/token", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		gateway(request)
		recorder, answer := fixture.do(request)
		if recorder.Code == http.StatusOK {
			fixture.verify(t, answer, api)
			return
		}
		if recorder.Code != http.StatusBadRequest && recorder.Code != http.StatusUnauthorized {
			t.Fatalf("status %d for %q", recorder.Code, body)
		}
		description, _ := answer["error_description"].(string)
		if answer["error"] == "" || description == "" || description != describe(description) {
			t.Fatalf("answer = %v", answer)
		}
	})
}

func BenchmarkToken(b *testing.B) {
	f := newFixture(b)
	encoded := f.form(b).Encode()
	b.ReportAllocs()
	for b.Loop() {
		f.log.Reset()
		request := httptest.NewRequest(http.MethodPost, issuer+"/token", strings.NewReader(encoded))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		gateway(request)
		recorder := httptest.NewRecorder()
		if f.handler.ServeHTTP(recorder, request); recorder.Code != http.StatusOK {
			b.Fatal(recorder.Body)
		}
	}
}
