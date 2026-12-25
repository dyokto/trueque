package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/dyokto/trueque/internal/testkit"
)

func hash(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

func setup(t testing.TB) (directory string, base map[string]any) {
	t.Helper()
	directory = t.TempDir()
	testkit.Write(t, directory, "sign.pem", testkit.NewKey(t).PEM)
	testkit.Write(t, directory, "next.pem", testkit.NewKey(t).PEM)
	testkit.Write(t, directory, "idp.json", testkit.NewKey(t).JWKS(t))
	return directory, map[string]any{
		"issuer":            "https://sts.example.com/tenant",
		"listen":            "127.0.0.1:0",
		"signing_key_files": []string{"sign.pem", "next.pem"},
		"issuers": []any{
			map[string]any{"issuer": "https://idp.example.com", "audience": "sts", "algorithms": []string{"EdDSA"}, "jwks_file": "idp.json"},
			map[string]any{"issuer": "https://mesh.example.com", "audience": "sts", "algorithms": []string{"ES256"}, "jwks_uri": "https://mesh.example.com/keys"},
			map[string]any{"issuer": "https://sts.example.com/tenant", "audience": "https://sts.example.com/tenant"},
		},
		"clients": []any{
			map[string]any{"client_id": "gateway", "secret_sha256": hash("s3cret")},
			map[string]any{"client_id": "batch", "jwks_file": "idp.json", "algorithms": []string{"EdDSA"}},
		},
		"rules": []any{rule("https://idp.example.com"), rule("https://sts.example.com/tenant")},
	}
}

func rule(issuer string, pairs ...any) map[string]any {
	return testkit.With(map[string]any{"clients": []string{"gateway"}, "subject_issuer": issuer,
		"subjects": []string{"*"}, "impersonation": true, "audiences": []string{"https://api.example.com"}}, pairs...)
}

func load(t testing.TB, directory string, document []byte) (*Config, error) {
	t.Helper()
	return Load(testkit.Write(t, directory, "config.json", document))
}

func TestLoad(t *testing.T) {
	directory, base := setup(t)
	loaded, err := load(t, directory, testkit.Marshal(t, base))
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Signers) != 2 || len(loaded.Issuers) != 3 || loaded.Assertions == nil ||
		loaded.Lifetime != 5*time.Minute || len(loaded.SecretHashes) != 1 {
		t.Fatalf("loaded = %+v", loaded)
	}
	if len(loaded.Issuers[1].Keys) != 0 {
		t.Fatal("an issuer with a jwks_uri was given our own key")
	}
}

func TestLoadRefusals(t *testing.T) {
	directory, base := setup(t)
	idp, _ := base["issuers"].([]any)[0].(map[string]any)
	mesh, _ := base["issuers"].([]any)[1].(map[string]any)
	secret, _ := base["clients"].([]any)[0].(map[string]any)
	issuers := func(list ...any) []any { return list }
	cases := map[string]map[string]any{
		"unknown member":            testkit.With(base, "allow_all", true),
		"http issuer":               testkit.With(base, "issuer", "http://sts.example.com"),
		"issuer with a slash":       testkit.With(base, "issuer", "https://sts.example.com/"),
		"issuer with a query":       testkit.With(base, "issuer", "https://sts.example.com?a"),
		"issuer with a wildcard":    testkit.With(base, "issuer", "https://sts.example.com/{x}"),
		"issuer with dots":          testkit.With(base, "issuer", "https://sts.example.com/a/../b"),
		"issuer with userinfo":      testkit.With(base, "issuer", "https://a@sts.example.com"),
		"public plain http":         testkit.With(base, "listen", "0.0.0.0:8080"),
		"all interfaces":            testkit.With(base, "listen", ":8080"),
		"half of TLS":               testkit.With(base, "tls_cert_file", "a.pem"),
		"lifetime too long":         testkit.With(base, "token_lifetime_seconds", 3601),
		"lifetime negative":         testkit.With(base, "token_lifetime_seconds", -1),
		"no signing key":            testkit.With(base, "signing_key_files", []string{}),
		"same signing key twice":    testkit.With(base, "signing_key_files", []string{"sign.pem", "sign.pem"}),
		"signing key is a JWK Set":  testkit.With(base, "signing_key_files", []string{"idp.json"}),
		"missing signing key":       testkit.With(base, "signing_key_files", []string{"none.pem"}),
		"issuer without keys":       testkit.With(base, "issuers", issuers(testkit.With(idp, "jwks_file", nil))),
		"issuer with two key sets":  testkit.With(base, "issuers", issuers(testkit.With(idp, "jwks_uri", "https://a.example"))),
		"http jwks_uri":             testkit.With(base, "issuers", issuers(testkit.With(mesh, "jwks_uri", "http://mesh.example.com/keys"))),
		"issuer without audience":   testkit.With(base, "issuers", issuers(testkit.With(mesh, "audience", nil))),
		"issuer without algorithms": testkit.With(base, "issuers", issuers(testkit.With(mesh, "algorithms", nil))),
		"alg none":                  testkit.With(base, "issuers", issuers(testkit.With(idp, "algorithms", []string{"none"}))),
		"own issuer with keys": testkit.With(base, "issuers", issuers(idp, map[string]any{
			"issuer": "https://sts.example.com/tenant", "audience": "a", "jwks_file": "idp.json"})),
		"no client":               testkit.With(base, "clients", []any{}),
		"client twice":            testkit.With(base, "clients", []any{secret, secret}),
		"client without a method": testkit.With(base, "clients", []any{testkit.With(secret, "secret_sha256", nil)}),
		"client with two methods": testkit.With(base, "clients", []any{testkit.With(secret, "jwks_file", "idp.json")}),
		"secret in the clear":     testkit.With(base, "clients", []any{testkit.With(secret, "secret_sha256", "s3cret")}),
		"hash of no secret":       testkit.With(base, "clients", []any{testkit.With(secret, "secret_sha256", hash(""))}),
		"hash of a newline":       testkit.With(base, "clients", []any{testkit.With(secret, "secret_sha256", hash("\n"))}),
		"name in another case": testkit.With(base, "rules", []any{rule("https://idp.example.com", "impersonation", false,
			"actors_from_may_act", true, "Impersonation", true)}),
		"no rule":                   testkit.With(base, "rules", []any{}),
		"rule for unknown client":   testkit.With(base, "rules", []any{rule("https://idp.example.com", "clients", []string{"x"})}),
		"rule for unknown issuer":   testkit.With(base, "rules", []any{rule("https://x.example.com")}),
		"rule for unknown actor":    testkit.With(base, "rules", []any{rule("https://idp.example.com", "actors", []any{map[string]any{"issuer": "x", "subject": "y"}})}),
		"two issuers can share sub": testkit.With(base, "rules", []any{rule("https://idp.example.com"), rule("https://mesh.example.com")}),
		"one prefix continues another": testkit.With(base, "issuers", issuers(testkit.With(idp, "subject_prefix", "a:b:"),
			testkit.With(mesh, "subject_prefix", "a:")), "rules", []any{rule("https://idp.example.com"), rule("https://mesh.example.com")}),
		"one prefix starts another": testkit.With(base, "issuers", issuers(testkit.With(idp, "subject_prefix", "a:"),
			testkit.With(mesh, "subject_prefix", "a:b:")), "rules", []any{rule("https://idp.example.com"), rule("https://mesh.example.com")}),
	}
	for name, document := range cases {
		if _, err := load(t, directory, testkit.Marshal(t, document)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	good := string(testkit.Marshal(t, base))
	repeated := strings.Replace(good, `"listen":`, `"rules":[],"listen":`, 1)
	if !json.Valid([]byte(repeated)) {
		t.Fatal("the repeated member test is not JSON")
	}
	for name, document := range map[string]string{"repeated member": repeated,
		"trailing data": good + "{}", "empty": "", "a list": "[]"} {
		if _, err := load(t, directory, []byte(document)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	apart := testkit.With(base, "issuers", issuers(testkit.With(idp, "subject_prefix", "idp:"),
		testkit.With(mesh, "subject_prefix", "mesh:")), "rules", []any{rule("https://idp.example.com"), rule("https://mesh.example.com")})
	if _, err := load(t, directory, testkit.Marshal(t, apart)); err != nil {
		t.Errorf("distinct prefixes: %v", err)
	}
	if _, err := load(t, directory, testkit.Marshal(t, testkit.With(base, "listen", ":8080", "behind_tls_proxy", true))); err != nil {
		t.Errorf("behind a proxy: %v", err)
	}
}
