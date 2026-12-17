package exchange

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/dyokto/trueque/internal/jwt"
)

const (
	verifyIssuer   = "https://issuer.example.com"
	verifyAudience = "https://trueque.example.com"
)

var verifyNow = time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)

func verifyKey() ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("trueque exchange test key"))
	return ed25519.NewKeyFromSeed(seed[:])
}

func signedToken(t *testing.T, changes ...any) string {
	t.Helper()
	return typedToken(t, "", changes...)
}

// typedToken signs a token whose header "typ" is mediaType, or has no typ
// when mediaType is empty.
func typedToken(t *testing.T, mediaType string, changes ...any) string {
	t.Helper()
	claims := map[string]any{
		"iss": verifyIssuer,
		"sub": "alice",
		"aud": verifyAudience,
		"exp": verifyNow.Add(5 * time.Minute).Unix(),
	}
	claims = maps.Clone(claims)
	for index := 0; index+1 < len(changes); index += 2 {
		claims[changes[index].(string)] = changes[index+1]
	}
	encode := func(value any) string {
		document, err := json.Marshal(value)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		return base64.RawURLEncoding.EncodeToString(document)
	}
	header := map[string]any{"alg": "EdDSA", "kid": "k1"}
	if mediaType != "" {
		header["typ"] = mediaType
	}
	input := encode(header) + "." + encode(claims)
	signature := ed25519.Sign(verifyKey(), []byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func verifyVerifier(t *testing.T) *jwt.Verifier {
	t.Helper()
	verifier, err := jwt.NewVerifier([]jwt.Issuer{{
		Issuer:     verifyIssuer,
		Audience:   verifyAudience,
		Algorithms: []string{"EdDSA"},
		Keys:       []jwt.JWK{{KeyID: "k1", Key: verifyKey().Public()}},
	}})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	return verifier
}

func TestVerifyTokensImpersonation(t *testing.T) {
	request, err := Parse(form("grant_type", GrantType, "subject_token", typedToken(t, "at+jwt"),
		"subject_token_type", TokenTypeAccessToken))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	tokens, err := VerifyTokens(request, verifyVerifier(t), verifyNow)
	if err != nil {
		t.Fatalf("VerifyTokens: %v", err)
	}
	if tokens.Subject.Subject != "alice" || tokens.Actor != nil {
		t.Fatalf("want subject alice and no actor, got %+v", tokens)
	}
}

func TestVerifyTokensDelegation(t *testing.T) {
	request, err := Parse(form("grant_type", GrantType,
		"subject_token", signedToken(t), "subject_token_type", TokenTypeIDToken,
		"actor_token", signedToken(t, "sub", "agent"), "actor_token_type", TokenTypeJWT))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	tokens, err := VerifyTokens(request, verifyVerifier(t), verifyNow)
	if err != nil {
		t.Fatalf("VerifyTokens: %v", err)
	}
	if tokens.Actor == nil || tokens.Actor.Subject != "agent" {
		t.Fatalf("actor not verified: %+v", tokens)
	}
}

// RFC 8693 §2.2.2: a subject or actor token that is invalid for any reason
// is invalid_request.
func TestVerifyTokensRefusals(t *testing.T) {
	good := signedToken(t)
	subject := func(token, tokenType string) []byte {
		return form("grant_type", GrantType, "subject_token", token,
			"subject_token_type", tokenType)
	}
	actor := func(token string) []byte {
		return form("grant_type", GrantType, "subject_token", good,
			"subject_token_type", TokenTypeJWT, "actor_token", token,
			"actor_token_type", TokenTypeJWT)
	}
	cases := []struct {
		name string
		body []byte
		want string
	}{
		{"SAML subject", subject(good, TokenTypeSAML2), "subject_token_type"},
		{"refresh token subject", subject(good, TokenTypeRefreshToken), "subject_token_type"},
		{"ID-JAG subject", subject(good, TokenTypeIDJAG), "subject_token_type"},
		{"unknown type", subject(good, "urn:example:token-type:x"), "subject_token_type"},
		{"not a JWT", subject("opaque-token", TokenTypeAccessToken), "well-formed"},
		{"access token without at+jwt", subject(good, TokenTypeAccessToken), "typ"},
		{"access token typed JWT", subject(typedToken(t, "JWT"), TokenTypeAccessToken), "typ"},
		{"unknown issuer", subject(signedToken(t, "iss", "https://evil.example"), TokenTypeJWT),
			"issuer"},
		{"expired", subject(signedToken(t, "exp", verifyNow.Add(-time.Hour).Unix()),
			TokenTypeJWT), "expired"},
		{"not yet valid", subject(signedToken(t, "nbf", verifyNow.Add(time.Hour).Unix()),
			TokenTypeJWT), "not valid yet"},
		{"other audience", subject(signedToken(t, "aud", "https://other.example"),
			TokenTypeJWT), "not addressed"},
		{"no sub", subject(signedToken(t, "sub", ""), TokenTypeJWT), "claim"},
		{"bad signature", subject(good[:len(good)-4]+"AAAA", TokenTypeJWT), "signature"},
		{"actor expired", actor(signedToken(t, "exp", verifyNow.Add(-time.Hour).Unix())),
			"actor_token has expired"},
		{"actor for someone else", actor(signedToken(t, "aud", "x")),
			"actor_token is not addressed"},
		{"actor with bad signature", actor(good[:len(good)-4] + "AAAA"),
			"actor_token signature"},
	}
	verifier := verifyVerifier(t)
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			request, err := Parse(test.body)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			tokens, err := VerifyTokens(request, verifier, verifyNow)
			if tokens != nil {
				t.Fatalf("refused request returned tokens: %+v", tokens)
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

// Nothing from the token may come back in error_description.
func TestVerifyTokensDoesNotEchoToken(t *testing.T) {
	token := signedToken(t, "iss", "https://evil.example/\"<script>")
	request, err := Parse(form("grant_type", GrantType, "subject_token", token,
		"subject_token_type", TokenTypeJWT))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	_, err = VerifyTokens(request, verifyVerifier(t), verifyNow)
	refusal := AsError(err)
	if refusal == nil {
		t.Fatalf("want a refusal, got %v", err)
	}
	if strings.Contains(refusal.Description, "evil") || strings.Contains(refusal.Description,
		token[:20]) {
		t.Fatalf("description echoes the token: %q", refusal.Description)
	}
}

func TestVerifyTokensWithoutVerifier(t *testing.T) {
	request, err := Parse(base())
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if _, err := VerifyTokens(request, nil, verifyNow); AsError(err) == nil {
		t.Fatalf("want a refusal without a verifier, got %v", err)
	}
}
