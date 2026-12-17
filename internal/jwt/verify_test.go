package jwt

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestVerifyEachAlgorithm(t *testing.T) {
	for _, algorithm := range []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
		"ES256", "ES384", "ES512", "EdDSA", "Ed25519"} {
		t.Run(algorithm, func(t *testing.T) {
			signer := newTestSigner(t, algorithm, "k1")
			claims, err := testVerifier(t, signer).Verify(signer.token(t, testClaims()), testNow)
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if claims.Issuer != testIssuer || claims.Subject != "alice" || claims.KeyID != "k1" {
				t.Fatalf("claims not kept: %+v", claims)
			}
			if !claims.Expiry.Equal(testNow.Add(5 * time.Minute)) {
				t.Fatalf("exp not kept: %v", claims.Expiry)
			}
		})
	}
}

func TestVerifyAccepts(t *testing.T) {
	signer := newTestSigner(t, "EdDSA", "k1")
	other := newTestSigner(t, "EdDSA", "k2")
	verifier := testVerifier(t, other, signer)
	cases := []struct {
		name  string
		token string
	}{
		{"aud array", signer.token(t, testClaims("aud", []string{"x", testAudience}))},
		{"nbf in the past", signer.token(t, testClaims("nbf", testNow.Add(-time.Minute).Unix()))},
		{"nbf within skew", signer.token(t, testClaims("nbf", testNow.Add(30*time.Second).Unix()))},
		{"exp within skew", signer.token(t, testClaims("exp",
			testNow.Add(-30*time.Second).Unix()))},
		{"fractional exp", signer.token(t, testClaims("exp", float64(testNow.Unix())+300.5))},
		{"no kid tries every key", signer.sign(t, signer.header("kid", nil), testClaims())},
		{"unknown header parameters", signer.sign(t, signer.header("x5u", "https://e.example",
			"jku", "https://e.example"), testClaims())},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			claims, err := verifier.Verify(test.token, testNow)
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if claims.KeyID != "k1" {
				t.Fatalf("verified with the wrong key: %q", claims.KeyID)
			}
		})
	}
}

// RFC 9864 §2.2: Ed25519 is the fully-specified name of what a key with
// "alg" EdDSA and "crv" Ed25519 signs.
func TestVerifyEd25519WithEdDSAKey(t *testing.T) {
	signer := newTestSigner(t, "EdDSA", "k1")
	verifier := mustVerifier(t, Issuer{Issuer: testIssuer, Audience: testAudience,
		Algorithms: []string{"Ed25519"}, Keys: []JWK{signer.jwk()}})
	token := signer.sign(t, signer.header("alg", "Ed25519"), testClaims())
	if _, err := verifier.Verify(token, testNow); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if _, err := verifier.Verify(signer.token(t, testClaims()), testNow); !errors.Is(err,
		ErrAlgorithm) {
		t.Fatalf("EdDSA is not in the issuer's list, got %v", err)
	}
}

func mustVerifier(t *testing.T, issuers ...Issuer) *Verifier {
	t.Helper()
	verifier, err := NewVerifier(issuers)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	return verifier
}

func TestVerifyRefusals(t *testing.T) {
	signer := newTestSigner(t, "ES256", "k1")
	impostor := newTestSigner(t, "ES256", "k1")
	edwards := newTestSigner(t, "EdDSA", "k2")
	verifier := testVerifier(t, signer)
	valid := signer.token(t, testClaims())
	parts := strings.Split(valid, ".")
	encode := base64.RawURLEncoding.EncodeToString
	header := signer.header()
	cases := []struct {
		name  string
		token string
		want  error
	}{
		// RFC 7515 §5.2 steps 1 to 7 and RFC 7519 §7.2.
		{"two parts", parts[0] + "." + parts[1], ErrMalformed},
		{"JWE, five parts", valid + ".a.b", ErrMalformed},
		{"padded base64", parts[0] + "=." + parts[1] + "." + parts[2], ErrMalformed},
		{"standard base64", strings.Replace(valid, "-", "+", 1) + "+", ErrMalformed},
		{"too long", valid + strings.Repeat("A", TokenBytesMax), ErrMalformed},
		{"header not JSON", signer.sign(t, "{alg", testClaims()), ErrMalformed},
		{"header is an array", signer.sign(t, `["ES256"]`, testClaims()), ErrMalformed},
		{"header with trailing data", signer.sign(t, `{"alg":"ES256"}x`, testClaims()),
			ErrMalformed},
		{"duplicate header name", signer.sign(t, `{"alg":"none","alg":"ES256"}`, testClaims()),
			ErrMalformed},
		{"escaped duplicate header name",
			signer.sign(t, `{"alg":"ES256","\u0061lg":"ES256"}`, testClaims()), ErrMalformed},
		{"claims not UTF-8", signer.sign(t, header, "{\"sub\":\"\xff\"}"), ErrMalformed},
		{"duplicate claim name", signer.sign(t, header,
			`{"iss":"https://evil.example","iss":"`+testIssuer+`"}`), ErrMalformed},
		{"claims nested too deep", signer.sign(t, header,
			`{"a":`+strings.Repeat("[", DepthMax)+strings.Repeat("]", DepthMax)+`}`),
			ErrMalformed},
		{"no alg", signer.sign(t, with(header, "alg", nil), testClaims()), ErrMalformed},
		{"alg is a number", signer.sign(t, with(header, "alg", 7), testClaims()), ErrMalformed},
		{"crit", signer.sign(t, with(header, "crit", []string{"b64"}, "b64", false),
			testClaims()), ErrMalformed},
		{"nested JWT", signer.sign(t, with(header, "cty", "JWT"), testClaims()), ErrMalformed},
		{"kid is a number", signer.sign(t, with(header, "kid", 1), testClaims()), ErrMalformed},
		{"typ is a number", signer.sign(t, with(header, "typ", 1), testClaims()), ErrMalformed},
		{"newline inside", parts[0] + ".\n" + parts[1] + "." + parts[2], ErrMalformed},
		{"non-strict base64 signature", parts[0] + "." + parts[1] + "." +
			nonStrict(t, parts[2]), ErrMalformed},
		{"ES256 signature of 65 bytes", parts[0] + "." + parts[1] + "." +
			widenECDSA(t, parts[2]), ErrSignature},
		// RFC 8725 §3.1: only the issuer's algorithms.
		{"alg none", encodeSegment(t, map[string]any{"alg": "none"}) + "." + parts[1] + ".",
			ErrAlgorithm},
		{"alg HS256", encodeSegment(t, with(header, "alg", "HS256")) + "." + parts[1] + "." +
			parts[2], ErrAlgorithm},
		{"alg the issuer does not allow", edwards.token(t, testClaims()), ErrAlgorithm},
		// RFC 7515 §5.2 step 8.
		{"unknown kid", signer.sign(t, with(header, "kid", "k9"), testClaims()), ErrSignature},
		{"other key, same kid", impostor.token(t, testClaims()), ErrSignature},
		{"payload changed", parts[0] + "." + encodeSegment(t, testClaims("sub", "mallory")) +
			"." + parts[2], ErrSignature},
		{"signature cut", parts[0] + "." + parts[1] + "." + parts[2][:20], ErrSignature},
		{"no signature", parts[0] + "." + parts[1] + ".", ErrSignature},
		{"all-zero ECDSA signature", parts[0] + "." + parts[1] + "." +
			encode(make([]byte, 64)), ErrSignature},
		// RFC 7519 §4.1.
		{"unknown issuer", signer.token(t, testClaims("iss", "https://evil.example")),
			ErrIssuer},
		{"issuer differs in case", signer.token(t, testClaims("iss",
			strings.ToUpper(testIssuer))), ErrIssuer},
		{"no iss", signer.token(t, testClaims("iss", nil)), ErrClaimMalformed},
		{"iss is a number", signer.token(t, testClaims("iss", 1)), ErrClaimMalformed},
		{"no sub", signer.token(t, testClaims("sub", nil)), ErrClaimMalformed},
		{"empty sub", signer.token(t, testClaims("sub", "")), ErrClaimMalformed},
		{"no aud", signer.token(t, testClaims("aud", nil)), ErrClaimMalformed},
		{"aud is a number", signer.token(t, testClaims("aud", 1)), ErrClaimMalformed},
		{"aud has a number", signer.token(t, testClaims("aud", []any{testAudience, 1})),
			ErrClaimMalformed},
		{"aud for someone else", signer.token(t, testClaims("aud", "https://other.example")),
			ErrAudience},
		{"aud array for someone else", signer.token(t, testClaims("aud", []string{"a", "b"})),
			ErrAudience},
		{"aud prefix only", signer.token(t, testClaims("aud", testAudience+"/x")), ErrAudience},
		{"no exp", signer.token(t, testClaims("exp", nil)), ErrClaimMalformed},
		{"exp is a string", signer.token(t, testClaims("exp", "4102444800")),
			ErrClaimMalformed},
		{"exp negative", signer.token(t, testClaims("exp", -1)), ErrClaimMalformed},
		{"exp past year 5138", signer.token(t, testClaims("exp", 1e12)), ErrClaimMalformed},
		{"exp huge", signer.sign(t, header, `{"iss":"`+testIssuer+
			`","sub":"a","aud":"`+testAudience+`","exp":1e300}`), ErrClaimMalformed},
		{"expired past skew", signer.token(t, testClaims("exp",
			testNow.Add(-ClockSkew).Unix())), ErrExpired},
		{"nbf past skew", signer.token(t, testClaims("nbf",
			testNow.Add(ClockSkew+time.Second).Unix())), ErrNotYetValid},
		{"nbf is a string", signer.token(t, testClaims("nbf", "0")), ErrClaimMalformed},
		{"iat is a string", signer.token(t, testClaims("iat", "0")), ErrClaimMalformed},
	}
	sentinels := []error{ErrMalformed, ErrIssuer, ErrAlgorithm, ErrSignature, ErrExpired,
		ErrNotYetValid, ErrAudience, ErrClaimMalformed, ErrType}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			claims, err := verifier.Verify(test.token, testNow)
			if claims != nil {
				t.Fatalf("refused token returned claims: %+v", claims)
			}
			if !errors.Is(err, test.want) {
				t.Fatalf("want %v, got %v", test.want, err)
			}
			wrapped := slices.IndexFunc(sentinels, func(sentinel error) bool {
				return !errors.Is(test.want, sentinel) && errors.Is(err, sentinel)
			})
			if wrapped >= 0 {
				t.Fatalf("%v also wraps %v", err, sentinels[wrapped])
			}
		})
	}
}

// An RS256 token must not verify against an EC or Ed25519 key, and an
// ES256 signature must not verify against a P-384 key.
// A key without "alg" is matched on its type alone: an RS256 or ES256
// token must not verify against an alg-less P-384 key.
func TestVerifyAlgorithmlessKey(t *testing.T) {
	ecSigner := newTestSigner(t, "ES384", "k1")
	key := ecSigner.jwk()
	key.Algorithm = ""
	verifier := mustVerifier(t, Issuer{Issuer: testIssuer, Audience: testAudience,
		Algorithms: []string{"RS256", "ES256", "ES384"}, Keys: []JWK{key}})
	for name, token := range map[string]string{
		"RS256":        newTestSigner(t, "RS256", "k1").token(t, testClaims()),
		"ES256 header": ecSigner.sign(t, ecSigner.header("alg", "ES256"), testClaims()),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := verifier.Verify(token, testNow)
			if !errors.Is(err, ErrSignature) {
				t.Fatalf("want %v, got %v", ErrSignature, err)
			}
			// The key must be ruled out by type, before any signature check.
			if !strings.Contains(err.Error(), "no key of the issuer fits") {
				t.Fatalf("the key was tried: %v", err)
			}
		})
	}
	if _, err := verifier.Verify(ecSigner.token(t, testClaims()), testNow); err != nil {
		t.Fatalf("the matching ES384 token: %v", err)
	}
}

// RFC 7518 §3.5: the PSS salt is as long as the hash. A PS256 signature
// with an empty salt is refused.
func TestVerifyPSSSaltLength(t *testing.T) {
	signer := newTestSigner(t, "PS256", "k1")
	input := encodeSegment(t, signer.header()) + "." + encodeSegment(t, testClaims())
	hash, sum := digest("PS256", []byte(input))
	signature, err := rsa.SignPSS(rand.Reader, signer.private.(*rsa.PrivateKey), hash, sum,
		&rsa.PSSOptions{SaltLength: 0})
	if err != nil {
		t.Fatal(err)
	}
	token := input + "." + base64.RawURLEncoding.EncodeToString(signature)
	if _, err := testVerifier(t, signer).Verify(token, testNow); !errors.Is(err, ErrSignature) {
		t.Fatalf("want %v, got %v", ErrSignature, err)
	}
}

// Issuer.Types pins "typ", compared as a media type (RFC 7515 §4.1.9).
func TestVerifyTypes(t *testing.T) {
	signer := newTestSigner(t, "EdDSA", "k1")
	verifier := mustVerifier(t, Issuer{Issuer: testIssuer, Audience: testAudience,
		Algorithms: []string{"EdDSA"}, Keys: []JWK{signer.jwk()}, Types: []string{"JWT"}})
	for _, typ := range []string{"JWT", "jwt", "application/jwt", "Application/JWT"} {
		token := signer.sign(t, signer.header("typ", typ), testClaims())
		claims, err := verifier.Verify(token, testNow)
		if err != nil {
			t.Fatalf("typ %q: %v", typ, err)
		}
		if claims.Type != "application/jwt" {
			t.Fatalf("typ %q kept as %q", typ, claims.Type)
		}
	}
	for _, typ := range []any{"at+jwt", "jwt; charset=x", "text/jwt", nil} {
		token := signer.sign(t, signer.header("typ", typ), testClaims())
		if _, err := verifier.Verify(token, testNow); !errors.Is(err, ErrType) {
			t.Fatalf("typ %v: want %v, got %v", typ, ErrType, err)
		}
	}
}

// RFC 9068 §4: an access token must carry typ at+jwt, unless the issuer
// is configured to send untyped ones.
func TestVerifyAccessToken(t *testing.T) {
	signer := newTestSigner(t, "EdDSA", "k1")
	typed := mustVerifier(t, Issuer{Issuer: testIssuer, Audience: testAudience,
		Algorithms: []string{"EdDSA"}, Keys: []JWK{signer.jwk()}})
	untyped := mustVerifier(t, Issuer{Issuer: testIssuer, Audience: testAudience,
		Algorithms: []string{"EdDSA"}, Keys: []JWK{signer.jwk()}, UntypedAccessTokens: true})
	for _, typ := range []string{"at+jwt", "application/AT+JWT"} {
		token := signer.sign(t, signer.header("typ", typ), testClaims())
		if _, err := typed.VerifyAccessToken(token, testNow); err != nil {
			t.Fatalf("typ %q: %v", typ, err)
		}
	}
	for _, typ := range []any{"JWT", nil} {
		token := signer.sign(t, signer.header("typ", typ), testClaims())
		if _, err := typed.VerifyAccessToken(token, testNow); !errors.Is(err, ErrType) {
			t.Fatalf("typ %v: want %v, got %v", typ, ErrType, err)
		}
		if _, err := untyped.VerifyAccessToken(token, testNow); err != nil {
			t.Fatalf("typ %v with UntypedAccessTokens: %v", typ, err)
		}
		if _, err := typed.Verify(token, testNow); err != nil {
			t.Fatalf("typ %v is fine outside VerifyAccessToken: %v", typ, err)
		}
	}
}

// nonStrict sets the unused low bits of the last base64url character, which
// a non-strict decoder ignores.
func nonStrict(t *testing.T, encoded string) string {
	t.Helper()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := strings.IndexByte(alphabet, encoded[len(encoded)-1])
	if last < 0 || last&1 != 0 {
		t.Fatalf("unexpected last character in %q", encoded)
	}
	return encoded[:len(encoded)-1] + string(alphabet[last|1])
}

// widenECDSA turns a 64-byte ES256 signature r||s into r||0x00||s. Read
// with the wrong split, s keeps its value, so only the length check
// refuses it.
func widenECDSA(t *testing.T, encoded string) string {
	t.Helper()
	signature, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(signature) != 64 {
		t.Fatalf("not an ES256 signature: %v", err)
	}
	wide := append(append(append([]byte{}, signature[:32]...), 0), signature[32:]...)
	return base64.RawURLEncoding.EncodeToString(wide)
}

func TestVerifyKeyTypeMismatch(t *testing.T) {
	rsaSigner := newTestSigner(t, "RS256", "k1")
	ecSigner := newTestSigner(t, "ES384", "k1")
	verifier := mustVerifier(t, Issuer{Issuer: testIssuer, Audience: testAudience,
		Algorithms: []string{"RS256", "ES256"}, Keys: []JWK{ecSigner.jwk(),
			{KeyID: "k1", Key: newTestSigner(t, "EdDSA", "k1").jwk().Key}}})
	for name, token := range map[string]string{
		"RS256 token": rsaSigner.token(t, testClaims()),
		"ES256 header on a P-384 signature": ecSigner.sign(t, ecSigner.header("alg", "ES256"),
			testClaims()),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := verifier.Verify(token, testNow); !errors.Is(err, ErrSignature) {
				t.Fatalf("want %v, got %v", ErrSignature, err)
			}
		})
	}
}

// A key whose "alg" is RS256 must not verify a PS256 token (RFC 7517 §4.4).
func TestVerifyKeyAlgorithmRestricts(t *testing.T) {
	signer := newTestSigner(t, "PS256", "k1")
	key := signer.jwk()
	key.Algorithm = "RS256"
	verifier := mustVerifier(t, Issuer{Issuer: testIssuer, Audience: testAudience,
		Algorithms: []string{"RS256", "PS256"}, Keys: []JWK{key}})
	if _, err := verifier.Verify(signer.token(t, testClaims()), testNow); !errors.Is(err,
		ErrSignature) {
		t.Fatalf("want %v, got %v", ErrSignature, err)
	}
}

// Two issuers with their own keys: a token from one must not verify with
// the keys of the other even if it names the other as iss.
func TestVerifyKeysAreScopedToIssuer(t *testing.T) {
	first := newTestSigner(t, "EdDSA", "first")
	second := newTestSigner(t, "EdDSA", "second")
	verifier := mustVerifier(t,
		Issuer{Issuer: testIssuer, Audience: testAudience, Algorithms: []string{"EdDSA"},
			Keys: []JWK{first.jwk()}},
		Issuer{Issuer: "https://second.example", Audience: testAudience,
			Algorithms: []string{"EdDSA"}, Keys: []JWK{second.jwk()}})
	forged := second.sign(t, second.header("kid", nil), testClaims())
	if _, err := verifier.Verify(forged, testNow); !errors.Is(err, ErrSignature) {
		t.Fatalf("want %v, got %v", ErrSignature, err)
	}
	claims, err := verifier.Verify(second.token(t, testClaims("iss", "https://second.example")),
		testNow)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if claims.Issuer != "https://second.example" {
		t.Fatalf("wrong issuer: %q", claims.Issuer)
	}
}

func TestNewVerifierRefusals(t *testing.T) {
	key := newTestSigner(t, "EdDSA", "k1").jwk()
	good := Issuer{Issuer: testIssuer, Audience: testAudience, Algorithms: []string{"EdDSA"},
		Keys: []JWK{key}}
	change := func(edit func(*Issuer)) []Issuer {
		issuer := good
		edit(&issuer)
		return []Issuer{issuer}
	}
	cases := map[string][]Issuer{
		"no issuer":         nil,
		"empty iss":         change(func(issuer *Issuer) { issuer.Issuer = "" }),
		"empty audience":    change(func(issuer *Issuer) { issuer.Audience = "" }),
		"no algorithm":      change(func(issuer *Issuer) { issuer.Algorithms = nil }),
		"alg none":          change(func(issuer *Issuer) { issuer.Algorithms = []string{"none"} }),
		"alg HS256":         change(func(issuer *Issuer) { issuer.Algorithms = []string{"HS256"} }),
		"no key":            change(func(issuer *Issuer) { issuer.Keys = nil }),
		"key without value": change(func(issuer *Issuer) { issuer.Keys = []JWK{{KeyID: "k"}} }),
		"RSA 1024 bits": change(func(issuer *Issuer) {
			modulus := new(big.Int).Lsh(big.NewInt(1), 1023)
			issuer.Keys = []JWK{{Key: &rsa.PublicKey{N: modulus, E: 65537}}}
		}),
		"RSA even exponent": change(func(issuer *Issuer) {
			modulus := new(big.Int).Lsh(big.NewInt(1), 2047)
			issuer.Keys = []JWK{{Key: &rsa.PublicKey{N: modulus, E: 4}}}
		}),
		"nil RSA key": change(func(issuer *Issuer) {
			issuer.Keys = []JWK{{Key: (*rsa.PublicKey)(nil)}}
		}),
		"EC P-224": change(func(issuer *Issuer) {
			private, _ := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
			issuer.Keys = []JWK{{Key: private.Public()}}
		}),
		"Ed25519 31 bytes": change(func(issuer *Issuer) {
			issuer.Keys = []JWK{{Key: ed25519.PublicKey(make([]byte, 31))}}
		}),
		"HMAC secret as key": change(func(issuer *Issuer) {
			issuer.Keys = []JWK{{Key: []byte("secret")}}
		}),
		"empty type":        change(func(issuer *Issuer) { issuer.Types = []string{""} }),
		"same issuer twice": {good, good},
		"too many issuers":  slices.Repeat([]Issuer{good}, IssuersMax+1),
		"too many keys": change(func(issuer *Issuer) {
			issuer.Keys = slices.Repeat([]JWK{key}, KeysMax+1)
		}),
	}
	for name, issuers := range cases {
		t.Run(name, func(t *testing.T) {
			verifier, err := NewVerifier(issuers)
			if err == nil || verifier != nil {
				t.Fatalf("want a refusal, got %v, %v", verifier, err)
			}
		})
	}
}

// The verifier keeps its own copy of the issuer list.
func TestNewVerifierCopiesIssuers(t *testing.T) {
	signer := newTestSigner(t, "EdDSA", "k1")
	issuers := []Issuer{{Issuer: testIssuer, Audience: testAudience,
		Algorithms: []string{"EdDSA"}, Keys: []JWK{signer.jwk()}}}
	verifier := mustVerifier(t, issuers...)
	issuers[0].Algorithms[0] = "ES256"
	issuers[0].Audience = "changed"
	if _, err := verifier.Verify(signer.token(t, testClaims()), testNow); err != nil {
		t.Fatalf("Verify after the caller changed its slice: %v", err)
	}
}

func FuzzVerify(f *testing.F) {
	signer := newTestSigner(f, "EdDSA", "k1")
	verifier := testVerifier(f, signer)
	f.Add(signer.token(f, testClaims()))
	f.Add(signer.token(f, testClaims("aud", []string{"a", testAudience}, "nbf", 1)))
	f.Add(signer.token(f, testClaims("exp", 1)))
	f.Add(signer.sign(f, `{"alg":"EdDSA","alg":"none"}`, testClaims()))
	f.Add(signer.sign(f, signer.header("typ", "at+jwt"), testClaims()))
	f.Add("e30.e30.")
	f.Add("..")
	f.Fuzz(func(t *testing.T, token string) {
		claims, err := verifier.Verify(token, testNow)
		if err != nil {
			if claims != nil {
				t.Fatal("refusal returned claims")
			}
			return
		}
		if claims.Issuer != testIssuer || claims.Subject == "" {
			t.Fatalf("accepted claims without issuer or subject: %+v", claims)
		}
		if !slices.Contains(claims.Audience, testAudience) {
			t.Fatalf("accepted a token for another audience: %+v", claims.Audience)
		}
		if !testNow.Before(claims.Expiry.Add(ClockSkew)) {
			t.Fatalf("accepted an expired token: %v", claims.Expiry)
		}
		access, err := verifier.VerifyAccessToken(token, testNow)
		if err == nil && access.Type != "application/at+jwt" {
			t.Fatalf("accepted an access token typed %q", access.Type)
		}
	})
}

// BenchmarkVerify reports allocations on the verify path. See the open work
// in docs/design.md.
func BenchmarkVerify(b *testing.B) {
	signer := newTestSigner(b, "ES256", "k1")
	verifier := testVerifier(b, signer)
	token := signer.token(b, testClaims("exp", testNow.Add(time.Hour).Unix()))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := verifier.Verify(token, testNow); err != nil {
			b.Fatal(err)
		}
	}
}
