package jwt

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func jwksDocument(t testing.TB, members ...map[string]any) []byte {
	t.Helper()
	document, err := json.Marshal(map[string]any{"keys": members})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return document
}

// A JWK Set parsed by ParseJWKS verifies tokens from each key type.
func TestParseJWKSRoundTrip(t *testing.T) {
	signers := []testSigner{
		newTestSigner(t, "RS256", "rsa"),
		newTestSigner(t, "ES384", "ec"),
		newTestSigner(t, "EdDSA", "okp"),
	}
	members := []map[string]any{}
	for _, signer := range signers {
		members = append(members, signer.jwkJSON())
	}
	keys, err := ParseJWKS(jwksDocument(t, members...))
	if err != nil {
		t.Fatalf("ParseJWKS: %v", err)
	}
	if len(keys) != len(signers) {
		t.Fatalf("want %d keys, got %d", len(signers), len(keys))
	}
	verifier := mustVerifier(t, Issuer{Issuer: testIssuer, Audience: testAudience,
		Algorithms: []string{"RS256", "ES384", "EdDSA"}, Keys: keys})
	for _, signer := range signers {
		claims, err := verifier.Verify(signer.token(t, testClaims()), testNow)
		if err != nil {
			t.Fatalf("%s: %v", signer.keyID, err)
		}
		if claims.KeyID != signer.keyID {
			t.Fatalf("verified with %q, want %q", claims.KeyID, signer.keyID)
		}
	}
}

// RFC 7517 §5: keys that cannot be used are skipped, not fatal.
func TestParseJWKSSkips(t *testing.T) {
	good := newTestSigner(t, "EdDSA", "good").jwkJSON()
	members := []map[string]any{
		{"kty": "oct-future", "kid": "unknown type"},
		with(good, "kid", "encryption", "use", "enc"),
		with(good, "kid", "no verify", "key_ops", []string{"sign"}),
		with(good, "kid", "other alg", "alg", "HS256"),
		with(good, "kid", "X25519", "crv", "X25519"),
		with(newTestSigner(t, "ES256", "secp256k1").jwkJSON(), "crv", "secp256k1"),
		good,
	}
	keys, err := ParseJWKS(jwksDocument(t, members...))
	if err != nil {
		t.Fatalf("ParseJWKS: %v", err)
	}
	if len(keys) != 1 || keys[0].KeyID != "good" {
		t.Fatalf("want only the good key, got %+v", keys)
	}
}

func TestParseJWKSRefusals(t *testing.T) {
	ed := newTestSigner(t, "EdDSA", "ed").jwkJSON()
	ec := newTestSigner(t, "ES256", "ec").jwkJSON()
	rsaKey := newTestSigner(t, "RS256", "rsa").jwkJSON()
	encode := base64.RawURLEncoding.EncodeToString
	many := make([]map[string]any, KeysMax+1)
	for index := range many {
		many[index] = ed
	}
	ecPoint, _ := base64.RawURLEncoding.DecodeString(ec["y"].(string))
	ecPoint[len(ecPoint)-1] ^= 1
	rsaModulus, _ := base64.RawURLEncoding.DecodeString(rsaKey["n"].(string))
	cases := map[string][]byte{
		"not JSON":              []byte("{"),
		"not an object":         []byte("[]"),
		"no keys":               []byte(`{}`),
		"keys not an array":     []byte(`{"keys":{}}`),
		"key not an object":     []byte(`{"keys":["x"]}`),
		"duplicate member":      []byte(`{"keys":[],"keys":[]}`),
		"only skipped keys":     jwksDocument(t, with(ed, "use", "enc")),
		"empty":                 jwksDocument(t),
		"too many keys":         jwksDocument(t, many...),
		"private Ed25519":       jwksDocument(t, with(ed, "d", encode(make([]byte, 32)))),
		"symmetric key":         jwksDocument(t, map[string]any{"kty": "oct", "k": "c2VjcmV0"}),
		"RSA private factor":    jwksDocument(t, with(rsaKey, "p", "AQ")),
		"kid not a string":      jwksDocument(t, with(ed, "kid", 1)),
		"key_ops not an array":  jwksDocument(t, with(ed, "key_ops", "verify")),
		"Ed25519 short":         jwksDocument(t, with(ed, "x", encode(make([]byte, 31)))),
		"Ed25519 padded x":      jwksDocument(t, with(ed, "x", ed["x"].(string)+"=")),
		"Ed25519 no x":          jwksDocument(t, with(ed, "x", nil)),
		"EC short coordinate":   jwksDocument(t, with(ec, "x", encode(make([]byte, 31)))),
		"EC point off curve":    jwksDocument(t, with(ec, "y", encode(ecPoint))),
		"EC alg of other curve": jwksDocument(t, with(ec, "alg", "ES384")),
		"RSA 1024 bits": jwksDocument(t, with(rsaKey, "n",
			encode(append([]byte{0x80}, make([]byte, 127)...)))),
		"RSA leading zero": jwksDocument(t, with(rsaKey, "n",
			encode(append([]byte{0}, rsaModulus...)))),
		"RSA even exponent":    jwksDocument(t, with(rsaKey, "e", encode([]byte{2}))),
		"RSA exponent 1":       jwksDocument(t, with(rsaKey, "e", encode([]byte{1}))),
		"RSA huge exponent":    jwksDocument(t, with(rsaKey, "e", encode(make([]byte, 5)))),
		"RSA alg on Ed25519":   jwksDocument(t, with(ed, "alg", "RS256")),
		"EdDSA alg on RSA":     jwksDocument(t, with(rsaKey, "alg", "EdDSA")),
		"invalid UTF-8 in kid": []byte("{\"keys\":[{\"kty\":\"OKP\",\"kid\":\"\xff\"}]}"),
	}
	cases["too large"] = jwksDocument(t, map[string]any{"x": strings.Repeat("a", JWKSBytesMax)})
	for name, document := range cases {
		t.Run(name, func(t *testing.T) {
			keys, err := ParseJWKS(document)
			if keys != nil {
				t.Fatalf("refused set returned keys: %+v", keys)
			}
			if !errors.Is(err, ErrJWKS) {
				t.Fatalf("want %v, got %v", ErrJWKS, err)
			}
		})
	}
}

func FuzzParseJWKS(f *testing.F) {
	f.Add(jwksDocument(f, newTestSigner(f, "EdDSA", "ed").jwkJSON()))
	f.Add(jwksDocument(f, newTestSigner(f, "ES256", "ec").jwkJSON()))
	f.Add(jwksDocument(f, newTestSigner(f, "RS256", "rsa").jwkJSON()))
	f.Add([]byte(`{"keys":[{"kty":"oct","k":""}],"keys":[]}`))
	f.Fuzz(func(t *testing.T, document []byte) {
		keys, err := ParseJWKS(document)
		if err != nil {
			if keys != nil {
				t.Fatal("refusal returned keys")
			}
			if !errors.Is(err, ErrJWKS) {
				t.Fatalf("refusal does not wrap ErrJWKS: %v", err)
			}
			return
		}
		if len(keys) == 0 || len(keys) > KeysMax {
			t.Fatalf("accepted %d keys", len(keys))
		}
		for _, key := range keys {
			if key.Key == nil {
				t.Fatalf("accepted a key without a public key: %+v", key)
			}
			if key.Algorithm != "" && !algorithmFitsKey(key.Algorithm, key.Key) {
				t.Fatalf("accepted alg %q for %T", key.Algorithm, key.Key)
			}
		}
	})
}
