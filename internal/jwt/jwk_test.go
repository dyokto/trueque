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
// RFC 7517 §5: a key that cannot be used is skipped, not fatal. trueque
// skips malformed and out-of-range keys the same way.
func TestParseJWKSSkips(t *testing.T) {
	good := newTestSigner(t, "EdDSA", "good").jwkJSON()
	ed := newTestSigner(t, "EdDSA", "ed").jwkJSON()
	ec := newTestSigner(t, "ES256", "ec").jwkJSON()
	rsaKey := newTestSigner(t, "RS256", "rsa").jwkJSON()
	encode := base64.RawURLEncoding.EncodeToString
	ecPoint, _ := base64.RawURLEncoding.DecodeString(ec["y"].(string))
	ecPoint[len(ecPoint)-1] ^= 1
	rsaModulus, _ := base64.RawURLEncoding.DecodeString(rsaKey["n"].(string))
	skipped := map[string]map[string]any{
		"unknown type":           {"kty": "oct-future"},
		"no kty":                 with(ed, "kty", nil),
		"encryption key":         with(ed, "use", "enc"),
		"key_ops without verify": with(ed, "key_ops", []string{"sign"}),
		"unsupported alg":        with(ed, "alg", "HS256"),
		"X25519":                 with(ed, "crv", "X25519"),
		"secp256k1":              with(ec, "crv", "secp256k1"),
		"Ed25519 short":          with(ed, "x", encode(make([]byte, 31))),
		"Ed25519 padded x":       with(ed, "x", ed["x"].(string)+"="),
		"Ed25519 no x":           with(ed, "x", nil),
		"EC short coordinate":    with(ec, "x", encode(make([]byte, 31))),
		"EC point off curve":     with(ec, "y", encode(ecPoint)),
		"EC alg of other curve":  with(ec, "alg", "ES384"),
		"RSA 1024 bits": with(rsaKey, "n",
			encode(append([]byte{0x80}, make([]byte, 127)...))),
		"RSA leading zero":   with(rsaKey, "n", encode(append([]byte{0}, rsaModulus...))),
		"RSA even exponent":  with(rsaKey, "e", encode([]byte{2})),
		"RSA exponent 1":     with(rsaKey, "e", encode([]byte{1})),
		"RSA huge exponent":  with(rsaKey, "e", encode([]byte{1, 0, 0, 0, 1})),
		"RSA alg on Ed25519": with(ed, "alg", "RS256"),
		"EdDSA alg on RSA":   with(rsaKey, "alg", "EdDSA"),
	}
	for name, member := range skipped {
		t.Run(name, func(t *testing.T) {
			keys, err := ParseJWKS(jwksDocument(t, member, good))
			if err != nil {
				t.Fatalf("ParseJWKS: %v", err)
			}
			if len(keys) != 1 || keys[0].KeyID != "good" {
				t.Fatalf("want only the good key, got %+v", keys)
			}
			if _, err := ParseJWKS(jwksDocument(t, member)); !errors.Is(err, ErrJWKS) {
				t.Fatalf("a set with only this key must be refused, got %v", err)
			}
		})
	}
}

// Private key material and members of the wrong JSON type refuse the
// whole set: they mean the set is not what the operator thinks it is.
func TestParseJWKSRefusals(t *testing.T) {
	ed := newTestSigner(t, "EdDSA", "ed").jwkJSON()
	rsaKey := newTestSigner(t, "RS256", "rsa").jwkJSON()
	encode := base64.RawURLEncoding.EncodeToString
	many := make([]map[string]any, KeysMax+1)
	for index := range many {
		many[index] = ed
	}
	cases := map[string][]byte{
		"not JSON":             []byte("{"),
		"not an object":        []byte("[]"),
		"no keys":              []byte(`{}`),
		"keys not an array":    []byte(`{"keys":{}}`),
		"key not an object":    []byte(`{"keys":["x"]}`),
		"duplicate member":     []byte(`{"keys":[],"keys":[]}`),
		"empty":                jwksDocument(t),
		"too many keys":        jwksDocument(t, many...),
		"private Ed25519":      jwksDocument(t, ed, with(ed, "d", encode(make([]byte, 32)))),
		"symmetric key":        jwksDocument(t, ed, map[string]any{"kty": "oct", "k": "c2VjcmV0"}),
		"RSA private factor":   jwksDocument(t, ed, with(rsaKey, "p", "AQ")),
		"kid not a string":     jwksDocument(t, ed, with(ed, "kid", 1)),
		"x not a string":       jwksDocument(t, ed, with(ed, "x", 1)),
		"n not a string":       jwksDocument(t, ed, with(rsaKey, "n", []any{})),
		"key_ops not an array": jwksDocument(t, ed, with(ed, "key_ops", "verify")),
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
