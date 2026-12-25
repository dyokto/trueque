package jwt

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"testing"
)

func pemKey(t testing.TB, private any) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func TestSignVerifies(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, private := range map[string]any{"ES256": ec, "EdDSA": ed} {
		t.Run(name, func(t *testing.T) {
			signer, err := ParseSigner(pemKey(t, private))
			if err != nil {
				t.Fatalf("ParseSigner: %v", err)
			}
			// The published form must be one our own parser accepts.
			set, err := json.Marshal(map[string]any{"keys": []PublicJWK{signer.Public()}})
			if err != nil {
				t.Fatal(err)
			}
			keys, err := ParseJWKS(set)
			if err != nil {
				t.Fatalf("ParseJWKS: %v", err)
			}
			verifier, err := NewVerifier([]Issuer{{Issuer: testIssuer, Audience: testAudience,
				Algorithms: []string{name}, Keys: keys}})
			if err != nil {
				t.Fatal(err)
			}
			text, err := signer.Sign("at+jwt", testClaims())
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			claims, err := verifier.VerifyAccessToken(text, testNow)
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if claims.KeyID != signer.Public().KeyID || claims.Subject != "alice" {
				t.Fatalf("claims = %+v", claims)
			}
			tampered := text[:len(text)-4] + "AAAA"
			if _, err := verifier.Verify(tampered, testNow); !errors.Is(err, ErrSignature) {
				t.Fatalf("tampered token: %v", err)
			}
		})
	}
}

// The key and thumbprint are the example of RFC 8037 appendix A.3.
func TestThumbprintRFC8037(t *testing.T) {
	key := PublicJWK{KeyType: "OKP", Curve: "Ed25519",
		X: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}
	if got, want := thumbprint(key), "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"; got != want {
		t.Fatalf("thumbprint = %s, want %s", got, want)
	}
}

func TestParseSignerRefusals(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := testRSAKey()
	if err != nil {
		t.Fatal(err)
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	good := pemKey(t, ed)
	for name, document := range map[string][]byte{
		"empty":      nil,
		"not PEM":    []byte("key"),
		"P-384":      pemKey(t, p384),
		"RSA":        pemKey(t, rsaKey),
		"two blocks": append(append([]byte{}, good...), good...),
		"not PKCS8":  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}}),
		"certificate": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE",
			Bytes: []byte{1}}),
	} {
		if _, err := ParseSigner(document); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
