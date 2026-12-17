package jwt

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"math/big"
	"sync"
	"testing"
	"time"
)

const (
	testIssuer   = "https://issuer.example.com"
	testAudience = "https://trueque.example.com"
)

var testNow = time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)

// testSigner signs test tokens with one key.
type testSigner struct {
	algorithm string
	keyID     string
	private   crypto.Signer
}

// newTestSigner makes a signer for algorithm. Ed25519 keys come from a
// fixed seed so fuzz seeds stay stable; the others are generated.
func newTestSigner(t testing.TB, algorithm, keyID string) testSigner {
	t.Helper()
	signer := testSigner{algorithm: algorithm, keyID: keyID}
	var err error
	switch algorithm {
	case "EdDSA", "Ed25519":
		seed := sha256.Sum256([]byte("trueque test key " + keyID))
		signer.private = ed25519.NewKeyFromSeed(seed[:])
	case "ES256":
		signer.private, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ES384":
		signer.private, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "ES512":
		signer.private, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	default:
		signer.private, err = testRSAKey()
	}
	if err != nil {
		t.Fatalf("generate %s key: %v", algorithm, err)
	}
	return signer
}

// testRSAKey generates one RSA key for the whole test binary: generating a
// 2048-bit key per test takes seconds under -race.
var testRSAKey = sync.OnceValues(func() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 2048)
})

func (signer testSigner) jwk() JWK {
	return JWK{KeyID: signer.keyID, Algorithm: signer.algorithm, Key: signer.private.Public()}
}

// jwkJSON is the public key as a JWK (RFC 7518 §6, RFC 8037 §2).
func (signer testSigner) jwkJSON() map[string]any {
	encode := base64.RawURLEncoding.EncodeToString
	member := map[string]any{"kid": signer.keyID, "alg": signer.algorithm, "use": "sig"}
	switch public := signer.private.Public().(type) {
	case ed25519.PublicKey:
		member["kty"], member["crv"], member["x"] = "OKP", "Ed25519", encode(public)
	case *ecdsa.PublicKey:
		point, _ := public.Bytes()
		size := (len(point) - 1) / 2
		member["kty"], member["crv"] = "EC", public.Curve.Params().Name
		member["x"], member["y"] = encode(point[1:1+size]), encode(point[1+size:])
	case *rsa.PublicKey:
		member["kty"], member["n"] = "RSA", encode(public.N.Bytes())
		member["e"] = encode(big.NewInt(int64(public.E)).Bytes())
	}
	return member
}

func encodeSegment(t testing.TB, value any) string {
	t.Helper()
	if raw, ok := value.(string); ok {
		return base64.RawURLEncoding.EncodeToString([]byte(raw))
	}
	document, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(document)
}

// sign returns a compact JWS. header and claims may be maps, or strings
// sent as they are so that malformed JSON can be signed.
func (signer testSigner) sign(t testing.TB, header, claims any) string {
	t.Helper()
	input := encodeSegment(t, header) + "." + encodeSegment(t, claims)
	return input + "." + base64.RawURLEncoding.EncodeToString(signer.signature(t, []byte(input)))
}

func (signer testSigner) signature(t testing.TB, input []byte) []byte {
	t.Helper()
	switch private := signer.private.(type) {
	case ed25519.PrivateKey:
		return ed25519.Sign(private, input)
	case *ecdsa.PrivateKey:
		_, sum := digest(signer.algorithm, input)
		r, s, err := ecdsa.Sign(rand.Reader, private, sum)
		if err != nil {
			t.Fatalf("sign: %v", err)
		}
		size := ecdsaSize(signer.algorithm)
		out := make([]byte, 2*size)
		r.FillBytes(out[:size])
		s.FillBytes(out[size:])
		return out
	case *rsa.PrivateKey:
		hash, sum := digest(signer.algorithm, input)
		var out []byte
		var err error
		if signer.algorithm[0] == 'P' {
			options := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}
			out, err = rsa.SignPSS(rand.Reader, private, hash, sum, options)
		} else {
			out, err = rsa.SignPKCS1v15(rand.Reader, private, hash, sum)
		}
		if err != nil {
			t.Fatalf("sign: %v", err)
		}
		return out
	}
	t.Fatalf("no signer for %T", signer.private)
	return nil
}

func (signer testSigner) header(extra ...any) map[string]any {
	return with(map[string]any{"alg": signer.algorithm, "typ": "JWT", "kid": signer.keyID},
		extra...)
}

func (signer testSigner) token(t testing.TB, claims map[string]any) string {
	t.Helper()
	return signer.sign(t, signer.header(), claims)
}

// testClaims are valid at testNow.
func testClaims(extra ...any) map[string]any {
	return with(map[string]any{
		"iss": testIssuer,
		"sub": "alice",
		"aud": testAudience,
		"iat": testNow.Add(-time.Minute).Unix(),
		"exp": testNow.Add(5 * time.Minute).Unix(),
	}, extra...)
}

// with returns a copy of base with the pairs set; a nil value deletes.
func with(base map[string]any, pairs ...any) map[string]any {
	out := maps.Clone(base)
	for index := 0; index+1 < len(pairs); index += 2 {
		name, _ := pairs[index].(string)
		if pairs[index+1] == nil {
			delete(out, name)
			continue
		}
		out[name] = pairs[index+1]
	}
	return out
}

func testVerifier(t testing.TB, signers ...testSigner) *Verifier {
	t.Helper()
	issuer := Issuer{Issuer: testIssuer, Audience: testAudience}
	for _, signer := range signers {
		issuer.Algorithms = append(issuer.Algorithms, signer.algorithm)
		issuer.Keys = append(issuer.Keys, signer.jwk())
	}
	verifier, err := NewVerifier([]Issuer{issuer})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	return verifier
}
