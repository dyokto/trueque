package jwt

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
)

// PublicJWK is a signing key as published in a JWK Set (RFC 7517 §4). It
// has no private members, so one cannot be published by mistake.
type PublicJWK struct {
	KeyType   string `json:"kty"`
	Use       string `json:"use"`
	KeyID     string `json:"kid"`
	Algorithm string `json:"alg"`
	Curve     string `json:"crv"`
	X         string `json:"x"`
	Y         string `json:"y,omitempty"`
}

// Signer signs the tokens this server issues. It is safe for concurrent use.
type Signer struct {
	private crypto.Signer
	public  PublicJWK
}

// ParseSigner reads one PKCS #8 private key in PEM. A P-256 key signs with
// ES256 (RFC 7518 §3.4) and an Ed25519 key with EdDSA (RFC 8037 §3.1). The
// "kid" is the RFC 7638 thumbprint, so it changes with the key.
func ParseSigner(document []byte) (*Signer, error) {
	block, rest := pem.Decode(document)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("not a PEM \"PRIVATE KEY\" (PKCS #8)")
	}
	if next, _ := pem.Decode(rest); next != nil {
		return nil, errors.New("more than one PEM block")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse PKCS #8 key: %w", err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	signer := &Signer{}
	switch private := parsed.(type) {
	case ed25519.PrivateKey:
		public, _ := private.Public().(ed25519.PublicKey)
		signer.private = private
		signer.public = PublicJWK{KeyType: "OKP", Algorithm: "EdDSA", Curve: "Ed25519",
			X: encode(public)}
	case *ecdsa.PrivateKey:
		if private.Curve.Params().Name != "P-256" {
			return nil, errors.New("EC key is not on P-256")
		}
		point, err := private.PublicKey.Bytes()
		if err != nil {
			return nil, fmt.Errorf("encode EC public key: %w", err)
		}
		signer.private = private
		signer.public = PublicJWK{KeyType: "EC", Algorithm: "ES256", Curve: "P-256",
			X: encode(point[1:33]), Y: encode(point[33:])}
	default:
		return nil, fmt.Errorf("key type %T is not supported, want P-256 or Ed25519", parsed)
	}
	signer.public.Use = "sig"
	signer.public.KeyID = thumbprint(signer.public)
	return signer, nil
}

// thumbprint applies RFC 7638 §3: SHA-256 over the required members in
// lexicographic order without whitespace. For OKP they are in RFC 8037 §2.
func thumbprint(key PublicJWK) string {
	input := `{"crv":"` + key.Curve + `","kty":"` + key.KeyType + `","x":"` + key.X + `"`
	if key.KeyType == "EC" {
		input += `,"y":"` + key.Y + `"`
	}
	sum := sha256.Sum256([]byte(input + "}"))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// Public is the key to publish.
func (signer *Signer) Public() PublicJWK { return signer.public }

// Key is the public key in the form a Verifier takes.
func (signer *Signer) Key() JWK {
	return JWK{KeyID: signer.public.KeyID, Algorithm: signer.public.Algorithm,
		Key: signer.private.Public()}
}

// Sign returns claims as a JWS Compact Serialization (RFC 7515 §5.1) with
// the given "typ".
func (signer *Signer) Sign(mediaType string, claims any) (string, error) {
	header, err := json.Marshal(struct {
		Algorithm string `json:"alg"`
		KeyID     string `json:"kid"`
		Type      string `json:"typ"`
	}{signer.public.Algorithm, signer.public.KeyID, mediaType})
	if err != nil {
		return "", fmt.Errorf("marshal header: %w", err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("marshal claims: %w", err)
	}
	encoding := base64.RawURLEncoding
	input := encoding.EncodeToString(header) + "." + encoding.EncodeToString(payload)
	var signature []byte
	switch private := signer.private.(type) {
	case ed25519.PrivateKey:
		signature = ed25519.Sign(private, []byte(input))
	case *ecdsa.PrivateKey:
		// RFC 7518 §3.4: R and S as fixed-size octets, not DER.
		sum := sha256.Sum256([]byte(input))
		r, s, err := ecdsa.Sign(rand.Reader, private, sum[:])
		if err != nil {
			return "", fmt.Errorf("sign: %w", err)
		}
		signature = make([]byte, 64)
		r.FillBytes(signature[:32])
		s.FillBytes(signature[32:])
	default:
		return "", fmt.Errorf("internal: signer holds a %T", signer.private)
	}
	return input + "." + encoding.EncodeToString(signature), nil
}
