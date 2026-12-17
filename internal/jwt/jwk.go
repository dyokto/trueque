package jwt

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"slices"
)

// Bounds on a JWK Set. RSA keys over 8192 bits make each verification slow
// enough to matter, and keys under 2048 bits are refused (RFC 7518 §3.3).
const (
	JWKSBytesMax      = 64 * 1024
	KeysMax           = 32
	rsaModulusBitsMin = 2048
	rsaModulusBitsMax = 8192
)

// ErrJWKS is wrapped by every error ParseJWKS returns.
var ErrJWKS = errors.New("unusable JWK Set")

// JWK is a public key from a JWK Set (RFC 7517 §4).
type JWK struct {
	KeyID string
	// Algorithm is the key's "alg" (RFC 7517 §4.4). Empty means any
	// algorithm the key type fits.
	Algorithm string
	Key       crypto.PublicKey
}

// ParseJWKS parses a JWK Set (RFC 7517 §5). Keys of a type or curve this
// package does not verify with are skipped, as RFC 7517 §5 says; keys that
// are not for signature verification are skipped too. A set with no key
// left, or with a private key in it, is refused.
func ParseJWKS(document []byte) ([]JWK, error) {
	if len(document) > JWKSBytesMax {
		return nil, fmt.Errorf("%w: over %d bytes", ErrJWKS, JWKSBytesMax)
	}
	set, err := decodeObject(document)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrJWKS, err)
	}
	members, ok := set["keys"].([]any)
	if !ok {
		return nil, fmt.Errorf("%w: no \"keys\" array", ErrJWKS)
	}
	if len(members) > KeysMax {
		return nil, fmt.Errorf("%w: more than %d keys", ErrJWKS, KeysMax)
	}
	keys := make([]JWK, 0, len(members))
	for index, member := range members {
		object, ok := member.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: keys[%d] is not an object", ErrJWKS, index)
		}
		key, err := parseJWK(object)
		if err != nil {
			return nil, fmt.Errorf("%w: keys[%d]: %w", ErrJWKS, index, err)
		}
		if key.Key != nil {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w: no RSA, EC P-256/P-384/P-521 or Ed25519 signing key", ErrJWKS)
	}
	return keys, nil
}

// parseJWK returns a JWK with a nil Key for a key it skips.
func parseJWK(object map[string]any) (JWK, error) {
	// RFC 7517 §4 makes these members strings; a wrong type is an error.
	members := map[string]string{}
	for _, name := range []string{"kty", "kid", "alg", "use", "crv"} {
		if value, present := object[name]; present {
			text, ok := value.(string)
			if !ok {
				return JWK{}, fmt.Errorf("%q is not a string", name)
			}
			members[name] = text
		}
	}
	// A JWK Set given to a verifier holds public keys only. "d" is the
	// private part of RSA, EC and OKP keys (RFC 7518 §6.3.2.1, §6.2.2.1,
	// RFC 8037 §2); "k" is a symmetric key (RFC 7518 §6.4.1).
	for _, name := range []string{"d", "p", "q", "k"} {
		if _, present := object[name]; present {
			return JWK{}, fmt.Errorf("has private or symmetric key material (%q)", name)
		}
	}
	usable, err := parseJWKUse(object, members["use"])
	if err != nil || !usable {
		return JWK{}, err
	}
	key := JWK{KeyID: members["kid"], Algorithm: members["alg"]}
	if key.Algorithm != "" && !Supported(key.Algorithm) {
		return JWK{}, nil
	}
	switch members["kty"] {
	case "RSA":
		key.Key, err = parseJWKRSA(object)
	case "EC":
		key.Key, err = parseJWKEC(object, members["crv"])
	case "OKP":
		key.Key, err = parseJWKOKP(object, members["crv"])
	}
	if err != nil {
		return JWK{}, err
	}
	if key.Key != nil && key.Algorithm != "" && !algorithmFitsKey(key.Algorithm, key.Key) {
		return JWK{}, fmt.Errorf("alg %q does not fit the key type", key.Algorithm)
	}
	return key, nil
}

// parseJWKUse reports whether the key may verify signatures: "use" is
// absent or "sig" (RFC 7517 §4.2), and "key_ops", if present, contains
// "verify" (RFC 7517 §4.3).
func parseJWKUse(object map[string]any, use string) (bool, error) {
	if use != "" && use != "sig" {
		return false, nil
	}
	value, present := object["key_ops"]
	if !present {
		return true, nil
	}
	list, ok := value.([]any)
	if !ok {
		return false, errors.New("\"key_ops\" is not an array")
	}
	return slices.Contains(list, any("verify")), nil
}

func jwkBytes(object map[string]any, name string) ([]byte, error) {
	text, ok := object[name].(string)
	if !ok {
		return nil, fmt.Errorf("%q is missing or not a string", name)
	}
	value, err := base64.RawURLEncoding.Strict().DecodeString(text)
	if err != nil {
		return nil, fmt.Errorf("%q is not unpadded base64url", name)
	}
	return value, nil
}

// parseJWKRSA reads n and e (RFC 7518 §6.3.1).
func parseJWKRSA(object map[string]any) (crypto.PublicKey, error) {
	modulus, err := jwkBytes(object, "n")
	if err != nil {
		return nil, err
	}
	exponent, err := jwkBytes(object, "e")
	if err != nil {
		return nil, err
	}
	// n and e are Base64urlUInt (RFC 7518 §2): big-endian, no leading zero.
	if len(modulus) == 0 || modulus[0] == 0 || len(exponent) == 0 || exponent[0] == 0 {
		return nil, errors.New("RSA n or e has a leading zero or is empty")
	}
	if len(exponent) > 4 {
		return nil, errors.New("RSA exponent is over 32 bits")
	}
	key := &rsa.PublicKey{N: new(big.Int).SetBytes(modulus)}
	key.E = int(new(big.Int).SetBytes(exponent).Int64())
	bits := key.N.BitLen()
	if bits < rsaModulusBitsMin || bits > rsaModulusBitsMax {
		return nil, fmt.Errorf("RSA key is %d bits, want %d to %d", bits,
			rsaModulusBitsMin, rsaModulusBitsMax)
	}
	if key.E < 3 || key.E%2 == 0 {
		return nil, errors.New("RSA exponent is not an odd number of at least 3")
	}
	return key, nil
}

// parseJWKEC reads crv, x and y (RFC 7518 §6.2.1). Unknown curves are skipped.
func parseJWKEC(object map[string]any, curveName string) (crypto.PublicKey, error) {
	curve, size := curveByName(curveName)
	if curve == nil {
		return nil, nil
	}
	x, err := jwkBytes(object, "x")
	if err != nil {
		return nil, err
	}
	y, err := jwkBytes(object, "y")
	if err != nil {
		return nil, err
	}
	// RFC 7518 §6.2.1.2 and §6.2.1.3: each coordinate is the full size of
	// the curve's field.
	if len(x) != size || len(y) != size {
		return nil, fmt.Errorf("EC coordinates must be %d bytes for %s", size, curveName)
	}
	point := make([]byte, 0, 1+2*size)
	point = append(append(append(point, 4), x...), y...)
	key, err := ecdsa.ParseUncompressedPublicKey(curve, point)
	if err != nil {
		return nil, errors.New("EC point is not on the curve")
	}
	return key, nil
}

func curveByName(name string) (elliptic.Curve, int) {
	switch name {
	case "P-256":
		return elliptic.P256(), 32
	case "P-384":
		return elliptic.P384(), 48
	case "P-521":
		return elliptic.P521(), 66
	}
	return nil, 0
}

// parseJWKOKP reads an Ed25519 key (RFC 8037 §2). Other OKP curves are skipped.
func parseJWKOKP(object map[string]any, curveName string) (crypto.PublicKey, error) {
	if curveName != "Ed25519" {
		return nil, nil
	}
	x, err := jwkBytes(object, "x")
	if err != nil {
		return nil, err
	}
	if len(x) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("Ed25519 key must be %d bytes", ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(x), nil
}
