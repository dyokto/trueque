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

// errSkip marks a JWK that is left out of the set instead of refusing it.
var errSkip = errors.New("key skipped")

// JWK is a public key from a JWK Set (RFC 7517 §4).
type JWK struct {
	KeyID string
	// Algorithm is the key's "alg" (RFC 7517 §4.4). Empty means any
	// algorithm the key type fits.
	Algorithm string
	Key       crypto.PublicKey
}

// ParseJWKS parses a JWK Set (RFC 7517 §5). A key this package cannot use
// is skipped: an unknown type or curve, as RFC 7517 §5 says, but also one
// that is not for signature verification, is malformed, or is out of range
// (an RSA key under 2048 bits, an EC point off its curve). The set is
// refused when a member has the wrong JSON type, when it holds private or
// symmetric key material, or when no key is left.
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
		if errors.Is(err, errSkip) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%w: keys[%d]: %w", ErrJWKS, index, err)
		}
		keys = append(keys, key)
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w: no usable RSA, EC P-256/P-384/P-521 or Ed25519 signing key",
			ErrJWKS)
	}
	return keys, nil
}

// parseJWK returns an error wrapping errSkip for a key it leaves out.
func parseJWK(object map[string]any) (JWK, error) {
	members, err := parseJWKMembers(object)
	if err != nil {
		return JWK{}, err
	}
	usable, err := parseJWKUse(object, members["use"])
	if err != nil {
		return JWK{}, err
	}
	if !usable {
		return JWK{}, fmt.Errorf("%w: not for verification", errSkip)
	}
	key := JWK{KeyID: members["kid"], Algorithm: members["alg"]}
	if key.Algorithm != "" && !Supported(key.Algorithm) {
		return JWK{}, fmt.Errorf("%w: alg is not supported", errSkip)
	}
	switch members["kty"] {
	case "RSA":
		key.Key, err = parseJWKRSA(object)
	case "EC":
		key.Key, err = parseJWKEC(object, members["crv"])
	case "OKP":
		key.Key, err = parseJWKOKP(object, members["crv"])
	default:
		return JWK{}, fmt.Errorf("%w: kty is not supported", errSkip)
	}
	if err != nil {
		return JWK{}, err
	}
	if err := checkKey(key.Key); err != nil {
		return JWK{}, fmt.Errorf("%w: %w", errSkip, err)
	}
	if key.Algorithm != "" && !algorithmFitsKey(key.Algorithm, key.Key) {
		return JWK{}, fmt.Errorf("%w: alg does not fit the key type", errSkip)
	}
	return key, nil
}

// parseJWKMembers reads the string members (RFC 7517 §4) and refuses
// private or symmetric key material: a JWK Set given to a verifier holds
// public keys only. "d" is the private part of RSA, EC and OKP keys
// (RFC 7518 §6.3.2.1, §6.2.2.1, RFC 8037 §2); "k" is a symmetric key
// (RFC 7518 §6.4.1).
func parseJWKMembers(object map[string]any) (map[string]string, error) {
	for _, name := range []string{"d", "p", "q", "k"} {
		if _, present := object[name]; present {
			return nil, fmt.Errorf("has private or symmetric key material (%q)", name)
		}
	}
	members := map[string]string{}
	for _, name := range []string{"kty", "kid", "alg", "use", "crv", "n", "e", "x", "y"} {
		value, present := object[name]
		if !present {
			continue
		}
		text, ok := value.(string)
		if !ok {
			return nil, fmt.Errorf("%q is not a string", name)
		}
		members[name] = text
	}
	return members, nil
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

// jwkBytes decodes a base64url member. parseJWKMembers has already refused
// a member that is not a string, so every error here is a skip.
func jwkBytes(object map[string]any, name string) ([]byte, error) {
	text, ok := object[name].(string)
	if !ok {
		return nil, fmt.Errorf("%w: %q is missing", errSkip, name)
	}
	value, err := base64.RawURLEncoding.Strict().DecodeString(text)
	if err != nil {
		return nil, fmt.Errorf("%w: %q is not unpadded base64url", errSkip, name)
	}
	return value, nil
}

// parseJWKRSA reads n and e (RFC 7518 §6.3.1). checkKey bounds them.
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
		return nil, fmt.Errorf("%w: RSA n or e has a leading zero or is empty", errSkip)
	}
	if len(exponent) > 4 {
		return nil, fmt.Errorf("%w: RSA exponent is over 32 bits", errSkip)
	}
	key := &rsa.PublicKey{N: new(big.Int).SetBytes(modulus)}
	key.E = int(new(big.Int).SetBytes(exponent).Int64())
	return key, nil
}

// parseJWKEC reads crv, x and y (RFC 7518 §6.2.1).
func parseJWKEC(object map[string]any, curveName string) (crypto.PublicKey, error) {
	curve, size := curveByName(curveName)
	if curve == nil {
		return nil, fmt.Errorf("%w: curve is not supported", errSkip)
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
		return nil, fmt.Errorf("%w: EC coordinates must be %d bytes for %s", errSkip, size,
			curveName)
	}
	point := make([]byte, 0, 1+2*size)
	point = append(append(append(point, 4), x...), y...)
	key, err := ecdsa.ParseUncompressedPublicKey(curve, point)
	if err != nil {
		return nil, fmt.Errorf("%w: EC point is not on the curve", errSkip)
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

// parseJWKOKP reads an Ed25519 key (RFC 8037 §2).
func parseJWKOKP(object map[string]any, curveName string) (crypto.PublicKey, error) {
	if curveName != "Ed25519" {
		return nil, fmt.Errorf("%w: OKP curve is not supported", errSkip)
	}
	x, err := jwkBytes(object, "x")
	if err != nil {
		return nil, err
	}
	return ed25519.PublicKey(x), nil
}

// checkKey applies the same limits to a key from ParseJWKS and to one an
// Issuer is built with by hand: RSA of 2048 to 8192 bits with an odd
// exponent of at least 3, ECDSA on P-256, P-384 or P-521, or a 32-byte
// Ed25519 key.
func checkKey(key crypto.PublicKey) error {
	switch typed := key.(type) {
	case *rsa.PublicKey:
		if typed == nil || typed.N == nil {
			return errors.New("RSA key is empty")
		}
		bits := typed.N.BitLen()
		if bits < rsaModulusBitsMin || bits > rsaModulusBitsMax {
			return fmt.Errorf("RSA key is %d bits, want %d to %d", bits,
				rsaModulusBitsMin, rsaModulusBitsMax)
		}
		if typed.E < 3 || typed.E%2 == 0 {
			return errors.New("RSA exponent is not an odd number of at least 3")
		}
		return nil
	case *ecdsa.PublicKey:
		if typed == nil || typed.Curve == nil {
			return errors.New("EC key is empty")
		}
		if _, size := curveByName(typed.Curve.Params().Name); size == 0 {
			return errors.New("EC curve is not P-256, P-384 or P-521")
		}
		return nil
	case ed25519.PublicKey:
		if len(typed) != ed25519.PublicKeySize {
			return fmt.Errorf("Ed25519 key must be %d bytes", ed25519.PublicKeySize)
		}
		return nil
	}
	return fmt.Errorf("key type %T is not supported", key)
}
