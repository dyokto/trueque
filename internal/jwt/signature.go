package jwt

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"math/big"
	"slices"
)

// Supported reports whether algorithm is a JWS "alg" this package verifies:
// RFC 7518 §3.3 (RS*), §3.4 (ES*), §3.5 (PS*), RFC 8037 §3.1 (EdDSA) and
// RFC 9864 §2.2 (Ed25519). "none" and the HMAC algorithms are never
// accepted: a token exchange server shares no secret with the issuers it
// trusts.
func Supported(algorithm string) bool {
	return slices.Contains(Algorithms(), algorithm)
}

// Algorithms lists every algorithm Supported accepts.
func Algorithms() []string {
	return []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
		"ES256", "ES384", "ES512", "EdDSA", "Ed25519"}
}

// algorithmFitsKey reports whether a key of this type and size can verify
// algorithm. An EC key fits only the ES algorithm of its own curve.
func algorithmFitsKey(algorithm string, key crypto.PublicKey) bool {
	switch typed := key.(type) {
	case *rsa.PublicKey:
		switch algorithm {
		case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512":
			return true
		}
	case *ecdsa.PublicKey:
		_, size := curveByName(typed.Curve.Params().Name)
		return size != 0 && size == ecdsaSize(algorithm)
	case ed25519.PublicKey:
		return algorithm == "EdDSA" || algorithm == "Ed25519"
	}
	return false
}

// keyAlgorithmFits reports whether a key whose "alg" is keyAlgorithm may
// verify algorithm. EdDSA and Ed25519 name the same signature for an
// Ed25519 key (RFC 9864 §2.2).
func keyAlgorithmFits(keyAlgorithm, algorithm string) bool {
	if keyAlgorithm == "" || keyAlgorithm == algorithm {
		return true
	}
	return isEdDSA(keyAlgorithm) && isEdDSA(algorithm)
}

func isEdDSA(algorithm string) bool { return algorithm == "EdDSA" || algorithm == "Ed25519" }

// ecdsaSize is the byte length of r and of s for an ES algorithm
// (RFC 7518 §3.4), or 0.
func ecdsaSize(algorithm string) int {
	switch algorithm {
	case "ES256":
		return 32
	case "ES384":
		return 48
	case "ES512":
		return 66
	}
	return 0
}

func digest(algorithm string, message []byte) (crypto.Hash, []byte) {
	switch algorithm[len(algorithm)-3:] {
	case "384":
		sum := sha512.Sum384(message)
		return crypto.SHA384, sum[:]
	case "512":
		sum := sha512.Sum512(message)
		return crypto.SHA512, sum[:]
	}
	sum := sha256.Sum256(message)
	return crypto.SHA256, sum[:]
}

// verifySignature checks signature over message (RFC 7515 §5.2 step 8).
// The caller has already checked algorithmFitsKey.
func verifySignature(algorithm string, key crypto.PublicKey, message, signature []byte) bool {
	switch typed := key.(type) {
	case ed25519.PublicKey:
		return ed25519.Verify(typed, message, signature)
	case *rsa.PublicKey:
		hash, sum := digest(algorithm, message)
		if algorithm[0] == 'P' {
			// RFC 7518 §3.5: the salt is as long as the hash output.
			options := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}
			return rsa.VerifyPSS(typed, hash, sum, signature, options) == nil
		}
		return rsa.VerifyPKCS1v15(typed, hash, sum, signature) == nil
	case *ecdsa.PublicKey:
		// RFC 7518 §3.4: R and S as fixed-size big-endian octets, not DER.
		size := ecdsaSize(algorithm)
		if size == 0 || len(signature) != 2*size {
			return false
		}
		_, sum := digest(algorithm, message)
		r := new(big.Int).SetBytes(signature[:size])
		s := new(big.Int).SetBytes(signature[size:])
		return ecdsa.Verify(typed, sum, r, s)
	}
	return false
}
