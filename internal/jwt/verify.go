// Package jwt verifies JWTs (RFC 7519) in the JWS Compact Serialization
// (RFC 7515 §7.1) against issuers configured ahead of time.
//
// Keys come only from the issuer's configured JWK Set. The "jku", "jwk",
// "x5u" and "x5c" header parameters are never used to find a key
// (RFC 8725 §3.10), and "alg" must be one the issuer allows (RFC 8725 §3.1).
package jwt

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Bounds and tolerances.
const (
	// TokenBytesMax matches the token bound of the request parser.
	TokenBytesMax = 16 * 1024
	IssuersMax    = 64
	// ClockSkew is how far exp and nbf may be off from the local clock.
	ClockSkew = 60 * time.Second
	// numericDateMax is the year 5138. A NumericDate past it is refused
	// instead of risking overflow when it is turned into a time.Time.
	numericDateMax = 1e11
)

// Refusal reasons. Every error Verify returns wraps exactly one of them.
var (
	ErrMalformed      = errors.New("malformed JWT")
	ErrIssuer         = errors.New("issuer is not configured")
	ErrAlgorithm      = errors.New("algorithm is not allowed for the issuer")
	ErrSignature      = errors.New("signature does not verify")
	ErrExpired        = errors.New("token has expired")
	ErrNotYetValid    = errors.New("token is not valid yet")
	ErrAudience       = errors.New("token is not addressed to this server")
	ErrType           = errors.New("token type is not accepted")
	ErrClaimMalformed = errors.New("required claim is missing or malformed")
)

// Issuer is a token issuer we trust.
type Issuer struct {
	// Issuer is compared with "iss" as an exact string (RFC 7519 §4.1.1).
	Issuer string
	// Audience must be one of the values of "aud" (RFC 7519 §4.1.3).
	Audience string
	// Algorithms lists the "alg" values accepted from this issuer.
	Algorithms []string
	// Keys is the issuer's JWK Set, from ParseJWKS.
	Keys []JWK
	// Types, when not empty, lists the "typ" header values accepted from
	// this issuer (RFC 8725 §3.11). Values are compared as media types,
	// so "at+jwt" and "application/AT+JWT" are the same (RFC 7515 §4.1.9).
	Types []string
	// UntypedAccessTokens lets VerifyAccessToken accept a token without
	// "typ" at+jwt from this issuer. RFC 9068 §4 requires the type, but
	// some issuers do not send it.
	UntypedAccessTokens bool
}

// Verifier verifies tokens from a fixed set of issuers.
type Verifier struct {
	issuers map[string]*Issuer
}

// NewVerifier checks the issuer list and returns a Verifier for it.
func NewVerifier(issuers []Issuer) (*Verifier, error) {
	if len(issuers) == 0 {
		return nil, errors.New("no issuer is configured")
	}
	if len(issuers) > IssuersMax {
		return nil, fmt.Errorf("more than %d issuers", IssuersMax)
	}
	verifier := &Verifier{issuers: make(map[string]*Issuer, len(issuers))}
	for index := range issuers {
		issuer := issuers[index]
		if err := checkIssuer(&issuer); err != nil {
			return nil, fmt.Errorf("issuers[%d]: %w", index, err)
		}
		if _, duplicate := verifier.issuers[issuer.Issuer]; duplicate {
			return nil, fmt.Errorf("issuers[%d]: %q is configured twice", index, issuer.Issuer)
		}
		issuer.Algorithms = slices.Clone(issuer.Algorithms)
		issuer.Keys = slices.Clone(issuer.Keys)
		issuer.Types = normalizeTypes(issuer.Types)
		verifier.issuers[issuer.Issuer] = &issuer
	}
	return verifier, nil
}

func checkIssuer(issuer *Issuer) error {
	if issuer.Issuer == "" {
		return errors.New("issuer is empty")
	}
	if issuer.Audience == "" {
		return errors.New("audience is empty")
	}
	if len(issuer.Algorithms) == 0 {
		return errors.New("no algorithm is allowed")
	}
	for _, algorithm := range issuer.Algorithms {
		if !Supported(algorithm) {
			return fmt.Errorf("algorithm %q is not supported", algorithm)
		}
	}
	if len(issuer.Keys) == 0 {
		return errors.New("no key")
	}
	if len(issuer.Keys) > KeysMax {
		return fmt.Errorf("more than %d keys", KeysMax)
	}
	for index, key := range issuer.Keys {
		if err := checkKey(key.Key); err != nil {
			return fmt.Errorf("keys[%d]: %w", index, err)
		}
	}
	for _, mediaType := range issuer.Types {
		if mediaType == "" {
			return errors.New("an accepted type is empty")
		}
	}
	return nil
}

// mediaTypeAccessToken is the "typ" of a JWT access token (RFC 9068 §2.1).
const mediaTypeAccessToken = "application/at+jwt"

// normalizeType applies RFC 7515 §4.1.9: a "typ" without a "/" means
// "application/" + typ, and media types compare case-insensitively.
func normalizeType(mediaType string) string {
	mediaType = strings.ToLower(mediaType)
	if mediaType != "" && !strings.Contains(mediaType, "/") {
		mediaType = "application/" + mediaType
	}
	return mediaType
}

func normalizeTypes(types []string) []string {
	out := make([]string, 0, len(types))
	for _, mediaType := range types {
		out = append(out, normalizeType(mediaType))
	}
	return out
}

// Claims are the checked claims of a verified token.
type Claims struct {
	Issuer   string
	Subject  string
	Audience []string
	Expiry   time.Time
	// NotBefore and IssuedAt are zero when the claim is absent.
	NotBefore time.Time
	IssuedAt  time.Time
	// KeyID is the "kid" of the key that verified the signature.
	KeyID string
	// Type is the header "typ" as a full lower-case media type, or empty.
	Type string
	// Set is the whole claims set, for the claims later steps read
	// (act and may_act, RFC 8693 §4.1 and §4.4).
	Set map[string]any
}

// token is a decoded JWS whose signature has not been checked.
type token struct {
	header       map[string]any
	claims       map[string]any
	signingInput string
	signature    []byte
}

// Verify checks a JWT as RFC 7519 §7.2 and RFC 7515 §5.2 describe, then
// checks typ, iss, sub, aud, exp, nbf and iat. Any failure is an error;
// Claims is returned only for a token that passed every check.
func (verifier *Verifier) Verify(text string, now time.Time) (*Claims, error) {
	return verifier.verify(text, now, false)
}

// VerifyAccessToken is Verify for a token presented as an access token. It
// also requires "typ" at+jwt (RFC 9068 §4) unless the issuer sets
// UntypedAccessTokens.
func (verifier *Verifier) VerifyAccessToken(text string, now time.Time) (*Claims, error) {
	return verifier.verify(text, now, true)
}

func (verifier *Verifier) verify(text string, now time.Time, accessToken bool) (*Claims, error) {
	decoded, err := decodeToken(text)
	if err != nil {
		return nil, err
	}
	// The issuer is read before the signature is checked because it picks
	// the keys. Nothing else is read from an unverified claims set.
	issuerName, ok := decoded.claims["iss"].(string)
	if !ok {
		return nil, fmt.Errorf("%w: \"iss\" is missing or not a string", ErrClaimMalformed)
	}
	issuer, ok := verifier.issuers[issuerName]
	if !ok {
		return nil, ErrIssuer
	}
	keyID, err := verifyTokenSignature(issuer, decoded)
	if err != nil {
		return nil, err
	}
	mediaType, err := verifyTokenType(issuer, decoded.header, accessToken)
	if err != nil {
		return nil, err
	}
	claims, err := verifyClaims(issuer, decoded.claims, now)
	if err != nil {
		return nil, err
	}
	claims.KeyID = keyID
	claims.Type = mediaType
	// Assert what was checked, on the side that consumes it.
	if claims.Issuer != issuer.Issuer {
		return nil, fmt.Errorf("%w: internal: issuer changed after verification", ErrMalformed)
	}
	if !slices.Contains(claims.Audience, issuer.Audience) {
		return nil, fmt.Errorf("%w: internal: audience changed after verification", ErrMalformed)
	}
	return claims, nil
}

// decodeToken applies RFC 7515 §5.2 steps 1 to 7 to a JWS Compact
// Serialization and decodes the payload as a claims set (RFC 7519 §7.2
// steps 9 and 10).
func decodeToken(text string) (*token, error) {
	if len(text) > TokenBytesMax {
		return nil, fmt.Errorf("%w: over %d bytes", ErrMalformed, TokenBytesMax)
	}
	// RFC 7515 §2 and §7.1: base64url characters and exactly two periods.
	// Go's decoder skips CR and LF even in strict mode, so they are
	// refused here.
	if strings.ContainsFunc(text, notCompactCharacter) {
		return nil, fmt.Errorf("%w: a character outside base64url and \".\"", ErrMalformed)
	}
	// RFC 7515 §7.1: exactly two periods. A JWE has four (RFC 7516 §7.1)
	// and is refused: trueque has no decryption key.
	if strings.Count(text, ".") != 2 {
		return nil, fmt.Errorf("%w: not a JWS in compact serialization", ErrMalformed)
	}
	encodedHeader, rest, _ := strings.Cut(text, ".")
	encodedPayload, encodedSignature, _ := strings.Cut(rest, ".")
	encoding := base64.RawURLEncoding.Strict()
	headerBytes, err := encoding.DecodeString(encodedHeader)
	if err != nil {
		return nil, fmt.Errorf("%w: header is not unpadded base64url", ErrMalformed)
	}
	payloadBytes, err := encoding.DecodeString(encodedPayload)
	if err != nil {
		return nil, fmt.Errorf("%w: payload is not unpadded base64url", ErrMalformed)
	}
	signature, err := encoding.DecodeString(encodedSignature)
	if err != nil {
		return nil, fmt.Errorf("%w: signature is not unpadded base64url", ErrMalformed)
	}
	header, err := decodeObject(headerBytes)
	if err != nil {
		return nil, fmt.Errorf("header: %w", err)
	}
	if err := checkHeader(header); err != nil {
		return nil, err
	}
	claims, err := decodeObject(payloadBytes)
	if err != nil {
		return nil, fmt.Errorf("claims: %w", err)
	}
	return &token{
		header:       header,
		claims:       claims,
		signingInput: text[:len(encodedHeader)+1+len(encodedPayload)],
		signature:    signature,
	}, nil
}

// checkHeader applies RFC 7515 §5.2 step 5 and RFC 7519 §7.2 step 8.
func checkHeader(header map[string]any) error {
	algorithm, ok := header["alg"].(string)
	if !ok {
		return fmt.Errorf("%w: header has no \"alg\" string", ErrMalformed)
	}
	if algorithm == "" {
		return fmt.Errorf("%w: header \"alg\" is empty", ErrMalformed)
	}
	// RFC 7515 §4.1.11: an extension listed in "crit" that is not
	// understood makes the JWS invalid. No extension is understood here,
	// which also refuses unencoded payloads (RFC 7797 §6).
	if _, present := header["crit"]; present {
		return fmt.Errorf("%w: header has \"crit\"", ErrMalformed)
	}
	if contentType, ok := header["cty"].(string); ok && strings.EqualFold(contentType, "JWT") {
		return fmt.Errorf("%w: nested JWTs are not accepted", ErrMalformed)
	}
	for _, name := range []string{"kid", "typ"} {
		if value, present := header[name]; present {
			if _, ok := value.(string); !ok {
				return fmt.Errorf("%w: header %q is not a string", ErrMalformed, name)
			}
		}
	}
	return nil
}

// verifyTokenSignature checks "alg" against the issuer, then tries the
// issuer's keys that fit (RFC 7515 §5.2 step 8). With a "kid" in the
// header only keys with that "kid" are tried (RFC 7515 §4.1.4).
func verifyTokenSignature(issuer *Issuer, decoded *token) (string, error) {
	algorithm, _ := decoded.header["alg"].(string)
	if !slices.Contains(issuer.Algorithms, algorithm) {
		return "", ErrAlgorithm
	}
	keyID, hasKeyID := decoded.header["kid"].(string)
	tried := 0
	for _, key := range issuer.Keys {
		if hasKeyID && key.KeyID != keyID {
			continue
		}
		if !keyAlgorithmFits(key.Algorithm, algorithm) {
			continue
		}
		if !algorithmFitsKey(algorithm, key.Key) {
			continue
		}
		tried++
		if verifySignature(algorithm, key.Key, []byte(decoded.signingInput), decoded.signature) {
			return key.KeyID, nil
		}
	}
	if tried == 0 {
		return "", fmt.Errorf("%w: no key of the issuer fits the header", ErrSignature)
	}
	return "", ErrSignature
}

// verifyTokenType checks "typ" against the issuer's Types and, for an
// access token, against RFC 9068 §4. checkHeader has made sure that a
// "typ" present is a string.
func verifyTokenType(issuer *Issuer, header map[string]any, accessToken bool) (string, error) {
	raw, _ := header["typ"].(string)
	mediaType := normalizeType(raw)
	if len(issuer.Types) > 0 && !slices.Contains(issuer.Types, mediaType) {
		return "", ErrType
	}
	if accessToken && !issuer.UntypedAccessTokens && mediaType != mediaTypeAccessToken {
		return "", fmt.Errorf("%w: an access token must have typ at+jwt", ErrType)
	}
	return mediaType, nil
}

// verifyClaims checks the registered claims of RFC 7519 §4.1. exp, sub and
// aud are optional in RFC 7519 but required here: a token exchange needs a
// subject, a token that never expires is not accepted, and a token without
// an audience could have been meant for anyone.
func verifyClaims(issuer *Issuer, set map[string]any, now time.Time) (*Claims, error) {
	claims := &Claims{Issuer: issuer.Issuer, Set: set}
	subject, ok := set["sub"].(string)
	if !ok || subject == "" {
		return nil, fmt.Errorf("%w: \"sub\"", ErrClaimMalformed)
	}
	claims.Subject = subject
	audience, err := verifyClaimsAudience(issuer, set["aud"])
	if err != nil {
		return nil, err
	}
	claims.Audience = audience
	if err := verifyClaimsTimes(claims, set, now); err != nil {
		return nil, err
	}
	return claims, nil
}

// verifyClaimsAudience applies RFC 7519 §4.1.3: "aud" is a string or an
// array of strings, and one of them must be the issuer's Audience.
func verifyClaimsAudience(issuer *Issuer, value any) ([]string, error) {
	var audience []string
	switch typed := value.(type) {
	case string:
		audience = []string{typed}
	case []any:
		audience = make([]string, 0, len(typed))
		for _, member := range typed {
			text, ok := member.(string)
			if !ok {
				return nil, fmt.Errorf("%w: \"aud\" has a member that is not a string",
					ErrClaimMalformed)
			}
			audience = append(audience, text)
		}
	default:
		return nil, fmt.Errorf("%w: \"aud\"", ErrClaimMalformed)
	}
	if !slices.Contains(audience, issuer.Audience) {
		return nil, ErrAudience
	}
	return audience, nil
}

// verifyClaimsTimes applies RFC 7519 §4.1.4 (exp), §4.1.5 (nbf) and
// §4.1.6 (iat), allowing ClockSkew on exp and nbf.
func verifyClaimsTimes(claims *Claims, set map[string]any, now time.Time) error {
	expiry, present, err := numericDate(set, "exp")
	if err != nil {
		return err
	}
	if !present {
		return fmt.Errorf("%w: \"exp\"", ErrClaimMalformed)
	}
	// "The current date/time MUST be before the expiration date/time."
	if !now.Before(expiry.Add(ClockSkew)) {
		return ErrExpired
	}
	claims.Expiry = expiry
	notBefore, present, err := numericDate(set, "nbf")
	if err != nil {
		return err
	}
	if present {
		// "The current date/time MUST be after or equal to the not-before date/time."
		if now.Before(notBefore.Add(-ClockSkew)) {
			return ErrNotYetValid
		}
		claims.NotBefore = notBefore
	}
	issuedAt, present, err := numericDate(set, "iat")
	if err != nil {
		return err
	}
	if present {
		claims.IssuedAt = issuedAt
	}
	return nil
}

// numericDate reads a NumericDate (RFC 7519 §2): seconds since the epoch,
// possibly with a fraction.
func numericDate(set map[string]any, name string) (time.Time, bool, error) {
	value, present := set[name]
	if !present {
		return time.Time{}, false, nil
	}
	number, ok := value.(json.Number)
	if !ok {
		return time.Time{}, true, fmt.Errorf("%w: %q is not a number", ErrClaimMalformed, name)
	}
	seconds, err := strconv.ParseFloat(number.String(), 64)
	if err != nil || seconds < 0 || seconds > numericDateMax {
		return time.Time{}, true, fmt.Errorf("%w: %q is out of range", ErrClaimMalformed, name)
	}
	whole, fraction := math.Modf(seconds)
	return time.Unix(int64(whole), int64(fraction*1e9)).UTC(), true, nil
}

func notCompactCharacter(character rune) bool {
	switch {
	case character >= 'A' && character <= 'Z', character >= 'a' && character <= 'z':
		return false
	case character >= '0' && character <= '9', character == '-', character == '_', character == '.':
		return false
	}
	return true
}
