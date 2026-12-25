package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dyokto/trueque/internal/exchange"
)

// codeInvalidClient is the RFC 6749 §5.2 error for failed client authentication.
const codeInvalidClient = "invalid_client"

// assertionType is the client_assertion_type of RFC 7523 §2.2.
const assertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// assertionLifetimeMax bounds how far ahead a client assertion may expire.
// Assertions are not remembered, so this is how long a stolen one works.
const assertionLifetimeMax = 5 * time.Minute

// authenticate returns the client_id of the caller. It takes
// client_secret_basic (RFC 6749 §2.3.1) or private_key_jwt (RFC 7523 §2.2),
// whichever the client is configured for. The descriptions do not say
// whether the client exists.
func (server *Server) authenticate(request *http.Request, body *exchange.Request, now time.Time) (string, error) {
	basic := len(request.Header.Values("Authorization")) > 0
	assertion := body.ClientAssertion != "" || body.ClientAssertionType != ""
	// RFC 6749 §2.3: "The client MUST NOT use more than one authentication
	// method in each request."
	if basic && assertion {
		return "", &exchange.Error{Code: exchange.CodeInvalidRequest,
			Description: "more than one client authentication method"}
	}
	var clientID string
	var ok bool
	switch {
	case body.ClientSecret != "":
		// RFC 6749 §2.3.1 does not recommend the secret in the body.
		return "", invalidClient("send the client secret with HTTP Basic, not in the body")
	case basic:
		clientID, ok = server.authenticateSecret(request)
	case assertion:
		clientID, ok = server.authenticateAssertion(body, now)
	default:
		return "", invalidClient("client authentication is required")
	}
	if !ok {
		return "", invalidClient("client authentication failed")
	}
	if body.ClientID != "" && body.ClientID != clientID {
		return "", &exchange.Error{Code: exchange.CodeInvalidRequest,
			Description: "client_id is not the authenticated client"}
	}
	if clientID == "" {
		return "", invalidClient("internal: authenticated an empty client_id")
	}
	return clientID, nil
}

func (server *Server) authenticateSecret(request *http.Request) (string, bool) {
	if len(request.Header.Values("Authorization")) != 1 {
		return "", false
	}
	rawID, rawSecret, ok := request.BasicAuth()
	if !ok {
		return "", false
	}
	// RFC 6749 §2.3.1: both halves are form-encoded before Basic encoding.
	clientID, idErr := url.QueryUnescape(rawID)
	secret, secretErr := url.QueryUnescape(rawSecret)
	if errors.Join(idErr, secretErr) != nil {
		return "", false
	}
	// An unknown client is compared with a zero hash, which no known input
	// has, so it takes as long as a wrong secret.
	want, known := server.config.SecretHashes[clientID]
	got := sha256.Sum256([]byte(secret))
	same := subtle.ConstantTimeCompare(got[:], want[:]) == 1
	return clientID, known && same
}

func (server *Server) authenticateAssertion(body *exchange.Request, now time.Time) (string, bool) {
	if server.config.Assertions == nil || body.ClientAssertionType != assertionType {
		return "", false
	}
	claims, err := server.config.Assertions.Verify(body.ClientAssertion, now)
	if err != nil {
		return "", false
	}
	// RFC 7523 §3: iss and sub are both the client_id. Verify has checked
	// that iss is a configured client and aud is this server.
	if claims.Subject != claims.Issuer {
		return "", false
	}
	// aud must be this server alone: another audience could replay it here.
	if len(claims.Audience) != 1 {
		return "", false
	}
	if claims.Expiry.After(now.Add(assertionLifetimeMax)) {
		return "", false
	}
	return claims.Subject, true
}

func invalidClient(description string) *exchange.Error {
	return &exchange.Error{Code: codeInvalidClient, Description: description}
}

// describe keeps error_description within the characters RFC 6749 §5.2
// allows: %x20-21 / %x23-5B / %x5D-7E.
func describe(text string) string {
	return strings.Map(func(character rune) rune {
		if character < 0x20 || character == '"' || character == '\\' || character > 0x7e {
			return '?'
		}
		return character
	}, text)
}
