// Package exchange parses and checks OAuth 2.0 Token Exchange requests
// (RFC 8693) before anything is verified or issued.
package exchange

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// GrantType is the grant_type value of a token exchange request (RFC 8693 §2.1).
const GrantType = "urn:ietf:params:oauth:grant-type:token-exchange"

// Token type identifiers. RFC 8693 §3 defines all but TokenTypeIDJAG, which
// comes from draft-ietf-oauth-identity-assertion-authz-grant-06 §3.
const (
	TokenTypeAccessToken  = "urn:ietf:params:oauth:token-type:access_token"
	TokenTypeRefreshToken = "urn:ietf:params:oauth:token-type:refresh_token"
	TokenTypeIDToken      = "urn:ietf:params:oauth:token-type:id_token"
	TokenTypeSAML1        = "urn:ietf:params:oauth:token-type:saml1"
	TokenTypeSAML2        = "urn:ietf:params:oauth:token-type:saml2"
	TokenTypeJWT          = "urn:ietf:params:oauth:token-type:jwt"
	TokenTypeIDJAG        = "urn:ietf:params:oauth:token-type:id-jag"
)

// Bounds on untrusted input. A request over any of them is refused, not truncated.
const (
	BodyBytesMax       = 64 * 1024
	ParameterCountMax  = 32
	TokenBytesMax      = 16 * 1024
	TargetCountMax     = 8
	TargetBytesMax     = 2048
	ScopeBytesMax      = 2048
	TokenTypeBytesMax  = 256
	parameterBytesMax  = TokenBytesMax
	parameterNameBytes = 64
)

// Error codes a token endpoint returns. invalid_target is RFC 8693 §2.2.2
// and RFC 8707 §2; the others are RFC 6749 §5.2.
const (
	CodeInvalidRequest       = "invalid_request"
	CodeInvalidTarget        = "invalid_target"
	CodeInvalidScope         = "invalid_scope"
	CodeUnsupportedGrantType = "unsupported_grant_type"
)

// Error is a refusal with the OAuth error code to send back.
type Error struct {
	Code        string
	Description string
}

func (e *Error) Error() string { return e.Code + ": " + e.Description }

func invalidRequest(format string, arguments ...any) *Error {
	return &Error{Code: CodeInvalidRequest, Description: fmt.Sprintf(format, arguments...)}
}

func invalidTarget(format string, arguments ...any) *Error {
	return &Error{Code: CodeInvalidTarget, Description: fmt.Sprintf(format, arguments...)}
}

// Request is a token exchange request whose shape has been checked. None of
// its tokens has been verified.
type Request struct {
	SubjectToken       string
	SubjectTokenType   string
	ActorToken         string
	ActorTokenType     string
	RequestedTokenType string
	Resources          []string
	Audiences          []string
	Scope              string
	// The client parameters of RFC 6749 §2.3.1 and RFC 7521 §4.2. They are
	// not checked here; client authentication does that.
	ClientID            string
	ClientSecret        string
	ClientAssertion     string
	ClientAssertionType string
}

// Delegation reports whether the request names an actor, which RFC 8693 §1.1
// treats as delegation rather than impersonation.
func (r *Request) Delegation() bool { return r.ActorToken != "" }

// Parse reads an application/x-www-form-urlencoded request body (RFC 8693 §2.1).
// Every refusal is an *Error.
func Parse(body []byte) (*Request, error) {
	if len(body) > BodyBytesMax {
		return nil, invalidRequest("request body is over %d bytes", BodyBytesMax)
	}
	values, err := parseForm(string(body))
	if err != nil {
		return nil, err
	}
	request, err := parseValues(values)
	if err != nil {
		return nil, err
	}
	// Assert the consumer side of checkTokens. The org rules forbid panic
	// outside main, so a broken invariant is a refusal, never an accept.
	if request.SubjectToken == "" {
		return nil, invalidRequest("internal: accepted a request without subject_token")
	}
	if request.Delegation() && request.ActorTokenType == "" {
		return nil, invalidRequest("internal: accepted an actor_token without its type")
	}
	return request, nil
}

// parseForm splits the body by hand instead of url.ParseQuery so that the
// parameter count is bounded before any value is decoded.
func parseForm(body string) (map[string][]string, error) {
	values := make(map[string][]string, 8)
	count := 0
	for body != "" {
		var pair string
		pair, body, _ = strings.Cut(body, "&")
		if pair == "" {
			continue
		}
		count++
		if count > ParameterCountMax {
			return nil, invalidRequest("more than %d parameters", ParameterCountMax)
		}
		name, value, err := parseFormPair(pair)
		if err != nil {
			return nil, err
		}
		// RFC 6749 §3.1: a parameter sent without a value is treated as omitted.
		if value == "" {
			continue
		}
		values[name] = append(values[name], value)
	}
	return values, nil
}

func parseFormPair(pair string) (string, string, error) {
	rawName, rawValue, _ := strings.Cut(pair, "=")
	if len(rawName) > parameterNameBytes*3 {
		return "", "", invalidRequest("parameter name is too long")
	}
	if len(rawValue) > parameterBytesMax*3 {
		return "", "", invalidRequest("parameter value is too long")
	}
	name, err := url.QueryUnescape(rawName)
	if err != nil {
		return "", "", invalidRequest("parameter name is not form-encoded")
	}
	value, err := url.QueryUnescape(rawValue)
	if err != nil {
		return "", "", invalidRequest("value of %s is not form-encoded", parameterLabel(name))
	}
	if len(value) > parameterBytesMax {
		return "", "", invalidRequest("value of %s is over %d bytes", parameterLabel(name),
			parameterBytesMax)
	}
	return name, value, nil
}

func parseValues(values map[string][]string) (*Request, error) {
	single, err := singleValues(values)
	if err != nil {
		return nil, err
	}
	// RFC 8693 §2.1: grant_type is REQUIRED and has this exact value.
	if single["grant_type"] == "" {
		return nil, invalidRequest("grant_type is missing")
	}
	if single["grant_type"] != GrantType {
		return nil, &Error{Code: CodeUnsupportedGrantType,
			Description: "grant_type is not " + GrantType}
	}
	request := &Request{
		SubjectToken:       single["subject_token"],
		SubjectTokenType:   single["subject_token_type"],
		ActorToken:         single["actor_token"],
		ActorTokenType:     single["actor_token_type"],
		RequestedTokenType: single["requested_token_type"],
		Scope:              single["scope"],

		ClientID:            single["client_id"],
		ClientSecret:        single["client_secret"],
		ClientAssertion:     single["client_assertion"],
		ClientAssertionType: single["client_assertion_type"],
	}
	if err := checkTokens(request); err != nil {
		return nil, err
	}
	if err := checkScope(request.Scope); err != nil {
		return nil, err
	}
	request.Resources, err = parseResources(values["resource"])
	if err != nil {
		return nil, err
	}
	request.Audiences, err = parseAudiences(values["audience"])
	if err != nil {
		return nil, err
	}
	return request, nil
}

// singleValues enforces RFC 6749 §3.2: parameters MUST NOT be included more
// than once. RFC 8693 §2.1 lets only resource and audience repeat.
func singleValues(values map[string][]string) (map[string]string, error) {
	single := make(map[string]string, len(values))
	for name, list := range values {
		if name == "resource" || name == "audience" {
			continue
		}
		if len(list) != 1 {
			return nil, invalidRequest("%s is sent more than once", parameterLabel(name))
		}
		single[name] = list[0]
	}
	return single, nil
}

func checkTokens(request *Request) error {
	// RFC 8693 §2.1: subject_token and subject_token_type are REQUIRED.
	if request.SubjectToken == "" {
		return invalidRequest("subject_token is missing")
	}
	if request.SubjectTokenType == "" {
		return invalidRequest("subject_token_type is missing")
	}
	if err := checkToken("subject_token", request.SubjectToken); err != nil {
		return err
	}
	if err := checkTokenType("subject_token_type", request.SubjectTokenType); err != nil {
		return err
	}
	// RFC 8693 §2.1: actor_token_type is REQUIRED when actor_token is present
	// and MUST NOT be included otherwise.
	if request.ActorToken != "" {
		if request.ActorTokenType == "" {
			return invalidRequest("actor_token is present without actor_token_type")
		}
		if err := checkToken("actor_token", request.ActorToken); err != nil {
			return err
		}
		if err := checkTokenType("actor_token_type", request.ActorTokenType); err != nil {
			return err
		}
	} else if request.ActorTokenType != "" {
		return invalidRequest("actor_token_type is present without actor_token")
	}
	if request.RequestedTokenType != "" {
		return checkTokenType("requested_token_type", request.RequestedTokenType)
	}
	return nil
}

func checkToken(name, token string) error {
	if len(token) > TokenBytesMax {
		return invalidRequest("%s is over %d bytes", name, TokenBytesMax)
	}
	if strings.ContainsFunc(token, isControlOrSpace) {
		return invalidRequest("%s contains whitespace or control characters", name)
	}
	return nil
}

// checkTokenType accepts any absolute URI: RFC 8693 §3 lets other
// specifications define token types. Which types are supported is policy, not syntax.
func checkTokenType(name, tokenType string) error {
	if len(tokenType) > TokenTypeBytesMax {
		return invalidRequest("%s is over %d bytes", name, TokenTypeBytesMax)
	}
	parsed, err := url.Parse(tokenType)
	if err != nil {
		return invalidRequest("%s is not a URI", name)
	}
	if !parsed.IsAbs() {
		return invalidRequest("%s is not an absolute URI", name)
	}
	return nil
}

// checkScope follows the scope-token grammar of RFC 6749 §3.3.
func checkScope(scope string) error {
	if len(scope) > ScopeBytesMax {
		return invalidRequest("scope is over %d bytes", ScopeBytesMax)
	}
	for _, character := range scope {
		if character == ' ' {
			continue
		}
		if character < 0x21 || character == 0x22 || character == 0x5c || character > 0x7e {
			return invalidRequest("scope contains a character RFC 6749 section 3.3 does not allow")
		}
	}
	return nil
}

// parseResources applies RFC 8707 §2: each resource is an absolute URI
// without a fragment. A query is allowed but discouraged by the RFC.
func parseResources(list []string) ([]string, error) {
	if len(list) > TargetCountMax {
		return nil, invalidTarget("more than %d resource parameters", TargetCountMax)
	}
	for _, resource := range list {
		if len(resource) > TargetBytesMax {
			return nil, invalidTarget("resource is over %d bytes", TargetBytesMax)
		}
		parsed, err := url.Parse(resource)
		if err != nil {
			return nil, invalidTarget("resource is not a URI")
		}
		if !parsed.IsAbs() {
			return nil, invalidTarget("resource is not an absolute URI")
		}
		if parsed.Fragment != "" || strings.Contains(resource, "#") {
			return nil, invalidTarget("resource contains a fragment")
		}
	}
	return list, nil
}

// parseAudiences bounds the audience list. RFC 8693 §2.1 leaves the form of
// an audience to the server, so only size and characters are checked here.
func parseAudiences(list []string) ([]string, error) {
	if len(list) > TargetCountMax {
		return nil, invalidTarget("more than %d audience parameters", TargetCountMax)
	}
	for _, audience := range list {
		if len(audience) > TargetBytesMax {
			return nil, invalidTarget("audience is over %d bytes", TargetBytesMax)
		}
		if strings.ContainsFunc(audience, isControl) {
			return nil, invalidTarget("audience contains control characters")
		}
	}
	return list, nil
}

// parameterLabel names a parameter in error_description. A name is quoted
// only when it is made of [a-z_], which covers every parameter RFC 8693
// defines; anything else came from the caller and is not echoed, since
// error_description is limited to a small ASCII set (RFC 6749 §5.2).
func parameterLabel(name string) string {
	if name == "" || len(name) > parameterNameBytes {
		return "a parameter"
	}
	for _, character := range name {
		if (character < 'a' || character > 'z') && character != '_' {
			return "a parameter"
		}
	}
	return "'" + name + "'"
}

func isControl(character rune) bool { return character < 0x20 || character == 0x7f }

func isControlOrSpace(character rune) bool { return character <= 0x20 || character == 0x7f }

// AsError returns the *Error inside err, or nil.
func AsError(err error) *Error {
	var refusal *Error
	if errors.As(err, &refusal) {
		return refusal
	}
	return nil
}
