// Package server is the HTTP side of the token exchange: the token
// endpoint, the JWK Set and the metadata document.
package server

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dyokto/trueque/internal/config"
	"github.com/dyokto/trueque/internal/exchange"
	"github.com/dyokto/trueque/internal/jwt"
	"github.com/dyokto/trueque/internal/policy"
)

// Verifiers gives the verifier for the issuer keys known now.
type Verifiers interface {
	Verifier() *jwt.Verifier
}

// Server answers token exchange requests.
type Server struct {
	config    *config.Config
	verifiers Verifiers
	log       *slog.Logger
	now       func() time.Time
	metadata  []byte
	keySet    []byte
}

// New builds a server for a checked configuration.
func New(loaded *config.Config, verifiers Verifiers, log *slog.Logger) (*Server, error) {
	if len(loaded.Signers) == 0 || loaded.Policy == nil {
		return nil, errors.New("configuration has no signing key or no policy")
	}
	server := &Server{config: loaded, verifiers: verifiers, log: log, now: time.Now}
	public := make([]jwt.PublicJWK, 0, len(loaded.Signers))
	for _, signer := range loaded.Signers {
		public = append(public, signer.Public())
	}
	var err error
	if server.keySet, err = json.Marshal(map[string]any{"keys": public}); err != nil {
		return nil, err
	}
	server.metadata, err = json.Marshal(metadata(loaded))
	return server, err
}

// metadata is the RFC 8414 §2 document. response_types_supported is
// REQUIRED there and empty here: there is no authorization endpoint.
func metadata(loaded *config.Config) map[string]any {
	document := map[string]any{
		"issuer":                   loaded.Issuer,
		"token_endpoint":           loaded.Issuer + "/token",
		"jwks_uri":                 loaded.Issuer + "/jwks",
		"grant_types_supported":    []string{exchange.GrantType},
		"response_types_supported": []string{},
	}
	methods := []string{}
	if len(loaded.SecretHashes) > 0 {
		methods = append(methods, "client_secret_basic")
	}
	if loaded.Assertions != nil {
		methods = append(methods, "private_key_jwt")
		document["token_endpoint_auth_signing_alg_values_supported"] = jwt.Algorithms()
	}
	document["token_endpoint_auth_methods_supported"] = methods
	return document
}

// Handler routes under the path of the issuer. The metadata path goes
// between host and issuer path (RFC 8414 §3).
func (server *Server) Handler() http.Handler {
	base := ""
	if parsed, err := url.Parse(server.config.Issuer); err == nil {
		base = parsed.Path
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+base+"/token", server.serveToken)
	mux.HandleFunc("GET "+base+"/jwks", serveJSON(server.keySet))
	mux.HandleFunc("GET /.well-known/oauth-authorization-server"+base, serveJSON(server.metadata))
	mux.HandleFunc("GET /healthz", server.serveHealth)
	return mux
}

func serveJSON(document []byte) http.HandlerFunc {
	return func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		writer.Header().Set("Cache-Control", "public, max-age=300")
		_, _ = writer.Write(document)
	}
}

func (server *Server) serveHealth(writer http.ResponseWriter, _ *http.Request) {
	if server.verifiers.Verifier() == nil {
		http.Error(writer, "no issuer keys", http.StatusServiceUnavailable)
		return
	}
	_, _ = io.WriteString(writer, "ok\n")
}

// response is the successful response of RFC 8693 §2.2.1.
type response struct {
	AccessToken     string `json:"access_token"`
	IssuedTokenType string `json:"issued_token_type"`
	TokenType       string `json:"token_type"`
	ExpiresIn       int64  `json:"expires_in"`
	Scope           string `json:"scope,omitempty"`
}

// claims are the RFC 9068 §2.2 claims of an issued access token, plus act.
type claims struct {
	Issuer   string        `json:"iss"`
	Subject  string        `json:"sub"`
	Audience any           `json:"aud"`
	Expiry   int64         `json:"exp"`
	IssuedAt int64         `json:"iat"`
	ID       string        `json:"jti"`
	ClientID string        `json:"client_id"`
	Scope    string        `json:"scope,omitempty"`
	Act      *exchange.Act `json:"act,omitempty"`
}

func (server *Server) serveToken(writer http.ResponseWriter, request *http.Request) {
	entry := &record{}
	issued, err := server.exchange(writer, request, entry)
	// RFC 6749 §5.1 and §5.2.
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	if err != nil {
		server.refuse(request.Context(), writer, entry, err)
		return
	}
	entry.write(request.Context(), server.log, slog.LevelInfo, "issued")
	_ = json.NewEncoder(writer).Encode(issued)
}

func (server *Server) refuse(ctx context.Context, writer http.ResponseWriter, entry *record, err error) {
	refusal := exchange.AsError(err)
	if refusal == nil {
		// Not the client's fault. Say nothing about it on the wire.
		entry.write(ctx, server.log, slog.LevelError, "failed", "error", err)
		writer.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(writer, `{"error":"server_error"}`+"\n")
		return
	}
	status := http.StatusBadRequest
	if refusal.Code == codeInvalidClient {
		status = http.StatusUnauthorized
		writer.Header().Set("WWW-Authenticate", `Basic realm="trueque"`)
	}
	entry.write(ctx, server.log, slog.LevelWarn, "refused", "error", refusal.Code,
		"description", refusal.Description)
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(map[string]string{
		"error": refusal.Code, "error_description": describe(refusal.Description)})
}

// exchange runs the request path of docs/design.md. Each step either
// returns what the next one needs or refuses.
func (server *Server) exchange(writer http.ResponseWriter, request *http.Request, entry *record) (*response, error) {
	now := server.now()
	body, err := readBody(writer, request)
	if err != nil {
		return nil, err
	}
	parsed, err := exchange.Parse(body)
	if err != nil {
		return nil, err
	}
	entry.clientID, err = server.authenticate(request, parsed, now)
	if err != nil {
		return nil, err
	}
	// RFC 8693 §2.1: the type of the token wanted. Only JWT access tokens
	// (RFC 9068) are issued.
	if parsed.RequestedTokenType != "" && parsed.RequestedTokenType != exchange.TokenTypeAccessToken {
		return nil, invalidRequest("requested_token_type is not one this server issues")
	}
	tokens, err := exchange.VerifyTokens(parsed, server.verifiers.Verifier(), now)
	if err != nil {
		return nil, err
	}
	entry.tokens(tokens)
	delegation, err := exchange.Delegate(tokens)
	if err != nil {
		return nil, err
	}
	entry.targets = append(append([]string{}, parsed.Resources...), parsed.Audiences...)
	grant, err := server.config.Policy.Decide(policy.Input{ClientID: entry.clientID, Tokens: tokens,
		Delegation: delegation, Targets: entry.targets, Scope: parsed.Scope})
	if err != nil {
		return nil, err
	}
	return server.issue(entry, tokens, delegation, grant, now)
}

func (server *Server) issue(entry *record, tokens *exchange.Tokens, delegation *exchange.Delegation,
	grant *policy.Grant, now time.Time) (*response, error) {
	// The issued token never outlives a token it was made from.
	expiry := now.Add(server.config.Lifetime)
	if tokens.Subject.Expiry.Before(expiry) {
		expiry = tokens.Subject.Expiry
	}
	if tokens.Actor != nil && tokens.Actor.Expiry.Before(expiry) {
		expiry = tokens.Actor.Expiry
	}
	expiresIn := expiry.Unix() - now.Unix()
	if expiresIn <= 0 {
		// Accepted within the clock skew, but with no time left to pass on.
		return nil, invalidRequest("subject_token or actor_token has expired")
	}
	prefix, ok := server.config.SubjectPrefixes[tokens.Subject.Issuer]
	if !ok || len(grant.Audience) == 0 {
		return nil, errors.New("decided for an unknown issuer or without an audience")
	}
	out := claims{Issuer: server.config.Issuer, Subject: prefix + tokens.Subject.Subject,
		Audience: grant.Audience, Expiry: expiry.Unix(), IssuedAt: now.Unix(), ID: rand.Text(),
		ClientID: entry.clientID, Scope: strings.Join(grant.Scopes, " "), Act: delegation.Act}
	// RFC 7519 §4.1.3 allows a string for one audience, which more
	// resource servers read.
	if len(grant.Audience) == 1 {
		out.Audience = grant.Audience[0]
	}
	text, err := server.config.Signers[0].Sign("at+jwt", out)
	if err != nil {
		return nil, err
	}
	entry.id, entry.scope = out.ID, out.Scope
	return &response{AccessToken: text, IssuedTokenType: exchange.TokenTypeAccessToken,
		TokenType: "Bearer", ExpiresIn: expiresIn, Scope: out.Scope}, nil
}

func readBody(writer http.ResponseWriter, request *http.Request) ([]byte, error) {
	// RFC 8693 §2.1: parameters only in the body. A query string ends up
	// in logs, so a token in it is refused rather than ignored.
	if request.URL.RawQuery != "" {
		return nil, invalidRequest("the token endpoint takes no query string")
	}
	mediaType, _, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" {
		return nil, invalidRequest("Content-Type is not application/x-www-form-urlencoded")
	}
	body, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, exchange.BodyBytesMax))
	if err != nil {
		return nil, invalidRequest("request body is too large or was cut short")
	}
	return body, nil
}

func invalidRequest(description string) *exchange.Error {
	return &exchange.Error{Code: exchange.CodeInvalidRequest, Description: description}
}

// record is the log line of one request. It never holds a token or a secret.
type record struct {
	clientID      string
	subjectIssuer string
	subject       string
	actorIssuer   string
	actor         string
	targets       []string
	scope         string
	id            string
}

func (entry *record) tokens(tokens *exchange.Tokens) {
	entry.subjectIssuer, entry.subject = tokens.Subject.Issuer, tokens.Subject.Subject
	if tokens.Actor != nil {
		entry.actorIssuer, entry.actor = tokens.Actor.Issuer, tokens.Actor.Subject
	}
}

func (entry *record) write(ctx context.Context, log *slog.Logger, level slog.Level, outcome string, extra ...any) {
	log.Log(ctx, level, "token exchange", append([]any{"outcome", outcome,
		"client_id", entry.clientID, "subject_issuer", entry.subjectIssuer, "subject", entry.subject,
		"actor_issuer", entry.actorIssuer, "actor", entry.actor, "targets", entry.targets,
		"scope", entry.scope, "jti", entry.id}, extra...)...)
}
