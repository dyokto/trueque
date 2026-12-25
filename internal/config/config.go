// Package config reads the configuration file. Everything a request is
// checked against is in it, and a file that is not fully understood is
// refused.
package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dyokto/trueque/internal/jwt"
	"github.com/dyokto/trueque/internal/keys"
	"github.com/dyokto/trueque/internal/policy"
)

const (
	fileBytesMax    = 1 << 20
	clientsMax      = jwt.IssuersMax
	signingKeysMax  = 8
	lifetimeDefault = 5 * time.Minute
	lifetimeMax     = time.Hour
)

type file struct {
	Issuer               string        `json:"issuer"`
	Listen               string        `json:"listen"`
	TLSCertFile          string        `json:"tls_cert_file"`
	TLSKeyFile           string        `json:"tls_key_file"`
	BehindTLSProxy       bool          `json:"behind_tls_proxy"`
	SigningKeyFiles      []string      `json:"signing_key_files"`
	TokenLifetimeSeconds int           `json:"token_lifetime_seconds"`
	Issuers              []fileIssuer  `json:"issuers"`
	Clients              []fileClient  `json:"clients"`
	Rules                []policy.Rule `json:"rules"`
}

type fileIssuer struct {
	Issuer              string   `json:"issuer"`
	Audience            string   `json:"audience"`
	Algorithms          []string `json:"algorithms"`
	JWKSFile            string   `json:"jwks_file"`
	JWKSURI             string   `json:"jwks_uri"`
	Types               []string `json:"types"`
	UntypedAccessTokens bool     `json:"untyped_access_tokens"`
	SubjectPrefix       string   `json:"subject_prefix"`
}

type fileClient struct {
	ClientID     string   `json:"client_id"`
	SecretSHA256 string   `json:"secret_sha256"`
	JWKSFile     string   `json:"jwks_file"`
	Algorithms   []string `json:"algorithms"`
}

// Config is a checked configuration.
type Config struct {
	Issuer                  string
	Listen                  string
	TLSCertFile, TLSKeyFile string
	Lifetime                time.Duration
	// Signers holds at least one key. The first signs, all are published,
	// so a new key can be published before it is used.
	Signers []*jwt.Signer
	Issuers []keys.Issuer
	// SubjectPrefixes maps an issuer to what its "sub" values are prefixed
	// with in issued tokens.
	SubjectPrefixes map[string]string
	// SecretHashes maps a client_id to the SHA-256 of its secret.
	SecretHashes map[string][sha256.Size]byte
	// Assertions verifies private_key_jwt client assertions. It is nil
	// when no client uses them.
	Assertions *jwt.Verifier
	Policy     *policy.Policy
}

// Load reads and checks the file at path. Relative paths in it are
// relative to its directory.
func Load(path string) (*Config, error) {
	document, err := readFile(path)
	if err != nil {
		return nil, err
	}
	raw, err := parse(document)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	loaded, err := raw.check(filepath.Dir(path))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	return loaded, nil
}

func parse(document []byte) (*file, error) {
	// encoding/json keeps the last of two members with one name, which
	// would hide a rule or an issuer. CheckDocument refuses them.
	if err := jwt.CheckDocument(document); err != nil {
		return nil, err
	}
	if err := checkNames(document); err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(document))
	decoder.DisallowUnknownFields()
	raw := &file{}
	if err := decoder.Decode(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// checkNames refuses a member name with an upper-case letter or anything
// else outside [a-z0-9_]. encoding/json matches names without regard to
// case, so "Impersonation" would silently override "impersonation".
func checkNames(document []byte) error {
	var value any
	if err := json.Unmarshal(document, &value); err != nil {
		return err
	}
	pending := []any{value}
	for len(pending) > 0 {
		current := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		switch typed := current.(type) {
		case []any:
			pending = append(pending, typed...)
		case map[string]any:
			for name, member := range typed {
				if strings.ContainsFunc(name, notNameCharacter) {
					return fmt.Errorf("unknown member %q", name)
				}
				pending = append(pending, member)
			}
		}
	}
	return nil
}

func notNameCharacter(character rune) bool {
	return (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '_'
}

func (raw *file) check(directory string) (*Config, error) {
	out := &Config{Issuer: raw.Issuer, Lifetime: lifetimeDefault,
		SubjectPrefixes: map[string]string{}, SecretHashes: map[string][sha256.Size]byte{}}
	if err := checkIssuerURL(raw.Issuer); err != nil {
		return nil, err
	}
	if raw.TokenLifetimeSeconds != 0 {
		// Compared as seconds, so a huge value cannot overflow a Duration.
		if raw.TokenLifetimeSeconds < 1 || raw.TokenLifetimeSeconds > int(lifetimeMax/time.Second) {
			return nil, fmt.Errorf("token_lifetime_seconds is not between 1 and %d", int(lifetimeMax/time.Second))
		}
		out.Lifetime = time.Duration(raw.TokenLifetimeSeconds) * time.Second
	}
	for _, step := range []func(string, *Config) error{raw.checkListen, raw.checkSigners,
		raw.checkIssuers, raw.checkClients, raw.checkRules} {
		if err := step(directory, out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// checkIssuerURL applies RFC 8414 §2: an https URL without query or
// fragment. http is accepted for a loopback host only.
func checkIssuerURL(issuer string) error {
	parsed, err := checkURL("issuer", issuer)
	if err != nil {
		return err
	}
	if strings.ContainsAny(issuer, "?#") {
		return errors.New("issuer has a query or fragment")
	}
	// The path becomes part of the routes, so keep to what needs no
	// escaping or cleaning. A trailing slash would make "//token".
	if strings.HasSuffix(issuer, "/") || strings.Contains(parsed.Path, "//") ||
		strings.ContainsAny(issuer, "%{}") || strings.Contains(parsed.Path+"/", "/./") ||
		strings.Contains(parsed.Path+"/", "/../") {
		return errors.New("issuer path is not in a plain form, or ends in a slash")
	}
	return nil
}

func checkURL(name, value string) (*url.URL, error) {
	parsed, err := url.Parse(value)
	if err != nil {
		return nil, fmt.Errorf("%s is not a URL", name)
	}
	if parsed.Host == "" || parsed.User != nil {
		return nil, fmt.Errorf("%s needs a host and no userinfo", name)
	}
	if parsed.Scheme != "https" && (parsed.Scheme != "http" || !loopback(parsed.Hostname())) {
		return nil, fmt.Errorf("%s is not https", name)
	}
	return parsed, nil
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	address := net.ParseIP(host)
	return address != nil && address.IsLoopback()
}

// checkListen refuses to serve plain HTTP off the machine unless the
// configuration says that a proxy in front terminates TLS: RFC 6749 §3.2
// requires TLS at the token endpoint.
func (raw *file) checkListen(directory string, out *Config) error {
	host, _, err := net.SplitHostPort(raw.Listen)
	if err != nil {
		return errors.New("listen is not host:port")
	}
	if (raw.TLSCertFile == "") != (raw.TLSKeyFile == "") {
		return errors.New("tls_cert_file and tls_key_file go together")
	}
	if raw.TLSCertFile == "" && !raw.BehindTLSProxy && !loopback(host) {
		return errors.New("listen is not a loopback address: set tls_cert_file and tls_key_file, or behind_tls_proxy")
	}
	out.Listen = raw.Listen
	if raw.TLSCertFile != "" {
		out.TLSCertFile = resolve(directory, raw.TLSCertFile)
		out.TLSKeyFile = resolve(directory, raw.TLSKeyFile)
	}
	return nil
}

func (raw *file) checkSigners(directory string, out *Config) error {
	if len(raw.SigningKeyFiles) == 0 || len(raw.SigningKeyFiles) > signingKeysMax {
		return fmt.Errorf("signing_key_files needs 1 to %d files", signingKeysMax)
	}
	seen := map[string]bool{}
	for index, name := range raw.SigningKeyFiles {
		document, err := readFile(resolve(directory, name))
		if err != nil {
			return fmt.Errorf("signing_key_files[%d]: %w", index, err)
		}
		signer, err := jwt.ParseSigner(document)
		if err != nil {
			return fmt.Errorf("signing_key_files[%d]: %w", index, err)
		}
		if seen[signer.Public().KeyID] {
			return fmt.Errorf("signing_key_files[%d]: same key twice", index)
		}
		seen[signer.Public().KeyID] = true
		out.Signers = append(out.Signers, signer)
	}
	return nil
}

func (raw *file) checkIssuers(directory string, out *Config) error {
	check := make([]jwt.Issuer, 0, len(raw.Issuers))
	for index, from := range raw.Issuers {
		issuer := keys.Issuer{URI: from.JWKSURI, Issuer: jwt.Issuer{Issuer: from.Issuer,
			Audience: from.Audience, Algorithms: from.Algorithms, Types: from.Types,
			UntypedAccessTokens: from.UntypedAccessTokens}}
		var err error
		switch {
		case from.Issuer == raw.Issuer:
			// Our own tokens, exchanged again for the hop after next.
			if from.JWKSFile != "" || from.JWKSURI != "" || len(from.Algorithms) != 0 || from.SubjectPrefix != "" {
				err = errors.New("this server's own issuer takes no keys, algorithms or subject_prefix")
			}
			issuer.Types = []string{"at+jwt"}
			for _, signer := range out.Signers {
				issuer.Algorithms = append(issuer.Algorithms, signer.Public().Algorithm)
				issuer.Keys = append(issuer.Keys, signer.Key())
			}
		case (from.JWKSFile == "") == (from.JWKSURI == ""):
			err = errors.New("needs one of jwks_file and jwks_uri")
		case from.JWKSFile != "":
			issuer.Keys, err = readKeys(directory, from.JWKSFile)
		default:
			_, err = checkURL("jwks_uri", from.JWKSURI)
		}
		if err != nil {
			return fmt.Errorf("issuers[%d]: %w", index, err)
		}
		out.Issuers = append(out.Issuers, issuer)
		out.SubjectPrefixes[from.Issuer] = from.SubjectPrefix
		// Check the rest of an issuer whose keys are not here yet by
		// standing in a key of ours.
		if issuer.URI != "" {
			issuer.Keys = []jwt.JWK{out.Signers[0].Key()}
		}
		check = append(check, issuer.Issuer)
	}
	_, err := jwt.NewVerifier(check)
	return err
}

func (raw *file) checkClients(directory string, out *Config) error {
	if len(raw.Clients) == 0 || len(raw.Clients) > clientsMax {
		return fmt.Errorf("clients needs 1 to %d entries", clientsMax)
	}
	seen := map[string]bool{}
	var assertions []jwt.Issuer
	for index, from := range raw.Clients {
		if from.ClientID == "" || seen[from.ClientID] {
			return fmt.Errorf("clients[%d]: client_id is empty or repeated", index)
		}
		seen[from.ClientID] = true
		if (from.SecretSHA256 == "") == (from.JWKSFile == "") {
			return fmt.Errorf("clients[%d]: needs one of secret_sha256 and jwks_file", index)
		}
		if from.SecretSHA256 != "" {
			sum, err := hex.DecodeString(from.SecretSHA256)
			if err != nil || len(sum) != sha256.Size {
				return fmt.Errorf("clients[%d]: secret_sha256 is not 64 hex digits", index)
			}
			// The hash of an unset shell variable is an easy mistake, with
			// printf or with echo.
			if [sha256.Size]byte(sum) == sha256.Sum256(nil) || [sha256.Size]byte(sum) == sha256.Sum256([]byte("\n")) {
				return fmt.Errorf("clients[%d]: secret_sha256 is the hash of an empty secret", index)
			}
			if len(from.Algorithms) != 0 {
				return fmt.Errorf("clients[%d]: algorithms goes with jwks_file", index)
			}
			out.SecretHashes[from.ClientID] = [sha256.Size]byte(sum)
			continue
		}
		clientKeys, err := readKeys(directory, from.JWKSFile)
		if err != nil {
			return fmt.Errorf("clients[%d]: %w", index, err)
		}
		// RFC 7523 §3: iss and sub are the client_id, aud is this server.
		assertions = append(assertions, jwt.Issuer{Issuer: from.ClientID, Audience: raw.Issuer,
			Algorithms: from.Algorithms, Keys: clientKeys})
	}
	if len(assertions) == 0 {
		return nil
	}
	var err error
	if out.Assertions, err = jwt.NewVerifier(assertions); err != nil {
		return fmt.Errorf("client assertions: %w", err)
	}
	return nil
}

// checkRules builds the policy and checks its names against the rest of
// the file, where a typing mistake would only show up as a refusal.
func (raw *file) checkRules(_ string, out *Config) error {
	var err error
	if out.Policy, err = policy.New(raw.Rules); err != nil {
		return err
	}
	clients := map[string]bool{}
	for _, client := range raw.Clients {
		clients[client.ClientID] = true
	}
	var subjectIssuers []string
	seen := map[string]bool{}
	for index, rule := range raw.Rules {
		for _, client := range rule.Clients {
			if !clients[client] {
				return fmt.Errorf("rules[%d]: client %q is not in clients", index, client)
			}
		}
		if _, ok := out.SubjectPrefixes[rule.SubjectIssuer]; !ok {
			return fmt.Errorf("rules[%d]: subject_issuer %q is not in issuers", index, rule.SubjectIssuer)
		}
		for _, actor := range rule.Actors {
			if _, ok := out.SubjectPrefixes[actor.Issuer]; !ok {
				return fmt.Errorf("rules[%d]: actor issuer %q is not in issuers", index, actor.Issuer)
			}
		}
		// Our own tokens already carry a prefixed sub.
		if !seen[rule.SubjectIssuer] && rule.SubjectIssuer != raw.Issuer {
			seen[rule.SubjectIssuer] = true
			subjectIssuers = append(subjectIssuers, rule.SubjectIssuer)
		}
	}
	return checkPrefixes(subjectIssuers, out.SubjectPrefixes)
}

// checkPrefixes makes sure one "sub" in an issued token cannot stand for
// subjects of two issuers. The token names this server as "iss", so a
// resource server could not tell two issuers' "alice" apart. With no
// prefix being the start of another, a sub has one origin.
func checkPrefixes(issuers []string, prefixes map[string]string) error {
	for index, one := range issuers {
		for _, other := range issuers[index+1:] {
			if strings.HasPrefix(prefixes[one], prefixes[other]) || strings.HasPrefix(prefixes[other], prefixes[one]) {
				return fmt.Errorf("issuers %q and %q could issue the same sub: give each a subject_prefix, neither the start of the other",
					one, other)
			}
		}
	}
	return nil
}

func readKeys(directory, name string) ([]jwt.JWK, error) {
	document, err := readFile(resolve(directory, name))
	if err != nil {
		return nil, err
	}
	return jwt.ParseJWKS(document)
}

func resolve(directory, name string) string {
	if filepath.IsAbs(name) {
		return name
	}
	return filepath.Join(directory, name)
}

func readFile(path string) (document []byte, err error) {
	opened, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, opened.Close()) }()
	document, err = io.ReadAll(io.LimitReader(opened, fileBytesMax+1))
	if err != nil {
		return nil, err
	}
	if len(document) > fileBytesMax {
		return nil, fmt.Errorf("%s is over %d bytes", filepath.Base(path), fileBytesMax)
	}
	return document, nil
}
