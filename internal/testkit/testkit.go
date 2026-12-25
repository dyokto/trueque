// Package testkit makes keys, tokens and configuration files for tests.
package testkit

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/dyokto/trueque/internal/jwt"
)

// Key is a fresh Ed25519 signing key.
type Key struct {
	PEM    []byte
	Signer *jwt.Signer
}

// NewKey makes a key.
func NewKey(t testing.TB) Key {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	document := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	signer, err := jwt.ParseSigner(document)
	if err != nil {
		t.Fatal(err)
	}
	return Key{PEM: document, Signer: signer}
}

// JWKS is the key as a JWK Set.
func (key Key) JWKS(t testing.TB) []byte {
	t.Helper()
	return Marshal(t, map[string]any{"keys": []jwt.PublicJWK{key.Signer.Public()}})
}

// Token signs claims.
func (key Key) Token(t testing.TB, mediaType string, claims map[string]any) string {
	t.Helper()
	text, err := key.Signer.Sign(mediaType, claims)
	if err != nil {
		t.Fatal(err)
	}
	return text
}

// Marshal is json.Marshal.
func Marshal(t testing.TB, value any) []byte {
	t.Helper()
	document, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return document
}

// Write writes a file into directory and returns its path.
func Write(t testing.TB, directory, name string, document []byte) string {
	t.Helper()
	path := filepath.Join(directory, name)
	if err := os.WriteFile(path, document, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// With returns a copy of base with the pairs set; a nil value deletes.
func With(base map[string]any, pairs ...any) map[string]any {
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
