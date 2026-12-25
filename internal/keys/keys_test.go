package keys

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dyokto/trueque/internal/jwt"
	"github.com/dyokto/trueque/internal/testkit"
)

const audience = "https://sts.example.com"

func remote(uri string) []Issuer {
	return []Issuer{{URI: uri, Issuer: jwt.Issuer{Issuer: "https://idp.example.com",
		Audience: audience, Algorithms: []string{"EdDSA"}}}}
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func accepts(t *testing.T, store *Store, key testkit.Key) bool {
	t.Helper()
	verifier := store.Verifier()
	if verifier == nil {
		return false
	}
	_, err := verifier.Verify(key.Token(t, "JWT", map[string]any{"iss": "https://idp.example.com",
		"sub": "alice", "aud": audience, "exp": time.Now().Add(time.Minute).Unix()}), time.Now())
	return err == nil
}

func TestRotationAndOutage(t *testing.T) {
	first, second := testkit.NewKey(t), testkit.NewKey(t)
	var document atomic.Pointer[[]byte]
	serve := func(body []byte) { document.Store(&body) }
	serve(first.JWKS(t))
	web := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		body := *document.Load()
		if body == nil {
			writer.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = writer.Write(body)
	}))
	defer web.Close()
	ctx := context.Background()
	store, err := Open(ctx, remote(web.URL), http.DefaultTransport, quiet())
	if err != nil {
		t.Fatal(err)
	}
	if !accepts(t, store, first) || accepts(t, store, second) {
		t.Fatal("want the first key only")
	}
	serve(second.JWKS(t))
	if err := store.Refresh(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if accepts(t, store, first) || !accepts(t, store, second) {
		t.Fatal("want the second key only after the rotation")
	}
	// The issuer goes down: its keys live on, but not for ever.
	serve(nil)
	if err := store.Refresh(ctx, time.Now().Add(StaleMax/2)); err == nil {
		t.Fatal("a failed fetch is not reported")
	}
	if !accepts(t, store, second) {
		t.Fatal("keys dropped before StaleMax")
	}
	if err := store.Refresh(ctx, time.Now().Add(StaleMax+time.Minute)); err == nil {
		t.Fatal("a failed fetch is not reported")
	}
	if accepts(t, store, second) {
		t.Fatal("keys still used after StaleMax")
	}
	serve(second.JWKS(t))
	if err := store.Refresh(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	// An answer without keys withdraws them. It is not an outage.
	serve([]byte(`{"keys":[]}`))
	if err := store.Refresh(ctx, time.Now()); err == nil || accepts(t, store, second) {
		t.Fatalf("withdrawn key still used: %v", err)
	}
	serve(second.JWKS(t))
	if err := store.Refresh(ctx, time.Now()); err != nil || !accepts(t, store, second) {
		t.Fatalf("issuer did not come back: %v", err)
	}
}

func TestOpenRefusals(t *testing.T) {
	good := testkit.NewKey(t).JWKS(t)
	target := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write(good)
	}))
	defer target.Close()
	for name, handler := range map[string]http.HandlerFunc{
		"redirect": func(writer http.ResponseWriter, request *http.Request) {
			http.Redirect(writer, request, target.URL, http.StatusFound)
		},
		"not found": http.NotFound,
		"no keys":   func(writer http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(writer, `{"keys":[]}`) },
		"too large": func(writer http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(writer, strings.Repeat(" ", jwt.JWKSBytesMax)+string(good))
		},
	} {
		web := httptest.NewServer(handler)
		if _, err := Open(context.Background(), remote(web.URL), http.DefaultTransport, quiet()); err == nil {
			t.Errorf("%s: accepted", name)
		}
		web.Close()
	}
}
