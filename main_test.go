package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dyokto/trueque/internal/exchange"
	"github.com/dyokto/trueque/internal/testkit"
)

// lockedBuffer is written by the server while the test reads it.
type lockedBuffer struct {
	mutex  sync.Mutex
	buffer bytes.Buffer
}

func (b *lockedBuffer) Write(chunk []byte) (int, error) {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	return b.buffer.Write(chunk)
}

func (b *lockedBuffer) String() string {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	return b.buffer.String()
}

// TestServe runs the command as a user would: an issuer that publishes its
// keys, a configuration file, one exchange over TCP, one refusal, shutdown.
func TestServe(t *testing.T) {
	key := testkit.NewKey(t)
	idp := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write(key.JWKS(t))
	}))
	defer idp.Close()
	directory := t.TempDir()
	testkit.Write(t, directory, "sign.pem", testkit.NewKey(t).PEM)
	sum := sha256.Sum256([]byte("secret"))
	document := map[string]any{
		"issuer": "http://127.0.0.1", "listen": "127.0.0.1:0", "signing_key_files": []string{"sign.pem"},
		"issuers": []any{map[string]any{"issuer": idp.URL, "audience": "trueque",
			"algorithms": []string{"EdDSA"}, "jwks_uri": idp.URL + "/keys"}},
		"clients": []any{map[string]any{"client_id": "gateway", "secret_sha256": hex.EncodeToString(sum[:])}},
		"rules": []any{map[string]any{"clients": []string{"gateway"}, "subject_issuer": idp.URL,
			"subjects": []string{"alice"}, "impersonation": true, "audiences": []string{"https://api.example.com"}}},
	}
	path := testkit.Write(t, directory, "config.json", testkit.Marshal(t, document))
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	var stdout, stderr lockedBuffer
	done := make(chan int, 1)
	go func() { done <- run(ctx, []string{"serve", "-config", path}, &stdout, &stderr) }()

	address := ""
	pattern := regexp.MustCompile(`"msg":"listening","address":"([^"]+)"`)
	for deadline := time.Now().Add(10 * time.Second); address == ""; time.Sleep(10 * time.Millisecond) {
		if match := pattern.FindStringSubmatch(stderr.String()); match != nil {
			address = match[1]
		} else if time.Now().After(deadline) {
			t.Fatalf("did not start: %s", stderr.String())
		}
	}
	ask := func(subject string) (int, map[string]any) {
		token := key.Token(t, "JWT", map[string]any{"iss": idp.URL, "sub": subject, "aud": "trueque",
			"exp": time.Now().Add(time.Minute).Unix()})
		form := url.Values{"grant_type": {exchange.GrantType}, "subject_token": {token},
			"subject_token_type": {exchange.TokenTypeJWT}, "audience": {"https://api.example.com"}}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+address+"/token",
			strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.SetBasicAuth("gateway", "secret")
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = response.Body.Close() }()
		text, _ := io.ReadAll(response.Body)
		var body map[string]any
		if err := json.Unmarshal(text, &body); err != nil {
			t.Fatalf("%v: %s", err, text)
		}
		return response.StatusCode, body
	}
	if code, body := ask("alice"); code != http.StatusOK || body["access_token"] == nil {
		t.Fatalf("alice: %d %v", code, body)
	}
	if code, body := ask("bob"); code != http.StatusBadRequest || body["access_token"] != nil {
		t.Fatalf("bob: %d %v", code, body)
	}
	stop()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit %d: %s", code, stderr.String())
		}
	case <-time.After(15 * time.Second):
		t.Fatal("did not shut down")
	}

	idp.Close()
	if code := run(context.Background(), []string{"check", "-config", path}, &stdout, &stderr); code != 0 {
		t.Fatalf("check: exit %d: %s", code, stderr.String())
	}
	if code := run(context.Background(), []string{"serve", "-config", path}, &stdout, &stderr); code != 1 {
		t.Fatalf("serve started without its issuer's keys: exit %d", code)
	}
}

func TestUsage(t *testing.T) {
	for _, arguments := range [][]string{nil, {"run"}, {"serve"}, {"check", "-config", "x", "y"}, {"serve", "-insecure"}} {
		if code := run(context.Background(), arguments, io.Discard, io.Discard); code != 2 {
			t.Errorf("%q: exit %d, want 2", arguments, code)
		}
	}
	if code := run(context.Background(), []string{"check", "-config", "missing.json"}, io.Discard, io.Discard); code != 1 {
		t.Errorf("missing file: exit %d, want 1", code)
	}
}
