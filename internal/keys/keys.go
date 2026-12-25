// Package keys keeps the JWK Sets of the configured issuers current.
package keys

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dyokto/trueque/internal/jwt"
)

const (
	// RefreshEvery is how often each jwks_uri is fetched, so how long a
	// rotated key can take to be picked up.
	RefreshEvery = 5 * time.Minute
	// StaleMax is how long an issuer's last keys are used while its
	// jwks_uri fails. After it the issuer's tokens are refused: a key it
	// has withdrawn would otherwise stay good for as long as it is down.
	StaleMax     = time.Hour
	fetchTimeout = 10 * time.Second
)

// Issuer is an issuer whose keys are fixed or come from a URI.
type Issuer struct {
	jwt.Issuer
	// URI is where the JWK Set is fetched. Empty means Keys is fixed.
	URI string
}

// Store holds the current verifier. Requests read it without a lock.
type Store struct {
	client  *http.Client
	log     *slog.Logger
	mutex   sync.Mutex // guards sources
	sources []source
	current atomic.Pointer[jwt.Verifier]
}

type source struct {
	issuer  Issuer
	fetched time.Time
}

// Open fetches every jwks_uri once. It fails if any of them does, so a
// server never starts with an issuer it cannot verify.
func Open(ctx context.Context, issuers []Issuer, transport http.RoundTripper, log *slog.Logger) (*Store, error) {
	store := &Store{log: log, client: &http.Client{
		Transport: transport,
		Timeout:   fetchTimeout,
		// The keys come from the configured URI or not at all.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	for _, issuer := range issuers {
		store.sources = append(store.sources, source{issuer: issuer})
	}
	if err := store.Refresh(ctx, time.Now()); err != nil {
		return nil, err
	}
	return store, nil
}

// Verifier is the verifier for the keys known now. It is nil when no
// issuer has usable keys, which exchange.VerifyTokens refuses.
func (store *Store) Verifier() *jwt.Verifier { return store.current.Load() }

// Run refreshes until ctx is done.
func (store *Store) Run(ctx context.Context) {
	ticker := time.NewTicker(RefreshEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := store.Refresh(ctx, time.Now()); err != nil && ctx.Err() == nil {
				store.log.Error("refresh issuer keys", "error", err)
			}
		}
	}
}

// Refresh fetches every URI and swaps the verifier. An issuer that cannot
// be reached keeps its last keys until StaleMax, then is left out; one that
// answers without a usable key is left out at once. The error joins every
// failed fetch.
func (store *Store) Refresh(ctx context.Context, now time.Time) error {
	store.mutex.Lock()
	defer store.mutex.Unlock()
	failures := make([]error, len(store.sources))
	var group sync.WaitGroup
	for index := range store.sources {
		if store.sources[index].issuer.URI == "" {
			continue
		}
		group.Go(func() {
			from := &store.sources[index]
			fetched, err := store.fetch(ctx, from.issuer.URI)
			if err != nil {
				failures[index] = fmt.Errorf("issuer %q: %w", from.issuer.Issuer.Issuer, err)
				// The issuer answered, and the answer has no key we can
				// use. That is not an outage: its old keys are withdrawn.
				if errors.Is(err, jwt.ErrJWKS) {
					from.fetched = time.Time{}
				}
				return
			}
			from.issuer.Keys, from.fetched = fetched, now
		})
	}
	group.Wait()
	usable := make([]jwt.Issuer, 0, len(store.sources))
	for index := range store.sources {
		from := &store.sources[index]
		if from.issuer.URI != "" && now.Sub(from.fetched) > StaleMax {
			continue
		}
		usable = append(usable, from.issuer.Issuer)
	}
	var verifier *jwt.Verifier
	if len(usable) > 0 {
		var err error
		if verifier, err = jwt.NewVerifier(usable); err != nil {
			return errors.Join(append(failures, err)...)
		}
	}
	store.current.Store(verifier)
	return errors.Join(failures...)
}

func (store *Store) fetch(ctx context.Context, uri string) ([]jwt.JWK, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, fmt.Errorf("jwks_uri: %w", err)
	}
	request.Header.Set("Accept", "application/jwk-set+json, application/json")
	response, err := store.client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("fetch keys: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch keys: status %d", response.StatusCode)
	}
	document, err := io.ReadAll(io.LimitReader(response.Body, jwt.JWKSBytesMax+1))
	if err != nil {
		return nil, fmt.Errorf("read keys: %w", err)
	}
	return jwt.ParseJWKS(document)
}
