package control

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sira-labs/thawr/internal/store"
)

// Limits of the OIDC login attempt table (spec 017, login flow step 2).
const (
	// OIDCAttemptTTL is how long a started login may take to come back.
	OIDCAttemptTTL = 10 * time.Minute
	// OIDCMaxAttempts bounds the table; the oldest attempt goes first.
	OIDCMaxAttempts = 1000
	// OIDCMaxPerAddress bounds one client address's pending attempts; a
	// further start replaces that address's own oldest.
	OIDCMaxPerAddress = 10
	// OIDCStartsPerMinute is the token bucket of starts per address.
	OIDCStartsPerMinute = 10

	oidcDiscoveryLogEvery = time.Minute
)

// ErrOIDCState marks a callback whose state names no pending attempt:
// unknown, expired, used, evicted or not matching the browser's cookie.
var ErrOIDCState = errors.New("unknown or expired login attempt")

// OIDCResult counts finished OIDC logins for the metric
// thawr_oidc_logins_total.
type OIDCResult struct {
	OK, Refused, Error uint64
}

type oidcAttempt struct {
	nonce, verifier, addr string
	created               time.Time
}

type oidcBucket struct {
	tokens float64
	last   time.Time
}

// OIDCFlow runs the browser side of an OIDC login: it starts attempts,
// bounded per client address, and finishes them at the callback by
// exchanging the code and mapping the identity to a local user.
type OIDCFlow struct {
	provider IdentityProvider
	logins   *OIDCLogins
	name     string
	now      func() time.Time
	log      *slog.Logger

	mu       sync.Mutex
	attempts map[string]oidcAttempt
	buckets  map[string]oidcBucket
	lastWarn time.Time
	ok       atomic.Uint64
	refused  atomic.Uint64
	failed   atomic.Uint64
}

// NewOIDCFlow builds the flow. name labels the login button.
func NewOIDCFlow(provider IdentityProvider, logins *OIDCLogins, name string, now func() time.Time, log *slog.Logger) *OIDCFlow {
	return &OIDCFlow{
		provider: provider, logins: logins, name: name, now: now, log: log,
		attempts: map[string]oidcAttempt{}, buckets: map[string]oidcBucket{},
	}
}

// Name is the provider's label for the login button.
func (f *OIDCFlow) Name() string { return f.name }

// Results returns the finished logins since start.
func (f *OIDCFlow) Results() OIDCResult {
	return OIDCResult{OK: f.ok.Load(), Refused: f.refused.Load(), Error: f.failed.Load()}
}

// Start begins a login for the client at addr. It returns the state,
// which the caller binds to the browser in a cookie, and the URL of the
// provider's authorization endpoint. ErrRateLimited means addr started
// too many logins in the last minute; ErrProviderUnreachable that the
// discovery document could not be fetched.
func (f *OIDCFlow) Start(ctx context.Context, addr string) (state, authURL string, err error) {
	state, a, err := f.reserve(addr)
	if err != nil {
		return "", "", err
	}
	authURL, err = f.provider.AuthCodeURL(ctx, state, a.nonce, a.verifier)
	if err != nil {
		f.Discard(state)
		f.unreachable(err)
		return "", "", err
	}
	return state, authURL, nil
}

// reserve takes a start from addr's bucket and records the attempt in
// one locked step, so concurrent starts cannot pass the limit.
func (f *OIDCFlow) reserve(addr string) (string, oidcAttempt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.now()
	f.sweep(now)
	b, ok := f.buckets[addr]
	if !ok {
		b = oidcBucket{tokens: OIDCStartsPerMinute, last: now}
	}
	b.tokens = min(OIDCStartsPerMinute, b.tokens+now.Sub(b.last).Minutes()*OIDCStartsPerMinute)
	b.last = now
	if b.tokens < 1 {
		f.buckets[addr] = b
		return "", oidcAttempt{}, ErrRateLimited
	}
	b.tokens--
	f.buckets[addr] = b

	var parts [3]string
	for i := range parts {
		s, err := f.random()
		if err != nil {
			return "", oidcAttempt{}, fmt.Errorf("control: oidc attempt: %w", err)
		}
		parts[i] = s
	}
	if f.count(addr) >= OIDCMaxPerAddress {
		f.evictOldest(addr)
	}
	if len(f.attempts) >= OIDCMaxAttempts {
		f.evictOldest("")
	}
	a := oidcAttempt{nonce: parts[1], verifier: parts[2], addr: addr, created: now}
	f.attempts[parts[0]] = a
	return parts[0], a, nil
}

// Discard deletes the attempt of state, if any; a callback that fails
// before Finish still uses the attempt up.
func (f *OIDCFlow) Discard(state string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.attempts, state)
}

// Finish completes the attempt of state with the code the provider sent
// back. The attempt is used up whatever happens. It returns the local
// user to start a session for, or ErrOIDCState, ErrProviderUnreachable,
// ErrProviderToken or ErrIdentityRefused.
func (f *OIDCFlow) Finish(ctx context.Context, state, code string) (store.User, error) {
	f.mu.Lock()
	a, ok := f.attempts[state]
	delete(f.attempts, state)
	f.mu.Unlock()
	if !ok || f.now().Sub(a.created) > OIDCAttemptTTL {
		f.refused.Add(1)
		return store.User{}, ErrOIDCState
	}
	id, err := f.provider.Exchange(ctx, code, a.verifier, a.nonce)
	switch {
	case errors.Is(err, ErrProviderUnreachable):
		f.failed.Add(1)
		f.unreachable(err)
		return store.User{}, err
	case err != nil:
		f.refused.Add(1)
		// The token is refused before any lookup and changes nothing
		// but the audit log; its attempt was rate limited at the start.
		f.log.Warn("oidc login refused", "issuer", f.provider.Issuer(), "err", err)
		id := ExternalIdentity{Issuer: f.provider.Issuer()}
		if aerr := f.logins.recordRefusal(ctx, f.logins.store, id, "the identity provider's answer failed a check"); aerr != nil {
			f.log.Error("audit oidc refusal", "err", aerr)
		}
		return store.User{}, err
	}
	user, err := f.logins.Login(ctx, id)
	switch {
	case errors.Is(err, ErrIdentityRefused):
		f.refused.Add(1)
	case err != nil:
		f.failed.Add(1)
	default:
		f.ok.Add(1)
	}
	return user, err
}

// unreachable logs a provider outage at most once a minute.
func (f *OIDCFlow) unreachable(err error) {
	if !errors.Is(err, ErrProviderUnreachable) {
		return
	}
	f.mu.Lock()
	now := f.now()
	quiet := !f.lastWarn.IsZero() && now.Sub(f.lastWarn) < oidcDiscoveryLogEvery
	if !quiet {
		f.lastWarn = now
	}
	f.mu.Unlock()
	if !quiet {
		f.log.Warn("oidc discovery failed", "issuer", f.provider.Issuer(), "err", err)
	}
}

// sweep drops expired attempts and buckets that have refilled; f.mu is
// held.
func (f *OIDCFlow) sweep(now time.Time) {
	for k, a := range f.attempts {
		if now.Sub(a.created) > OIDCAttemptTTL {
			delete(f.attempts, k)
		}
	}
	for k, b := range f.buckets {
		if now.Sub(b.last) >= time.Minute {
			delete(f.buckets, k)
		}
	}
}

// count is the number of addr's pending attempts; f.mu is held.
func (f *OIDCFlow) count(addr string) int {
	n := 0
	for _, a := range f.attempts {
		if a.addr == addr {
			n++
		}
	}
	return n
}

// evictOldest drops the oldest attempt of addr, or of anyone when addr
// is empty; f.mu is held. The table is small enough for a scan.
func (f *OIDCFlow) evictOldest(addr string) {
	var (
		oldest string
		at     time.Time
	)
	for k, a := range f.attempts {
		if addr != "" && a.addr != addr {
			continue
		}
		if oldest == "" || a.created.Before(at) {
			oldest, at = k, a.created
		}
	}
	delete(f.attempts, oldest)
}

func (f *OIDCFlow) random() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}
