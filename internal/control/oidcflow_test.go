package control

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/sira-labs/thawr/internal/store"
)

// fakeIdP is an IdentityProvider for flow tests: it hands out the
// identity set for a code, after checking the attempt's nonce and
// verifier came back unchanged.
type fakeIdP struct {
	mu        sync.Mutex
	down      bool
	ids       map[string]ExternalIdentity
	issued    map[string][2]string // state -> nonce, verifier
	exchanges int
}

func newFakeIdP() *fakeIdP {
	return &fakeIdP{ids: map[string]ExternalIdentity{}, issued: map[string][2]string{}}
}

func (p *fakeIdP) Issuer() string { return testIssuer }

func (p *fakeIdP) AuthCodeURL(_ context.Context, state, nonce, verifier string) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.down {
		return "", fmt.Errorf("%w: discovery", ErrProviderUnreachable)
	}
	p.issued[state] = [2]string{nonce, verifier}
	return "https://sso.example.com/auth?state=" + url.QueryEscape(state), nil
}

// Exchange expects code to be "<state>|<id key>" so the test can tie a
// code to its attempt and check the nonce and verifier.
func (p *fakeIdP) Exchange(_ context.Context, code, verifier, nonce string) (ExternalIdentity, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.exchanges++
	var state, key string
	for i := range code {
		if code[i] == '|' {
			state, key = code[:i], code[i+1:]
		}
	}
	if got := p.issued[state]; got != [2]string{nonce, verifier} {
		return ExternalIdentity{}, fmt.Errorf("%w: nonce or verifier changed", ErrProviderToken)
	}
	if key == "bad" {
		return ExternalIdentity{}, fmt.Errorf("%w: expired", ErrProviderToken)
	}
	id, ok := p.ids[key]
	if !ok {
		return ExternalIdentity{}, fmt.Errorf("%w: unknown code", ErrProviderToken)
	}
	return id, nil
}

type flowEnv struct {
	*oidcEnv
	idp  *fakeIdP
	clk  *clock
	flow *OIDCFlow
}

func newFlowEnv(t *testing.T) *flowEnv {
	t.Helper()
	env := newOIDCEnv(t, OIDCRules{CreateUsers: true, GroupsClaim: true})
	clk := newClock()
	idp := newFakeIdP()
	return &flowEnv{oidcEnv: env, idp: idp, clk: clk, flow: NewOIDCFlow(idp, env.logins, "Keycloak", clk.Now, quietLogger())}
}

func (e *flowEnv) pending() int {
	e.flow.mu.Lock()
	defer e.flow.mu.Unlock()
	return len(e.flow.attempts)
}

func (e *flowEnv) pendingOf(addr string) int {
	e.flow.mu.Lock()
	defer e.flow.mu.Unlock()
	return e.flow.count(addr)
}

func TestOIDCFlowLogin(t *testing.T) {
	env := newFlowEnv(t)
	ctx := context.Background()
	env.idp.ids["alice"] = ident("sub-1", "alice", "eng")
	state, authURL, err := env.flow.Start(ctx, "192.0.2.1")
	if err != nil || state == "" || authURL == "" {
		t.Fatalf("start: %q %q %v", state, authURL, err)
	}
	user, err := env.flow.Finish(ctx, state, state+"|alice")
	if err != nil || user.Name != "alice" {
		t.Fatalf("finish: %+v %v", user, err)
	}
	// The attempt is used up.
	if _, err := env.flow.Finish(ctx, state, state+"|alice"); !errors.Is(err, ErrOIDCState) {
		t.Errorf("second use of a state: %v", err)
	}
	if r := env.flow.Results(); r.OK != 1 || r.Refused != 1 || r.Error != 0 {
		t.Errorf("results %+v", r)
	}
	if env.flow.Name() != "Keycloak" {
		t.Errorf("name %q", env.flow.Name())
	}
}

func TestOIDCFlowRefusals(t *testing.T) {
	env := newFlowEnv(t)
	ctx := context.Background()

	state, _, err := env.flow.Start(ctx, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.flow.Finish(ctx, state, state+"|bad"); !errors.Is(err, ErrProviderToken) {
		t.Errorf("bad token: %v", err)
	}
	got, err := env.st.Audit().List(ctx, store.AuditQuery{Action: AuditLoginFailed})
	if err != nil || len(got) != 1 || got[0].Details["method"] != "oidc" {
		t.Errorf("refusal audit: %+v %v", got, err)
	}
	users, err := env.st.Users().List(ctx)
	if err != nil || len(users) != 0 {
		t.Errorf("a refused token created users: %+v %v", users, err)
	}

	// An attempt older than ten minutes is gone.
	state, _, err = env.flow.Start(ctx, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	env.clk.Advance(OIDCAttemptTTL + time.Second)
	if _, err := env.flow.Finish(ctx, state, state+"|alice"); !errors.Is(err, ErrOIDCState) {
		t.Errorf("expired attempt: %v", err)
	}

	// A discarded attempt (cookie mismatch at the callback) is gone.
	state, _, err = env.flow.Start(ctx, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	env.flow.Discard(state)
	if _, err := env.flow.Finish(ctx, state, state+"|alice"); !errors.Is(err, ErrOIDCState) {
		t.Errorf("discarded attempt: %v", err)
	}
	if env.idp.exchanges != 1 {
		t.Errorf("the provider was asked %d times; only the first attempt reached it", env.idp.exchanges)
	}
}

func TestOIDCFlowProviderDown(t *testing.T) {
	env := newFlowEnv(t)
	env.idp.down = true
	if _, _, err := env.flow.Start(context.Background(), "192.0.2.1"); !errors.Is(err, ErrProviderUnreachable) {
		t.Fatalf("start with the provider down: %v", err)
	}
	if n := env.pending(); n != 0 {
		t.Errorf("%d attempts kept after a failed start", n)
	}
}

func TestOIDCLoginRateLimited(t *testing.T) {
	env := newFlowEnv(t)
	ctx := context.Background()
	const addr = "198.51.100.7"

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		ok, lim int
	)
	for range OIDCStartsPerMinute + 1 {
		wg.Go(func() {
			_, _, err := env.flow.Start(ctx, addr)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				ok++
			case errors.Is(err, ErrRateLimited):
				lim++
			default:
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if ok != OIDCStartsPerMinute || lim != 1 {
		t.Fatalf("%d admitted, %d limited; want %d and 1", ok, lim, OIDCStartsPerMinute)
	}

	// Over time the bucket refills, but the address never holds more
	// than ten pending attempts: its oldest gives way.
	for range 30 {
		env.clk.Advance(6 * time.Second)
		if _, _, err := env.flow.Start(ctx, addr); err != nil {
			t.Fatal(err)
		}
		if n := env.pendingOf(addr); n > OIDCMaxPerAddress {
			t.Fatalf("%d pending attempts for one address", n)
		}
	}

	// The table holds at most OIDCMaxAttempts, from many addresses.
	for i := range OIDCMaxAttempts/OIDCMaxPerAddress + 5 {
		a := fmt.Sprintf("203.0.113.%d", i)
		for range OIDCMaxPerAddress {
			if _, _, err := env.flow.Start(ctx, a); err != nil {
				t.Fatal(err)
			}
		}
	}
	if n := env.pending(); n != OIDCMaxAttempts {
		t.Errorf("%d attempts pending, want the cap %d", n, OIDCMaxAttempts)
	}
}
