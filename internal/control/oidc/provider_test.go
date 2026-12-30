package oidc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"github.com/coreos/go-oidc/v3/oidc/oidctest"
)

const (
	// outageCanary is the token endpoint's body during an outage; it
	// must not reach an error, so it cannot reach a log.
	outageCanary = "upstream-canary-7f3a"
	testClientID = "thawr"
	testKeyID    = "k1"
	testRedirect = "https://vpn.example.com/oidc/callback"
)

// fakeProvider is an OpenID Connect provider for tests: oidctest serves
// discovery and keys, and the token endpoint here hands out the ID token
// the test set for a code, after checking the PKCE verifier.
type fakeProvider struct {
	t     *testing.T
	srv   *httptest.Server
	key   *ecdsa.PrivateKey
	disco atomic.Int32
	now   time.Time

	mu    sync.Mutex
	codes map[string]fakeCode
}

type fakeCode struct {
	challenge string
	idToken   string
}

func newFakeProvider(t *testing.T) *fakeProvider {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeProvider{t: t, key: key, codes: map[string]fakeCode{}, now: time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)}
	op := &oidctest.Server{
		PublicKeys: []oidctest.PublicKey{{PublicKey: key.Public(), KeyID: testKeyID, Algorithm: gooidc.ES256}},
		Algorithms: []string{gooidc.ES256},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		f.disco.Add(1)
		op.ServeHTTP(w, r)
	})
	mux.Handle("/keys", op)
	mux.HandleFunc("/token", f.token)
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	op.SetIssuer(f.srv.URL)
	return f
}

func (f *fakeProvider) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil || r.Form.Get("grant_type") != "authorization_code" {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	if r.Form.Get("code") == "outage" {
		// A body without an OAuth error code: oauth2 puts it into the
		// RetrieveError's message.
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(outageCanary))
		return
	}
	if id, secret, ok := r.BasicAuth(); !ok || id != testClientID || secret != "test-secret" {
		if r.Form.Get("client_id") != testClientID || r.Form.Get("client_secret") != "test-secret" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
			return
		}
	}
	f.mu.Lock()
	c, ok := f.codes[r.Form.Get("code")]
	delete(f.codes, r.Form.Get("code"))
	f.mu.Unlock()
	if !ok || s256(r.Form.Get("code_verifier")) != c.challenge {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": c.idToken})
}

// issue registers code for the challenge of verifier and returns the
// signed ID token with claims on top of valid defaults.
func (f *fakeProvider) issue(code, verifier string, claims map[string]any) {
	f.issueRaw(code, verifier, f.sign(claims))
}

func (f *fakeProvider) issueRaw(code, verifier, idToken string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.codes[code] = fakeCode{challenge: s256(verifier), idToken: idToken}
}

func (f *fakeProvider) claims(extra map[string]any) map[string]any {
	c := map[string]any{
		"iss": f.srv.URL, "aud": testClientID, "sub": "sub-1", "nonce": "n1",
		"iat": f.now.Unix(), "exp": f.now.Add(time.Hour).Unix(),
		"preferred_username": "alice", "groups": []string{"eng", "ops"},
	}
	for k, v := range extra {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	return c
}

func (f *fakeProvider) sign(extra map[string]any) string {
	b, err := json.Marshal(f.claims(extra))
	if err != nil {
		f.t.Fatal(err)
	}
	return oidctest.SignIDToken(f.key, testKeyID, gooidc.ES256, string(b))
}

func (f *fakeProvider) provider(t *testing.T, mut func(*Options)) *Provider {
	t.Helper()
	o := Options{
		Issuer: f.srv.URL, ClientID: testClientID, ClientSecret: "test-secret", RedirectURL: testRedirect,
		Scopes: []string{"openid", "profile"}, UsernameClaim: "preferred_username", GroupsClaim: "groups",
		HTTPClient: f.srv.Client(), Now: func() time.Time { return f.now },
	}
	if mut != nil {
		mut(&o)
	}
	p, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func s256(v string) string {
	sum := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func TestPKCE(t *testing.T) {
	f := newFakeProvider(t)
	p := f.provider(t, nil)
	raw, err := p.AuthCodeURL(context.Background(), "st", "n1", "verifier-0123456789-0123456789-0123456789")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.HasPrefix(raw, f.srv.URL+"/auth?") {
		t.Fatalf("auth url %q: %v", raw, err)
	}
	q := u.Query()
	for k, want := range map[string]string{
		"response_type": "code", "client_id": testClientID, "redirect_uri": testRedirect, "scope": "openid profile",
		"state": "st", "nonce": "n1", "code_challenge_method": "S256",
		"code_challenge": s256("verifier-0123456789-0123456789-0123456789"),
	} {
		if q.Get(k) != want {
			t.Errorf("%s: %q, want %q", k, q.Get(k), want)
		}
	}
	if _, err := p.AuthCodeURL(context.Background(), "st", "", "v"); err == nil {
		t.Error("empty nonce accepted")
	}
}

func TestDiscoveryLazy(t *testing.T) {
	f := newFakeProvider(t)
	p := f.provider(t, func(o *Options) { o.DiscoveryTTL = time.Hour })
	if n := f.disco.Load(); n != 0 {
		t.Fatalf("New contacted the provider %d times", n)
	}
	ctx := context.Background()
	for range 3 {
		if _, err := p.AuthCodeURL(ctx, "s", "n", "v"); err != nil {
			t.Fatal(err)
		}
	}
	if n := f.disco.Load(); n != 1 {
		t.Errorf("discovery fetched %d times within its lifetime", n)
	}
	f.now = f.now.Add(61 * time.Minute)
	if _, err := p.AuthCodeURL(ctx, "s", "n", "v"); err != nil {
		t.Fatal(err)
	}
	if n := f.disco.Load(); n != 2 {
		t.Errorf("discovery not refreshed after an hour: %d", n)
	}

	gone := f.provider(t, func(o *Options) { o.Issuer = "http://127.0.0.1:1"; o.Timeout = time.Second })
	if _, err := gone.AuthCodeURL(ctx, "s", "n", "v"); !errors.Is(err, ErrUnreachable) {
		t.Errorf("unreachable provider: %v", err)
	}
}

func TestExchange(t *testing.T) {
	f := newFakeProvider(t)
	p := f.provider(t, nil)
	ctx := context.Background()
	f.issue("c1", "verifier-1", nil)
	id, err := p.Exchange(ctx, "c1", "verifier-1", "n1")
	if err != nil {
		t.Fatal(err)
	}
	if id.Issuer != f.srv.URL || id.Subject != "sub-1" || id.Username != "alice" || strings.Join(id.Groups, ",") != "eng,ops" {
		t.Errorf("identity: %+v", id)
	}
	// The code was used once.
	if _, err := p.Exchange(ctx, "c1", "verifier-1", "n1"); !errors.Is(err, ErrBadToken) {
		t.Errorf("reused code: %v", err)
	}
	if _, err := p.Exchange(ctx, "outage", "verifier-1", "n1"); !errors.Is(err, ErrUnreachable) || strings.Contains(err.Error(), outageCanary) {
		t.Errorf("token endpoint outage: %v", err)
	}
	f.issue("c2", "verifier-2", nil)
	if _, err := p.Exchange(ctx, "c2", "another-verifier", "n1"); !errors.Is(err, ErrBadToken) {
		t.Errorf("wrong verifier: %v", err)
	}
}

func TestVerifyIDToken(t *testing.T) {
	f := newFakeProvider(t)
	p := f.provider(t, nil)
	ctx := context.Background()
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := func(extra map[string]any) string {
		b, _ := json.Marshal(f.claims(extra))
		return base64.RawURLEncoding.EncodeToString(b)
	}
	unsigned := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"k1"}`)) + "." + payload(nil) + "."
	hsHead := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","kid":"k1"}`)) + "." + payload(nil)
	mac := hmac.New(sha256.New, []byte("test-secret"))
	mac.Write([]byte(hsHead))
	hmacToken := hsHead + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	otherKey, _ := json.Marshal(f.claims(nil))

	tests := map[string]string{
		"wrong nonce":        f.sign(map[string]any{"nonce": "n2"}),
		"no nonce":           f.sign(map[string]any{"nonce": nil}),
		"expired":            f.sign(map[string]any{"exp": f.now.Add(-time.Minute).Unix()}),
		"another audience":   f.sign(map[string]any{"aud": "someone-else"}),
		"another issuer":     f.sign(map[string]any{"iss": "https://evil.example.com"}),
		"issued in future":   f.sign(map[string]any{"iat": f.now.Add(time.Hour).Unix()}),
		"no subject":         f.sign(map[string]any{"sub": nil}),
		"empty subject":      f.sign(map[string]any{"sub": ""}),
		"another azp":        f.sign(map[string]any{"aud": []string{testClientID, "x"}, "azp": "x"}),
		"alg none":           unsigned,
		"hmac with secret":   hmacToken,
		"unknown key":        oidctest.SignIDToken(other, testKeyID, gooidc.ES256, string(otherKey)),
		"not a jwt":          "not.a.jwt",
		"empty token string": "",
	}
	for name, tok := range tests {
		code := "code-" + name
		f.issueRaw(code, "verifier", tok)
		if _, err := p.Exchange(ctx, code, "verifier", "n1"); !errors.Is(err, ErrBadToken) {
			t.Errorf("%s: %v, want ErrBadToken", name, err)
		}
	}
	// An azp naming this client is fine.
	f.issue("ok", "verifier", map[string]any{"aud": []string{testClientID, "x"}, "azp": testClientID})
	if _, err := p.Exchange(ctx, "ok", "verifier", "n1"); err != nil {
		t.Errorf("azp of this client: %v", err)
	}
}

func TestClaims(t *testing.T) {
	f := newFakeProvider(t)
	ctx := context.Background()
	tests := []struct {
		name     string
		claims   map[string]any
		mut      func(*Options)
		username string
		groups   string
	}{
		{name: "verified e-mail fallback", claims: map[string]any{"preferred_username": nil, "email": "bob.smith@example.com", "email_verified": true}, username: "bob.smith", groups: "eng,ops"},
		{name: "unverified e-mail", claims: map[string]any{"preferred_username": nil, "email": "bob@example.com", "email_verified": false}, username: "", groups: "eng,ops"},
		{name: "blank username falls back", claims: map[string]any{"preferred_username": " ", "email": "carol@example.com", "email_verified": true}, username: "carol", groups: "eng,ops"},
		{name: "one group as a string", claims: map[string]any{"groups": "admins"}, username: "alice", groups: "admins"},
		{name: "groups of another type", claims: map[string]any{"groups": []any{"a", 1}}, username: "alice", groups: ""},
		{name: "groups claim off", mut: func(o *Options) { o.GroupsClaim = "" }, username: "alice", groups: ""},
		{name: "custom claims", claims: map[string]any{"upn": "dave", "roles": []string{"r1"}},
			mut: func(o *Options) { o.UsernameClaim = "upn"; o.GroupsClaim = "roles" }, username: "dave", groups: "r1"},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := f.provider(t, tt.mut)
			code := "c" + string(rune('a'+i))
			f.issue(code, "v", tt.claims)
			id, err := p.Exchange(ctx, code, "v", "n1")
			if err != nil {
				t.Fatal(err)
			}
			if id.Username != tt.username || strings.Join(id.Groups, ",") != tt.groups {
				t.Errorf("username %q groups %v", id.Username, id.Groups)
			}
		})
	}
}

func TestClientTimeout(t *testing.T) {
	base := Options{Issuer: "https://sso.example.com", ClientID: "c", ClientSecret: "s", RedirectURL: testRedirect, Timeout: 3 * time.Second}
	p, err := New(base)
	if err != nil {
		t.Fatal(err)
	}
	if p.opts.HTTPClient.Timeout != 3*time.Second {
		t.Errorf("default client timeout %v", p.opts.HTTPClient.Timeout)
	}
	mine := &http.Client{Transport: http.DefaultTransport}
	base.HTTPClient = mine
	if p, err = New(base); err != nil {
		t.Fatal(err)
	}
	if mine.Timeout != 0 || p.opts.HTTPClient == mine || p.opts.HTTPClient.Timeout != 3*time.Second || p.opts.HTTPClient.Transport != mine.Transport {
		t.Errorf("caller's client changed or not copied: %+v", p.opts.HTTPClient)
	}
}

func TestNewRequiresOptions(t *testing.T) {
	base := Options{Issuer: "https://sso.example.com", ClientID: "c", ClientSecret: "s", RedirectURL: testRedirect}
	if _, err := New(base); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*Options){
		"issuer": func(o *Options) { o.Issuer = "" }, "client id": func(o *Options) { o.ClientID = "" },
		"secret": func(o *Options) { o.ClientSecret = "" }, "redirect": func(o *Options) { o.RedirectURL = "" },
	} {
		o := base
		mut(&o)
		if _, err := New(o); err == nil {
			t.Errorf("missing %s accepted", name)
		}
	}
}
