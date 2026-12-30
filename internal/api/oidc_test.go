package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sira-labs/thawr/internal/control"
)

const testOIDCIssuer = "https://sso.example.com"

// stubIdP is an IdentityProvider that logs in "carol" for the code
// "ok", refuses "bad" and can be switched off.
type stubIdP struct {
	mu     sync.Mutex
	down   bool
	issued map[string]string // state -> nonce
}

func (p *stubIdP) Issuer() string { return testOIDCIssuer }

func (p *stubIdP) AuthCodeURL(_ context.Context, state, nonce, _ string) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.down {
		return "", fmt.Errorf("%w: discovery", control.ErrProviderUnreachable)
	}
	p.issued[state] = nonce
	return testOIDCIssuer + "/auth?state=" + state, nil
}

func (p *stubIdP) Exchange(_ context.Context, code, _, _ string) (control.ExternalIdentity, error) {
	switch code {
	case "ok":
		return control.ExternalIdentity{Issuer: testOIDCIssuer, Subject: "sub-9", Username: "carol"}, nil
	case "taken":
		return control.ExternalIdentity{Issuer: testOIDCIssuer, Subject: "sub-8", Username: "alice"}, nil
	default:
		return control.ExternalIdentity{}, fmt.Errorf("%w: expired", control.ErrProviderToken)
	}
}

type oidcRESTEnv struct {
	*restEnv
	idp *stubIdP
}

func newOIDCRESTEnv(t *testing.T) *oidcRESTEnv {
	t.Helper()
	idp := &stubIdP{issued: map[string]string{}}
	env := newRESTEnv(t, func(d *RESTDeps, e *restEnv) {
		quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
		logins := control.NewOIDCLogins(e.st, control.OIDCRules{Issuer: testOIDCIssuer, CreateUsers: true}, time.Now, quiet).
			WithAuditor(control.NewAuditor(time.Now))
		d.OIDC = control.NewOIDCFlow(idp, logins, "Keycloak", time.Now, quiet)
	})
	return &oidcRESTEnv{restEnv: env, idp: idp}
}

func get(h http.Handler, target string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
	req.RemoteAddr = "192.0.2.10:40000"
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func cookieNamed(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// start runs GET /oidc/login and returns the state cookie.
func (e *oidcRESTEnv) start(t *testing.T) *http.Cookie {
	t.Helper()
	rec := get(e.handler, "/oidc/login")
	if rec.Code != http.StatusFound {
		t.Fatalf("login start: %d %s", rec.Code, rec.Body)
	}
	c := cookieNamed(rec, OIDCStateCookie)
	if c == nil || c.Value == "" {
		t.Fatal("no state cookie")
	}
	return c
}

func TestAuthMethods(t *testing.T) {
	plain := newRESTEnv(t)
	rec := get(plain.handler, "/api/v1/auth/methods")
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"local":true}` {
		t.Errorf("without OIDC: %d %s", rec.Code, rec.Body)
	}
	env := newOIDCRESTEnv(t)
	var m authMethods
	rec = get(env.handler, "/api/v1/auth/methods")
	if err := json.NewDecoder(rec.Body).Decode(&m); err != nil || !m.Local || m.OIDC == nil || m.OIDC.Name != "Keycloak" {
		t.Errorf("with OIDC: %+v %v", m, err)
	}
}

func TestOIDCRoutesOffWithoutConfig(t *testing.T) {
	plain := newRESTEnv(t)
	env := newOIDCRESTEnv(t)
	for name, h := range map[string]http.Handler{"no oidc": plain.handler, "admin socket": env.local} {
		for _, path := range []string{"/oidc/login", "/oidc/callback?state=x&code=y", "/oidc/other"} {
			if rec := get(h, path); rec.Code != http.StatusNotFound {
				t.Errorf("%s %s: %d", name, path, rec.Code)
			}
		}
	}
}

func TestOIDCLoginRedirect(t *testing.T) {
	env := newOIDCRESTEnv(t)
	rec := get(env.handler, "/oidc/login")
	if rec.Code != http.StatusFound {
		t.Fatalf("status %d", rec.Code)
	}
	c := cookieNamed(rec, OIDCStateCookie)
	if c == nil || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/oidc/" || c.MaxAge != 600 {
		t.Fatalf("state cookie %+v", c)
	}
	if loc := rec.Header().Get("Location"); loc != testOIDCIssuer+"/auth?state="+c.Value {
		t.Errorf("redirect to %q", loc)
	}

	env.idp.down = true
	rec = get(env.handler, "/oidc/login")
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "cannot be reached") ||
		!strings.Contains(rec.Body.String(), `href="/"`) {
		t.Errorf("provider down: %d %s", rec.Code, rec.Body)
	}
}

func TestOIDCCallbackCreatesSession(t *testing.T) {
	env := newOIDCRESTEnv(t)
	c := env.start(t)
	rec := get(env.handler, "/oidc/callback?code=ok&state="+c.Value, c)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
		t.Fatalf("callback: %d %q %s", rec.Code, rec.Header().Get("Location"), rec.Body)
	}
	sess := cookieNamed(rec, SessionCookie)
	if sess == nil || sess.Value == "" || !sess.HttpOnly || !sess.Secure {
		t.Fatalf("session cookie %+v", sess)
	}
	if gone := cookieNamed(rec, OIDCStateCookie); gone == nil || gone.MaxAge >= 0 {
		t.Errorf("state cookie not cleared: %+v", gone)
	}
	rec = get(env.handler, "/api/v1/me", sess)
	var me meView
	if err := json.NewDecoder(rec.Body).Decode(&me); err != nil || me.Name != "carol" || me.Role != "member" || me.CSRF == "" {
		t.Errorf("me after OIDC login: %+v %v", me, err)
	}
}

func TestOIDCCallbackState(t *testing.T) {
	env := newOIDCRESTEnv(t)
	cases := []struct {
		name  string
		query func(state string) string
		send  func(c *http.Cookie) []*http.Cookie
		code  int
		say   string
	}{
		{"no cookie", func(s string) string { return "code=ok&state=" + s },
			func(*http.Cookie) []*http.Cookie { return nil }, http.StatusBadRequest, "not valid any more"},
		{"another cookie", func(s string) string { return "code=ok&state=" + s },
			func(c *http.Cookie) []*http.Cookie {
				return []*http.Cookie{{Name: OIDCStateCookie, Value: "x" + c.Value}}
			},
			http.StatusBadRequest, "not valid any more"},
		{"no state", func(string) string { return "code=ok" },
			func(c *http.Cookie) []*http.Cookie { return []*http.Cookie{c} }, http.StatusBadRequest, "not valid any more"},
		{"bad token", func(s string) string { return "code=bad&state=" + s },
			func(c *http.Cookie) []*http.Cookie { return []*http.Cookie{c} }, http.StatusForbidden, "could not be verified"},
		{"unknown code", func(s string) string { return "code=unknown&state=" + s },
			func(c *http.Cookie) []*http.Cookie { return []*http.Cookie{c} }, http.StatusForbidden, "could not be verified"},
		{"provider error", func(s string) string { return "error=%3Cscript%3Eaccess_denied&state=" + s },
			func(c *http.Cookie) []*http.Cookie { return []*http.Cookie{c} }, http.StatusForbidden, "&lt;script&gt;access_denied"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := env.start(t)
			rec := get(env.handler, "/oidc/callback?"+tc.query(c.Value), tc.send(c)...)
			if rec.Code != tc.code || !strings.Contains(rec.Body.String(), tc.say) {
				t.Fatalf("%d %s", rec.Code, rec.Body)
			}
			if cookieNamed(rec, SessionCookie) != nil {
				t.Fatal("a refused callback set a session")
			}
			if tc.name == "no state" {
				return // a callback naming no attempt cannot use one up
			}
			// Whatever happened, the attempt it named is used up.
			rec = get(env.handler, "/oidc/callback?code=ok&state="+c.Value, c)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("attempt reused: %d %s", rec.Code, rec.Body)
			}
		})
	}

	c := env.start(t)
	rec := get(env.handler, "/oidc/callback?code=taken&state="+c.Value, c)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "a local user named alice exists") {
		t.Errorf("taken name: %d %s", rec.Code, rec.Body)
	}
}

func TestOIDCLoginRateLimitedREST(t *testing.T) {
	env := newOIDCRESTEnv(t)
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		codes = map[int]int{}
	)
	for range control.OIDCStartsPerMinute + 1 {
		wg.Go(func() {
			rec := get(env.handler, "/oidc/login")
			mu.Lock()
			codes[rec.Code]++
			mu.Unlock()
		})
	}
	wg.Wait()
	if codes[http.StatusFound] != control.OIDCStartsPerMinute || codes[http.StatusTooManyRequests] != 1 {
		t.Errorf("status counts %v", codes)
	}
}

func TestShortenProviderError(t *testing.T) {
	long := strings.Repeat("é", maxProviderError+5)
	if got := shorten(long); len([]rune(got)) != maxProviderError+1 {
		t.Errorf("not cut: %d runes", len([]rune(got)))
	}
	if got := shorten("\xff"); got != "an unreadable error" {
		t.Errorf("invalid utf-8: %q", got)
	}
}
