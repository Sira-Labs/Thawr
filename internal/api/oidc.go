package api

import (
	"context"
	"crypto/subtle"
	"errors"
	"html/template"
	"net"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/sira-labs/thawr/internal/control"
	"github.com/sira-labs/thawr/internal/store"
)

// OIDCStateCookie binds a started OIDC login to the browser that
// started it (spec 017). Its path keeps it off every other request.
const OIDCStateCookie = "thawr_oidc"

// OIDCService is what the REST layer needs from control.OIDCFlow.
type OIDCService interface {
	Name() string
	Start(ctx context.Context, addr string) (state, authURL string, err error)
	Finish(ctx context.Context, state, code string) (store.User, error)
	Discard(state string)
}

// maxProviderError caps the provider's error text shown on the page.
const maxProviderError = 200

var oidcPage = template.Must(template.New("oidc").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Thawr</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="stylesheet" href="/style.css"></head>
<body><main><section><h2>Login failed</h2><p>{{.}}</p>
<p><a href="/">Back to the login page</a></p></section></main></body></html>
`))

// authMethods tells the login page which ways to log in exist.
type authMethods struct {
	Local bool             `json:"local"`
	OIDC  *authMethodsOIDC `json:"oidc,omitempty"`
}

type authMethodsOIDC struct {
	Name string `json:"name"`
}

func (h *rest) handleAuthMethods(w http.ResponseWriter, _ *http.Request) {
	// The same condition as handleLogin's, so the page never offers a
	// form that answers 404.
	m := authMethods{Local: !h.deps.Local && h.deps.Sessions != nil && h.deps.Auth != nil}
	if h.oidcOn() {
		m.OIDC = &authMethodsOIDC{Name: h.deps.OIDC.Name()}
	}
	writeJSON(w, http.StatusOK, m)
}

func (h *rest) oidcOn() bool {
	return h.deps.OIDC != nil && !h.deps.Local && h.deps.Sessions != nil
}

func (h *rest) handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	state, authURL, err := h.deps.OIDC.Start(r.Context(), clientAddr(r))
	switch {
	case errors.Is(err, control.ErrRateLimited):
		oidcFail(w, http.StatusTooManyRequests, "Too many logins were started from your address. Wait a minute and try again.")
		return
	case errors.Is(err, control.ErrProviderUnreachable):
		oidcFail(w, http.StatusBadGateway, "The identity provider cannot be reached right now. Log in with your password instead.")
		return
	case err != nil:
		h.deps.Logger.Error("oidc login start", "err", err)
		oidcFail(w, http.StatusInternalServerError, "The login could not be started.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: OIDCStateCookie, Value: state, Path: "/oidc/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteLaxMode, MaxAge: int(control.OIDCAttemptTTL.Seconds())})
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (h *rest) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	state := q.Get("state")
	// The cookie is used once, whatever the outcome.
	http.SetCookie(w, &http.Cookie{Name: OIDCStateCookie, Value: "", Path: "/oidc/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteLaxMode, MaxAge: -1})

	if msg := q.Get("error"); msg != "" {
		h.deps.OIDC.Discard(state)
		h.deps.Logger.Warn("oidc login refused", "reason", "the provider returned an error", "error", shorten(msg))
		oidcFail(w, http.StatusForbidden, "The identity provider reported: "+shorten(msg))
		return
	}
	c, err := r.Cookie(OIDCStateCookie)
	if state == "" || err != nil || subtle.ConstantTimeCompare([]byte(c.Value), []byte(state)) != 1 {
		h.deps.OIDC.Discard(state)
		h.deps.Logger.Warn("oidc login refused", "reason", "the state does not match this browser's cookie")
		oidcFail(w, http.StatusBadRequest, "This login is not valid any more. Start again from the login page.")
		return
	}
	user, err := h.deps.OIDC.Finish(r.Context(), state, q.Get("code"))
	switch {
	case errors.Is(err, control.ErrOIDCState):
		oidcFail(w, http.StatusBadRequest, "This login is not valid any more. Start again from the login page.")
		return
	case errors.Is(err, control.ErrProviderUnreachable):
		oidcFail(w, http.StatusBadGateway, "The identity provider cannot be reached right now. Log in with your password instead.")
		return
	case errors.Is(err, control.ErrProviderToken):
		oidcFail(w, http.StatusForbidden, "The identity provider's answer could not be verified. Start again from the login page.")
		return
	case errors.Is(err, control.ErrIdentityRefused):
		oidcFail(w, http.StatusForbidden, "Login refused: "+strings.TrimPrefix(err.Error(), control.ErrIdentityRefused.Error()+": ")+".")
		return
	case err != nil:
		h.deps.Logger.Error("oidc login", "err", err)
		oidcFail(w, http.StatusInternalServerError, "The login could not be completed.")
		return
	}
	sess, err := h.deps.Sessions.Create(user.ID)
	if err != nil {
		h.deps.Logger.Error("session", "err", err)
		oidcFail(w, http.StatusInternalServerError, "The login could not be completed.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: sess.Token, Path: "/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteStrictMode, Expires: sess.Expires})
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// oidcFail ends a browser login on a page with one sentence and a link
// back to the login page.
func oidcFail(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = oidcPage.Execute(w, msg)
}

// clientAddr is the address the listener sees, without the port; behind
// a reverse proxy that is the proxy's.
func clientAddr(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// shorten caps the provider's error text, which arrives in the URL and
// so is chosen by whoever sent the browser there.
func shorten(s string) string {
	if !utf8.ValidString(s) {
		return "an unreadable error"
	}
	if r := []rune(s); len(r) > maxProviderError {
		return string(r[:maxProviderError]) + "…"
	}
	return s
}
