// Package oidc is the OpenID Connect identity provider of spec 017: it
// sends the browser to the provider with PKCE, redeems the code and
// verifies the ID token. It implements control.IdentityProvider on
// github.com/coreos/go-oidc and golang.org/x/oauth2, and never contacts
// the provider before a login asks for it (ADR 0006).
package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/sira-labs/thawr/internal/control"
)

// Defaults of the spec: how long a discovery document is trusted, and
// how long one request to the provider may take.
const (
	DefaultDiscoveryTTL = time.Hour
	DefaultTimeout      = 10 * time.Second
	// maxIssuedAhead is how far in the future an ID token's iat may be,
	// for clocks that disagree a little.
	maxIssuedAhead = 5 * time.Minute
)

// signingAlgs are the ID token algorithms accepted: no "none" and no
// HMAC, whose key would be the client secret.
var signingAlgs = []string{gooidc.RS256, gooidc.ES256, gooidc.EdDSA}

// ErrUnreachable wraps a failure to reach the provider, so the caller
// can show "provider unreachable" rather than a refusal.
var ErrUnreachable = control.ErrProviderUnreachable

// ErrBadToken wraps an ID token or callback that failed a check.
var ErrBadToken = control.ErrProviderToken

// Options configures a Provider. Issuer, ClientID, ClientSecret and
// RedirectURL are required.
type Options struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	// Scopes are requested as given; config.OIDC.AllScopes puts openid
	// first.
	Scopes []string
	// UsernameClaim names the claim a new user's name comes from; the
	// local part of a verified e-mail address is the fallback.
	UsernameClaim string
	// GroupsClaim names the groups claim; empty reads no groups.
	GroupsClaim string
	// HTTPClient talks to the provider; nil means http.DefaultClient.
	// The caller sets its roots for a provider with a private CA.
	HTTPClient   *http.Client
	Now          func() time.Time
	DiscoveryTTL time.Duration
	Timeout      time.Duration
}

// Provider is an OpenID Connect provider found by discovery.
type Provider struct {
	opts Options

	mu        sync.Mutex
	disc      *gooidc.Provider
	fetchedAt time.Time
}

var _ control.IdentityProvider = (*Provider)(nil)

// New checks opts and returns a Provider. It makes no request.
func New(opts Options) (*Provider, error) {
	switch {
	case opts.Issuer == "":
		return nil, errors.New("oidc: issuer required")
	case opts.ClientID == "":
		return nil, errors.New("oidc: client id required")
	case opts.ClientSecret == "":
		return nil, errors.New("oidc: client secret required")
	case opts.RedirectURL == "":
		return nil, errors.New("oidc: redirect url required")
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.DiscoveryTTL <= 0 {
		opts.DiscoveryTTL = DefaultDiscoveryTTL
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}
	// go-oidc fetches the key set on a context without cancellation, so
	// only a client timeout bounds that request. The caller's client is
	// copied, keeping its transport (and private CA roots) unchanged.
	client := *http.DefaultClient
	if opts.HTTPClient != nil {
		client = *opts.HTTPClient
	}
	if client.Timeout <= 0 {
		client.Timeout = opts.Timeout
	}
	opts.HTTPClient = &client
	return &Provider{opts: opts}, nil
}

// Issuer implements control.IdentityProvider.
func (p *Provider) Issuer() string { return p.opts.Issuer }

// AuthCodeURL implements control.IdentityProvider: the authorization
// request with state, nonce and the S256 challenge of verifier.
func (p *Provider) AuthCodeURL(ctx context.Context, state, nonce, verifier string) (string, error) {
	if state == "" || nonce == "" || verifier == "" {
		return "", errors.New("oidc: state, nonce and verifier required")
	}
	disc, err := p.discovery(ctx)
	if err != nil {
		return "", err
	}
	return p.oauth2(disc).AuthCodeURL(state, gooidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), nil
}

// Exchange implements control.IdentityProvider. It redeems code with
// verifier at the token endpoint and verifies the ID token: signature by
// the issuer's keys with an accepted algorithm, iss, aud, azp when
// present, exp, iat, nonce and a non-empty sub. Claims come from the ID
// token; userinfo is not called.
func (p *Provider) Exchange(ctx context.Context, code, verifier, nonce string) (control.ExternalIdentity, error) {
	if code == "" || verifier == "" || nonce == "" {
		return control.ExternalIdentity{}, fmt.Errorf("%w: code, verifier and nonce required", ErrBadToken)
	}
	disc, err := p.discovery(ctx)
	if err != nil {
		return control.ExternalIdentity{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, p.opts.Timeout)
	defer cancel()
	ctx = p.clientContext(ctx)
	tok, err := p.oauth2(disc).Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		var re *oauth2.RetrieveError
		// A 5xx is an outage at the provider, not a verdict on the code.
		// The RetrieveError's own message carries the response body,
		// which may hold anything; only its status and code are kept.
		if errors.As(err, &re) {
			if re.Response != nil && re.Response.StatusCode >= http.StatusInternalServerError {
				return control.ExternalIdentity{}, fmt.Errorf("%w: the token endpoint answered %d", ErrUnreachable, re.Response.StatusCode)
			}
			return control.ExternalIdentity{}, fmt.Errorf("%w: the token endpoint refused the code (%s)", ErrBadToken, re.ErrorCode)
		}
		return control.ExternalIdentity{}, fmt.Errorf("%w: token request: %w", ErrUnreachable, err)
	}
	raw, ok := tok.Extra("id_token").(string)
	if !ok || raw == "" {
		return control.ExternalIdentity{}, fmt.Errorf("%w: the token response has no id_token", ErrBadToken)
	}
	return p.verify(ctx, disc, raw, nonce)
}

// verify checks raw and extracts the identity.
func (p *Provider) verify(ctx context.Context, disc *gooidc.Provider, raw, nonce string) (control.ExternalIdentity, error) {
	v := disc.VerifierContext(ctx, &gooidc.Config{
		ClientID:             p.opts.ClientID,
		SupportedSigningAlgs: signingAlgs,
		Now:                  p.opts.Now,
	})
	idt, err := v.Verify(ctx, raw)
	if err != nil {
		return control.ExternalIdentity{}, fmt.Errorf("%w: %w", ErrBadToken, err)
	}
	if idt.Nonce != nonce {
		return control.ExternalIdentity{}, fmt.Errorf("%w: nonce does not match the login attempt", ErrBadToken)
	}
	if idt.IssuedAt.After(p.opts.Now().Add(maxIssuedAhead)) {
		return control.ExternalIdentity{}, fmt.Errorf("%w: issued in the future", ErrBadToken)
	}
	var claims map[string]json.RawMessage
	if err := idt.Claims(&claims); err != nil {
		return control.ExternalIdentity{}, fmt.Errorf("%w: claims: %w", ErrBadToken, err)
	}
	// go-oidc copies sub without checking it; an empty one would make
	// every such token the same identity.
	var sub string
	if err := json.Unmarshal(claims["sub"], &sub); err != nil || sub == "" || sub != idt.Subject {
		return control.ExternalIdentity{}, fmt.Errorf("%w: no subject", ErrBadToken)
	}
	if azp, ok := claims["azp"]; ok {
		var s string
		if err := json.Unmarshal(azp, &s); err != nil || s != p.opts.ClientID {
			return control.ExternalIdentity{}, fmt.Errorf("%w: issued to another client", ErrBadToken)
		}
	}
	return control.ExternalIdentity{
		Issuer:   p.opts.Issuer,
		Subject:  sub,
		Username: p.username(claims),
		Groups:   p.groups(claims),
	}, nil
}

// username is the configured claim, else the local part of a verified
// e-mail address, else empty.
func (p *Provider) username(claims map[string]json.RawMessage) string {
	if p.opts.UsernameClaim != "" {
		var s string
		if json.Unmarshal(claims[p.opts.UsernameClaim], &s) == nil && strings.TrimSpace(s) != "" {
			return s
		}
	}
	var email string
	var verified bool
	if json.Unmarshal(claims["email"], &email) != nil || json.Unmarshal(claims["email_verified"], &verified) != nil || !verified {
		return ""
	}
	local, _, ok := strings.Cut(email, "@")
	if !ok {
		return ""
	}
	return local
}

// groups reads the groups claim: a list of strings, or one string as a
// list of one. Anything else, or a list with a non-string, is no groups.
func (p *Provider) groups(claims map[string]json.RawMessage) []string {
	raw, ok := claims[p.opts.GroupsClaim]
	if p.opts.GroupsClaim == "" || !ok {
		return nil
	}
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		return list
	}
	var one string
	if json.Unmarshal(raw, &one) == nil && one != "" {
		return []string{one}
	}
	return nil
}

// discovery returns the cached discovery document, fetching it when it
// is missing or older than DiscoveryTTL. A failed fetch keeps nothing.
func (p *Provider) discovery(ctx context.Context) (*gooidc.Provider, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.disc != nil && p.opts.Now().Sub(p.fetchedAt) < p.opts.DiscoveryTTL {
		return p.disc, nil
	}
	ctx, cancel := context.WithTimeout(ctx, p.opts.Timeout)
	defer cancel()
	disc, err := gooidc.NewProvider(p.clientContext(ctx), p.opts.Issuer)
	if err != nil {
		return nil, fmt.Errorf("%w: discovery at %s: %w", ErrUnreachable, p.opts.Issuer, err)
	}
	p.disc, p.fetchedAt = disc, p.opts.Now()
	return disc, nil
}

func (p *Provider) oauth2(disc *gooidc.Provider) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     p.opts.ClientID,
		ClientSecret: p.opts.ClientSecret,
		RedirectURL:  p.opts.RedirectURL,
		Endpoint:     disc.Endpoint(),
		Scopes:       p.opts.Scopes,
	}
}

// clientContext carries the HTTP client to both libraries.
func (p *Provider) clientContext(ctx context.Context) context.Context {
	ctx = gooidc.ClientContext(ctx, p.opts.HTTPClient)
	return context.WithValue(ctx, oauth2.HTTPClient, p.opts.HTTPClient)
}
