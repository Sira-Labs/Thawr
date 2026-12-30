package server

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"

	"github.com/sira-labs/thawr/internal/control"
	"github.com/sira-labs/thawr/internal/control/oidc"
)

// buildOIDC wires the OIDC login button when auth.oidc is configured
// (spec 017). It reads the client secret once and makes no request: the
// provider is first contacted when someone presses the button, so a
// server whose provider is down starts and serves as before.
func (s *Server) buildOIDC() error {
	o := &s.cfg.Auth.OIDC
	if !o.Enabled() {
		return nil
	}
	secret, err := o.ClientSecret(s.deps.Getenv)
	if err != nil {
		return fmt.Errorf("server: oidc client secret: %w", err)
	}
	client, err := oidcHTTPClient(o.CAFile)
	if err != nil {
		return err
	}
	provider, err := oidc.New(oidc.Options{
		Issuer: o.Issuer, ClientID: o.ClientID, ClientSecret: secret, RedirectURL: s.cfg.OIDCRedirectURL(),
		Scopes: o.AllScopes(), UsernameClaim: o.UsernameClaim, GroupsClaim: o.GroupsClaim,
		HTTPClient: client, Now: s.deps.Now,
	})
	if err != nil {
		return fmt.Errorf("server: oidc: %w", err)
	}
	// TODO(2026-12-31): S9-4 recompiles the policy through OnGroupsChanged
	// once policy groups can name oidc:<group>.
	logins := control.NewOIDCLogins(s.st, control.OIDCRulesFrom(*o), s.deps.Now, s.log).WithAuditor(s.auditor)
	s.oidc = control.NewOIDCFlow(provider, logins, o.Name, s.deps.Now, s.log)
	s.log.Info("oidc provider configured", "issuer", o.Issuer, "client_id", o.ClientID)
	return nil
}

// oidcHTTPClient is the client the provider is reached with: the default
// one, or one that also trusts the roots in caFile.
func oidcHTTPClient(caFile string) (*http.Client, error) {
	if caFile == "" {
		return nil, nil
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("server: oidc ca_file %s: %w", caFile, err)
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		roots = x509.NewCertPool()
	}
	if !roots.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("server: oidc ca_file %s: no PEM certificate", caFile)
	}
	transport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, fmt.Errorf("server: oidc: unexpected default transport %T", http.DefaultTransport)
	}
	t := transport.Clone()
	if t.TLSClientConfig == nil {
		t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	t.TLSClientConfig.RootCAs = roots
	return &http.Client{Transport: t}, nil
}
