package server

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// deadIssuer returns an http issuer on loopback that nothing listens on.
func deadIssuer(t *testing.T) string {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return "http://" + addr + "/realms/test"
}

func TestServerStartsWithUnreachableIssuer(t *testing.T) {
	cfg, dir := testConfig(t)
	secret := filepath.Join(dir, "oidc-secret")
	// A placeholder, not a credential: the provider is never reached.
	if err := os.WriteFile(secret, []byte("placeholder\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	o := &cfg.Auth.OIDC
	o.Issuer, o.ClientID, o.ClientSecretFile = deadIssuer(t), "thawr", secret
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, cfg)
	h.start(t)
	defer h.stop(t)

	logs := h.logs.String()
	if !strings.Contains(logs, "oidc provider configured") || strings.Contains(logs, "oidc discovery failed") {
		t.Fatalf("start logs:\n%s", logs)
	}
	if strings.Contains(logs, "placeholder") {
		t.Fatal("the client secret reached the log")
	}

	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(path string) (int, string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+h.srv.HTTPSAddr()+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := get("/api/v1/auth/methods"); code != http.StatusOK || !strings.Contains(body, `"oidc":{"name":"SSO"}`) {
		t.Errorf("auth methods: %d %s", code, body)
	}
	// Local logins are unaffected.
	if code, _ := get("/api/v1/status"); code != http.StatusOK {
		t.Errorf("status: %d", code)
	}
	// Only the button fails, with a page and one warn line.
	for range 2 {
		if code, body := get("/oidc/login"); code != http.StatusBadGateway || !strings.Contains(body, "cannot be reached") {
			t.Errorf("login with the provider down: %d %s", code, body)
		}
	}
	if n := strings.Count(h.logs.String(), "oidc discovery failed"); n != 1 {
		t.Errorf("%d discovery warnings, want 1 per minute", n)
	}
	if code, body := adminGet(t, cfg.AdminSocket, "/metrics"); code != http.StatusOK ||
		!strings.Contains(string(body), `thawr_oidc_logins_total{result="ok"} 0`) {
		t.Errorf("metrics: %d %s", code, body)
	}
}
