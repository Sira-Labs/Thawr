package config

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const oidcBase = `public_addr: vpn.example.com
auth:
  oidc:
    issuer: https://sso.example.com/realms/acme
    client_id: thawr
`

func secretEnv(v string) func(string) string {
	return func(k string) string {
		if k == EnvOIDCClientSecret {
			return v
		}
		return ""
	}
}

func TestOIDCConfig(t *testing.T) {
	tests := []struct {
		name  string
		yaml  string
		env   string
		want  string // substring of the error; empty means valid
		check func(t *testing.T, c *Config)
	}{
		{name: "off by default", yaml: "public_addr: vpn.example.com\n",
			check: func(t *testing.T, c *Config) {
				if c.Auth.OIDC.Enabled() {
					t.Error("enabled without an issuer")
				}
			}},
		{name: "defaults with the secret in the environment", yaml: oidcBase, env: "s3cret",
			check: func(t *testing.T, c *Config) {
				o := c.Auth.OIDC
				if !o.Enabled() || o.Name != "SSO" || o.UsernameClaim != "preferred_username" || o.GroupsClaim != "groups" || !o.CreateUsers {
					t.Errorf("defaults: %+v", o)
				}
				if got := strings.Join(o.AllScopes(), " "); got != "openid profile email" {
					t.Errorf("scopes: %q", got)
				}
				if got := c.OIDCRedirectURL(); got != "https://vpn.example.com/oidc/callback" {
					t.Errorf("redirect: %q", got)
				}
			}},
		{name: "secret file", yaml: oidcBase + "    client_secret_file: /etc/thawr/oidc-secret\n"},
		{name: "no secret", yaml: oidcBase, want: "client_secret_file: required"},
		{name: "two secrets", yaml: oidcBase + "    client_secret_file: /etc/thawr/oidc-secret\n", env: "s", want: "use one of them"},
		{name: "no client id", yaml: "public_addr: vpn.example.com\nauth:\n  oidc:\n    issuer: https://sso.example.com\n", env: "s", want: "client_id: required"},
		{name: "http issuer", yaml: strings.Replace(oidcBase, "https://sso.example.com", "http://sso.example.com", 1), env: "s", want: "must use https"},
		{name: "http issuer on loopback", yaml: strings.Replace(oidcBase, "https://sso.example.com/realms/acme", "http://127.0.0.1:5556/dex", 1), env: "s",
			check: func(t *testing.T, c *Config) {
				if w := strings.Join(c.Warnings(), "; "); !strings.Contains(w, "plain http") {
					t.Errorf("warnings: %q", w)
				}
			}},
		{name: "issuer with query", yaml: strings.Replace(oidcBase, "acme", "acme?x=1", 1), env: "s", want: "without query"},
		{name: "redirect on another host", yaml: oidcBase + "    redirect_url: https://login.example.com:8443/oidc/callback\n", env: "s",
			check: func(t *testing.T, c *Config) {
				if got := c.OIDCRedirectURL(); got != "https://login.example.com:8443/oidc/callback" {
					t.Errorf("redirect: %q", got)
				}
			}},
		{name: "redirect with a prefix", yaml: oidcBase + "    redirect_url: https://example.com/thawr/oidc/callback\n", env: "s", want: "path prefix is not supported"},
		{name: "redirect over http", yaml: oidcBase + "    redirect_url: http://example.com/oidc/callback\n", env: "s", want: "must be an https URL"},
		{name: "group lists without a claim", yaml: oidcBase + "    groups_claim: \"\"\n    admin_groups: [admins]\n", env: "s", want: "groups_claim: required"},
		{name: "no claim and no lists", yaml: oidcBase + "    groups_claim: \"\"\n", env: "s"},
		{name: "group with a space", yaml: oidcBase + "    allowed_groups: [\"my team\"]\n", env: "s", want: "allowed_groups[0]"},
		{name: "empty username claim", yaml: oidcBase + "    username_claim: \"\"\n", env: "s", want: "username_claim"},
		{name: "scope with a space", yaml: oidcBase + "    scopes: [\"openid email\"]\n", env: "s", want: "scopes[0]"},
		{name: "openid added once", yaml: oidcBase + "    scopes: [groups, openid]\n", env: "s",
			check: func(t *testing.T, c *Config) {
				if got := strings.Join(c.Auth.OIDC.AllScopes(), " "); got != "openid groups" {
					t.Errorf("scopes: %q", got)
				}
			}},
		{name: "create users off", yaml: oidcBase + "    create_users: false\n", env: "s",
			check: func(t *testing.T, c *Config) {
				if c.Auth.OIDC.CreateUsers {
					t.Error("create_users: false ignored")
				}
			}},
		{name: "unknown key", yaml: oidcBase + "    client_secret: inline\n", env: "s", want: "field client_secret not found"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := Parse([]byte(tt.yaml), secretEnv(tt.env))
			if tt.want != "" {
				if err == nil || !strings.Contains(err.Error(), tt.want) {
					t.Fatalf("error %v, want it to mention %q", err, tt.want)
				}
				return
			}
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if tt.check != nil {
				tt.check(t, cfg)
			}
		})
	}
}

func TestValidOIDCGroup(t *testing.T) {
	for g, ok := range map[string]bool{
		"eng": true, "/acme/eng": true, "Team-Ä": true,
		"": false, "a b": false, "tab\tx": false, "nl\n": false, strings.Repeat("x", MaxOIDCGroupLen+1): false,
	} {
		if err := ValidOIDCGroup(g); (err == nil) != ok {
			t.Errorf("%q: %v, want ok=%v", g, err, ok)
		}
	}
}

func TestOIDCClientSecret(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "secret")
	if err := os.WriteFile(good, []byte("  from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	o := OIDC{ClientSecretFile: good}
	if s, err := o.ClientSecret(secretEnv("")); err != nil || s != "from-file" {
		t.Errorf("file: %q %v", s, err)
	}
	if s, err := o.ClientSecret(secretEnv("from-env")); err != nil || s != "from-env" {
		t.Errorf("environment first: %q %v", s, err)
	}
	if _, err := (&OIDC{}).ClientSecret(secretEnv("")); err == nil {
		t.Error("no source accepted")
	}

	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecretFile(empty); err == nil {
		t.Error("empty file accepted")
	}
	if _, err := ReadSecretFile(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing file: %v", err)
	}
	if _, err := ReadSecretFile(dir); err == nil {
		t.Error("directory accepted")
	}
	if runtime.GOOS == "windows" {
		return
	}
	loose := filepath.Join(dir, "loose")
	if err := os.WriteFile(loose, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecretFile(loose); !errors.Is(err, ErrSecretFileMode) {
		t.Errorf("0640 file: %v", err)
	}
}
