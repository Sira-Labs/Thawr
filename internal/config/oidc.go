package config

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"runtime"
	"strings"
	"unicode"
)

// Limits on group names in auth.oidc and in a provider's groups claim.
const (
	MaxOIDCGroupLen = 128
	MaxOIDCGroups   = 256
)

// ErrSecretFileMode is returned by ReadSecretFile for a file that
// others may read.
var ErrSecretFileMode = errors.New("config: secret file is readable by group or others")

// validateOIDC adds the problems of auth.oidc. It never contacts the
// provider and never reads the secret file: --check runs it offline.
func (c *Config) validateOIDC(add func(string, ...any)) {
	o := &c.Auth.OIDC
	if !o.Enabled() {
		return
	}
	if u, err := url.Parse(o.Issuer); err != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		add("auth.oidc.issuer: %q must be an https URL without query or fragment", o.Issuer)
	} else if plainLoopback := u.Scheme == "http" && isLoopbackHost(u.Hostname()); u.Scheme != "https" && !plainLoopback {
		add("auth.oidc.issuer: %q must use https (http only on a loopback host, for tests)", o.Issuer)
	}
	if o.ClientID == "" {
		add("auth.oidc.client_id: required when auth.oidc.issuer is set")
	}
	switch {
	case o.ClientSecretFile != "" && o.secretInEnv:
		add("auth.oidc.client_secret_file: set together with %s; use one of them", EnvOIDCClientSecret)
	case o.ClientSecretFile == "" && !o.secretInEnv:
		add("auth.oidc.client_secret_file: required, or set %s", EnvOIDCClientSecret)
	case o.ClientSecretFile != "":
		// Metadata only: the secret itself is read when the server needs it.
		if info, err := os.Stat(o.ClientSecretFile); err != nil {
			add("auth.oidc.client_secret_file: %v", err)
		} else if err := checkSecretFileInfo(o.ClientSecretFile, info); err != nil {
			add("auth.oidc.client_secret_file: %v", err)
		}
	}
	if o.RedirectURL != "" {
		u, err := url.Parse(o.RedirectURL)
		switch {
		case err != nil || u.Scheme != "https" || u.Host == "":
			add("auth.oidc.redirect_url: %q must be an https URL", o.RedirectURL)
		case u.EscapedPath() != OIDCCallbackPath || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery:
			add("auth.oidc.redirect_url: %q must have the path %s and nothing after it; a path prefix is not supported", o.RedirectURL, OIDCCallbackPath)
		}
	}
	if strings.TrimSpace(o.Name) == "" {
		add("auth.oidc.name: must not be empty")
	}
	for i, s := range o.Scopes {
		if s == "" || strings.IndexFunc(s, unicode.IsSpace) >= 0 {
			add("auth.oidc.scopes[%d]: %q must be one word", i, s)
		}
	}
	if o.UsernameClaim == "" || strings.IndexFunc(o.UsernameClaim, unicode.IsSpace) >= 0 {
		add("auth.oidc.username_claim: %q must be one word", o.UsernameClaim)
	}
	if strings.IndexFunc(o.GroupsClaim, unicode.IsSpace) >= 0 {
		add("auth.oidc.groups_claim: %q must be one word", o.GroupsClaim)
	}
	if o.GroupsClaim == "" && (len(o.AllowedGroups) > 0 || len(o.AdminGroups) > 0) {
		add("auth.oidc.groups_claim: required when allowed_groups or admin_groups is set; without it there are no groups to test")
	}
	checkGroups := func(key string, groups []string) {
		for i, g := range groups {
			if err := ValidOIDCGroup(g); err != nil {
				add("auth.oidc.%s[%d]: %v", key, i, err)
			}
		}
	}
	checkGroups("allowed_groups", o.AllowedGroups)
	checkGroups("admin_groups", o.AdminGroups)
}

// ValidOIDCGroup checks a group name from the config or from a
// provider's groups claim: 1 to MaxOIDCGroupLen bytes without
// whitespace or control characters.
func ValidOIDCGroup(g string) error {
	if g == "" || len(g) > MaxOIDCGroupLen {
		return fmt.Errorf("group %q must be 1-%d bytes", g, MaxOIDCGroupLen)
	}
	if strings.IndexFunc(g, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return fmt.Errorf("group %q must not contain whitespace or control characters", g)
	}
	return nil
}

func isLoopbackHost(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// ClientSecret returns the OIDC client secret: the environment variable
// when set, else the content of ClientSecretFile read with
// ReadSecretFile. The value is for the token request only; callers must
// not log it.
func (o *OIDC) ClientSecret(getenv func(string) string) (string, error) {
	if getenv != nil {
		if v := getenv(EnvOIDCClientSecret); v != "" {
			return v, nil
		}
	}
	if o.ClientSecretFile == "" {
		return "", fmt.Errorf("config: no OIDC client secret: set auth.oidc.client_secret_file or %s", EnvOIDCClientSecret)
	}
	return ReadSecretFile(o.ClientSecretFile)
}

// ReadSecretFile reads a secret from path with surrounding whitespace
// removed. On Unix it refuses a file that group or others may read
// (ErrSecretFileMode); an empty file is an error too. Windows access
// lists are not checked here.
func ReadSecretFile(path string) (string, error) {
	// One open file for the checks and the read, so the file checked is
	// the file read even if the directory changes in between.
	f, err := openSecretFile(path)
	if err != nil {
		return "", fmt.Errorf("config: secret file %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("config: secret file %s: %w", path, err)
	}
	if err := checkSecretFileInfo(path, info); err != nil {
		return "", err
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return "", fmt.Errorf("config: secret file %s: %w", path, err)
	}
	secret := strings.TrimSpace(string(data))
	if secret == "" {
		return "", fmt.Errorf("config: secret file %s is empty", path)
	}
	return secret, nil
}

// checkSecretFileInfo refuses anything but a regular file, and on Unix
// a file that group or others may read.
func checkSecretFileInfo(path string, info fs.FileInfo) error {
	if !info.Mode().IsRegular() {
		return fmt.Errorf("config: secret file %s: %w", path, fs.ErrInvalid)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: %s has mode %04o, want 0600 or stricter", ErrSecretFileMode, path, info.Mode().Perm())
	}
	return nil
}
