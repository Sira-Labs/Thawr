package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sira-labs/thawr/internal/relay"
	"github.com/sira-labs/thawr/internal/relaynode"
)

func relayStatusFixture(now time.Time) relaynode.Status {
	since := now.Add(-90 * time.Minute)
	return relaynode.Status{
		Name: "riyadh-1", RelayID: "rl_0123456789ab", Version: "0.2.0", Server: "vpn.example.com:443",
		PublicURL: "https://relay-riyadh.example.com:443", Listen: "[::]:443",
		Link:  relaynode.LinkStatus{Attached: true, Since: &since, ServerVersion: "0.2.0"},
		Relay: relay.Stats{Sessions: 3, Frames: 1200, Bytes: 5 << 20, Drops: 2, Violations: 1},
	}
}

// fakeRelayNode serves st on a Unix socket the way a running relay
// node does, and records a stop request.
func fakeRelayNode(t *testing.T, st relaynode.Status, downs *int) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "thawr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "relay.sock")
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(st) })
	mux.HandleFunc("POST /down", func(w http.ResponseWriter, _ *http.Request) {
		if downs != nil {
			*downs++
		}
		w.WriteHeader(http.StatusNoContent)
	})
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock
}

// runRelay executes `thawr relay ...` and returns its output and exit
// code.
func runRelay(t *testing.T, args ...string) (string, int, error) {
	t.Helper()
	var out, errOut bytes.Buffer
	root := newRootCmd(&out, &errOut)
	root.SetArgs(append([]string{"relay"}, args...))
	err := root.ExecuteContext(context.Background())
	code := 0
	var ee *exitError
	if errors.As(err, &ee) {
		code = ee.code
	} else if err != nil {
		code = 1
	}
	return out.String(), code, err
}

func TestRelayStatusRender(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	render := func(st relaynode.Status) string {
		t.Helper()
		var out bytes.Buffer
		if err := printRelayStatus(&out, st, false, now); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	attached := render(relayStatusFixture(now))
	for _, want := range []string{"riyadh-1 (rl_0123456789ab, version 0.2.0)", "vpn.example.com:443  attached for 1h", "(server 0.2.0)",
		"https://relay-riyadh.example.com:443", "[::]:443", "Sessions:", "1200 frames, 5.2 MB", "2 frames, 1 visibility violations"} {
		if !strings.Contains(attached, want) {
			t.Errorf("output lacks %q:\n%s", want, attached)
		}
	}

	lost := relayStatusFixture(now)
	since := now.Add(-2 * time.Minute)
	lost.Link = relaynode.LinkStatus{Since: &since, GraceLeftSeconds: 180}
	if got := render(lost); !strings.Contains(got, "unreachable for 2m") || !strings.Contains(got, "kept for another 3m") || !strings.Contains(got, "nobody new is admitted") {
		t.Errorf("server away inside the grace period:\n%s", got)
	}
	lost.Link.GraceLeftSeconds = 0
	if got := render(lost); !strings.Contains(got, "no sessions are kept") {
		t.Errorf("server away past the grace period:\n%s", got)
	}
	fresh := relayStatusFixture(now)
	fresh.Link = relaynode.LinkStatus{}
	if got := render(fresh); !strings.Contains(got, "never attached since start") {
		t.Errorf("before the first attachment:\n%s", got)
	}

	var asJSON bytes.Buffer
	if err := printRelayStatus(&asJSON, relayStatusFixture(now), true, now); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(asJSON.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	link, _ := doc["link"].(map[string]any)
	if doc["name"] != "riyadh-1" || link["attached"] != true || link["grace_left_seconds"] != float64(0) || doc["relay"].(map[string]any)["sessions"] != float64(3) {
		t.Errorf("json: %s", asJSON.String())
	}
}

func TestRelayStatusExitCodes(t *testing.T) {
	now := time.Now()
	attached := relayStatusFixture(now)
	away := relayStatusFixture(now)
	away.Link = relaynode.LinkStatus{Since: &now, GraceLeftSeconds: 300}
	cases := []struct {
		name string
		args []string
		sock string
		code int
		want string
	}{
		{"attached", []string{"status"}, fakeRelayNode(t, attached, nil), 0, "attached for"},
		{"attached json", []string{"status", "--json"}, fakeRelayNode(t, attached, nil), 0, `"attached": true`},
		{"server away", []string{"status"}, fakeRelayNode(t, away, nil), exitNotConnected, "unreachable for"},
		{"not running", []string{"status"}, filepath.Join(t.TempDir(), "missing.sock"), exitNotRunning, ""},
		{"usage", []string{"status", "--bogus"}, "", exitConfigError, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := tc.args
			if tc.sock != "" {
				args = append(args, "--socket", tc.sock)
			}
			out, code, err := runRelay(t, args...)
			if code != tc.code {
				t.Errorf("exit %d (err %v), want %d", code, err, tc.code)
			}
			if tc.want != "" && !strings.Contains(out, tc.want) {
				t.Errorf("output lacks %q:\n%s", tc.want, out)
			}
		})
	}
}

func TestRelayDown(t *testing.T) {
	downs := 0
	sock := fakeRelayNode(t, relayStatusFixture(time.Now()), &downs)
	out, code, err := runRelay(t, "down", "--socket", sock)
	if code != 0 || downs != 1 || !strings.Contains(out, "relay stopping") {
		t.Errorf("down: exit %d, %d stop requests, %v\n%s", code, downs, err, out)
	}
	missing := filepath.Join(t.TempDir(), "missing.sock")
	if _, code, _ := runRelay(t, "down", "--socket", missing); code != exitNotRunning {
		t.Errorf("down without a relay: exit %d", code)
	}

	// --forget removes the registration whether or not a node runs, and
	// keeps the TLS key.
	dir := filepath.Join(t.TempDir(), "state")
	st := relaynode.State{Server: "vpn.example.com:443", Fingerprint: "sha256:" + strings.Repeat("ab", 32), RelayID: "rl_1", Name: "riyadh-1",
		PublicURL: "https://relay.example.com:443"}
	if err := relaynode.SaveState(dir, st); err != nil {
		t.Fatal(err)
	}
	if _, _, err := relaynode.LoadOrCreateCert(dir, "relay.example.com", time.Now()); err != nil {
		t.Fatal(err)
	}
	out, code, err = runRelay(t, "down", "--forget", "--socket", missing, "--state-dir", dir)
	if code != 0 || !strings.Contains(out, "forgot the registration as riyadh-1") || !strings.Contains(out, "thawr admin relay delete riyadh-1") {
		t.Errorf("down --forget: exit %d %v\n%s", code, err, out)
	}
	if _, err := relaynode.LoadState(dir); !errors.Is(err, relaynode.ErrNotRegistered) {
		t.Errorf("state after --forget: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, relaynode.KeyFile)); err != nil {
		t.Errorf("--forget removed the TLS key: %v", err)
	}
	if out, code, _ := runRelay(t, "down", "--forget", "--socket", missing, "--state-dir", dir); code != 0 || !strings.Contains(out, "not registered") {
		t.Errorf("down --forget twice: exit %d\n%s", code, out)
	}
}

func TestRelayUpUsage(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.sock")
	dir := filepath.Join(t.TempDir(), "state")
	base := []string{"up", "--socket", missing, "--state-dir", dir}
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"nothing to register with": {nil, "--server, --token and --public-url are required"},
		"public url without https": {[]string{"--server", "https://vpn.example.com", "--token", "x", "--public-url", "http://relay.example.com:443"}, "https://host:port"},
		"negative grace":           {[]string{"--server-grace", "-1s"}, "must not be negative"},
	} {
		_, code, err := runRelay(t, append(append([]string{}, base...), tc.args...)...)
		if code != exitConfigError || err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: exit %d, %v", name, code, err)
		}
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a refused `relay up` left a state directory: %v", err)
	}

	// A node already runs on the socket: the second is refused before
	// it touches anything.
	sock := fakeRelayNode(t, relayStatusFixture(time.Now()), nil)
	_, code, err := runRelay(t, "up", "--socket", sock, "--state-dir", dir)
	if code != exitConfigError || err == nil || !strings.Contains(err.Error(), "already running") || !strings.Contains(err.Error(), "thawr relay down") {
		t.Errorf("second relay up: exit %d, %v", code, err)
	}

	// A registered relay whose --public-url differs is told how to
	// change it, not started with a URL nobody learns.
	st := relaynode.State{Server: "vpn.example.com:443", Fingerprint: "sha256:" + strings.Repeat("ab", 32), RelayID: "rl_1", Name: "riyadh-1",
		PublicURL: "https://relay.example.com:443"}
	if err := relaynode.SaveState(dir, st); err != nil {
		t.Fatal(err)
	}
	_, code, err = runRelay(t, "up", "--socket", missing, "--state-dir", dir, "--public-url", "https://other.example.com:443")
	if code != exitConfigError || err == nil || !strings.Contains(err.Error(), "differs from the one this relay registered with") {
		t.Errorf("changed --public-url: exit %d, %v", code, err)
	}
}
