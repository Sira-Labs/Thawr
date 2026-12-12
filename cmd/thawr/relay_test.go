package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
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

// fakeRelay is a stand-in for a running relay node on a Unix socket.
type fakeRelay struct {
	sock  string
	downs atomic.Int32
	// refuseDown makes the node answer a stop with an error, as one
	// that could not confirm it.
	refuseDown bool
	// brokenStatus makes the node answer status with an error.
	brokenStatus bool
}

// fakeRelayNode serves st the way a running relay node does. A stop
// request closes the socket, as a node that stops does.
func fakeRelayNode(t *testing.T, st relaynode.Status) *fakeRelay {
	t.Helper()
	dir, err := os.MkdirTemp("", "thawr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	f := &fakeRelay{sock: filepath.Join(dir, "relay.sock")}
	mux := http.NewServeMux()
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		if f.brokenStatus {
			http.Error(w, "broken", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(st)
	})
	mux.HandleFunc("POST /down", func(w http.ResponseWriter, r *http.Request) {
		if want := r.URL.Query().Get("state_dir"); want != "" && want != st.StateDir {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]string{"state_dir": st.StateDir})
			return
		}
		f.downs.Add(1)
		if f.refuseDown {
			http.Error(w, "busy", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		_ = http.NewResponseController(w).Flush()
		go func() { _ = srv.Close() }()
	})
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "unix", f.sock)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return f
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
	for _, want := range []string{"riyadh-1 (rl_0123456789ab, version 0.2.0)", "vpn.example.com:443  attached for 1h", "(server 0.2.0)", "State:",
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
	// The longest grace period, rounded up to seconds, is more than a
	// time.Duration holds; the table must not wrap it to nothing.
	lost.Link.GraceLeftSeconds = math.MaxInt64/int64(time.Second) + 1
	if got := render(lost); !strings.Contains(got, "kept for another 106751d") {
		t.Errorf("server away with the longest grace period:\n%s", got)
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
	broken := fakeRelayNode(t, attached)
	broken.brokenStatus = true
	cases := []struct {
		name string
		args []string
		sock string
		code int
		want string
	}{
		{"attached", []string{"status"}, fakeRelayNode(t, attached).sock, 0, "attached for"},
		{"attached json", []string{"status", "--json"}, fakeRelayNode(t, attached).sock, 0, `"attached": true`},
		{"server away", []string{"status"}, fakeRelayNode(t, away).sock, exitNotConnected, "unreachable for"},
		{"not running", []string{"status"}, filepath.Join(t.TempDir(), "missing.sock"), exitNotRunning, ""},
		{"usage", []string{"status", "--bogus"}, "", exitConfigError, ""},
		{"stray argument", []string{"status", "extra"}, "", exitConfigError, ""},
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
	// A node that is there and does not answer properly is not "not
	// running": the operator must not be told to start a second one.
	_, code, err := runRelay(t, "status", "--socket", broken.sock)
	if code != 1 || err == nil || !strings.Contains(err.Error(), "did not answer") || strings.Contains(err.Error(), "relay up") {
		t.Errorf("status of a node that answers with an error: exit %d, %v", code, err)
	}
}

// relayStateFixture writes a registration with its TLS files into dir.
func relayStateFixture(t *testing.T, dir string) {
	t.Helper()
	st := relaynode.State{Server: "vpn.example.com:443", Fingerprint: "sha256:" + strings.Repeat("ab", 32), RelayID: "rl_1", Name: "riyadh-1",
		PublicURL: "https://relay.example.com:443"}
	if err := relaynode.SaveState(dir, st); err != nil {
		t.Fatal(err)
	}
	if err := relaynode.SaveSecret(dir, "generated-"+filepath.Base(t.TempDir())); err != nil {
		t.Fatal(err)
	}
	if _, _, err := relaynode.LoadOrCreateCert(dir, "relay.example.com", time.Now()); err != nil {
		t.Fatal(err)
	}
}

func relayRegistered(t *testing.T, dir string) bool {
	t.Helper()
	_, stateErr := os.Stat(filepath.Join(dir, relaynode.StateFile))
	_, secretErr := os.Stat(filepath.Join(dir, relaynode.SecretFile))
	return stateErr == nil && secretErr == nil
}

func TestRelayDown(t *testing.T) {
	node := fakeRelayNode(t, relayStatusFixture(time.Now()))
	out, code, err := runRelay(t, "down", "--socket", node.sock)
	if code != 0 || node.downs.Load() != 1 || !strings.Contains(out, "relay stopped") {
		t.Errorf("down: exit %d, %d stop requests, %v\n%s", code, node.downs.Load(), err, out)
	}
	// It waited: nothing answers on the socket once the command is back.
	if err := relaynode.CheckNotRunning(node.sock); err != nil {
		t.Errorf("down returned while the node still answered: %v", err)
	}
	missing := filepath.Join(t.TempDir(), "missing.sock")
	if _, code, _ := runRelay(t, "down", "--socket", missing); code != exitNotRunning {
		t.Errorf("down without a relay: exit %d", code)
	}
	if _, code, _ := runRelay(t, "down", "extra", "--socket", missing); code != exitConfigError {
		t.Errorf("down with a stray argument: exit %d", code)
	}
}

// TestRelayDownForget: the registration goes only when no node runs on
// the socket any more, and only the registration of the node that was
// stopped.
func TestRelayDownForget(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.sock")
	dir := filepath.Join(t.TempDir(), "state")
	relayStateFixture(t, dir)

	// A node that runs from another state directory: nothing happens.
	other := relayStatusFixture(time.Now())
	other.StateDir = filepath.Join(t.TempDir(), "elsewhere")
	elsewhere := fakeRelayNode(t, other)
	_, code, err := runRelay(t, "down", "--forget", "--socket", elsewhere.sock, "--state-dir", dir)
	if code != exitConfigError || err == nil || !strings.Contains(err.Error(), "nothing was stopped or removed") || elsewhere.downs.Load() != 0 || !relayRegistered(t, dir) {
		t.Errorf("forget with another node's socket: exit %d, %d stops, registered=%v, %v", code, elsewhere.downs.Load(), relayRegistered(t, dir), err)
	}

	own := relayStatusFixture(time.Now())
	own.StateDir = dir

	// A node that does not confirm the stop keeps its registration.
	stubborn := fakeRelayNode(t, own)
	stubborn.refuseDown = true
	_, code, err = runRelay(t, "down", "--forget", "--socket", stubborn.sock, "--state-dir", dir)
	if code != 1 || err == nil || !strings.Contains(err.Error(), "did not confirm the stop") || !relayRegistered(t, dir) {
		t.Errorf("forget after an unconfirmed stop: exit %d, registered=%v, %v", code, relayRegistered(t, dir), err)
	}

	// A node that still holds the lock, though nothing answers, and
	// does not let go of it.
	held, err := relaynode.AcquireInstance(missing, dir)
	if err != nil {
		t.Fatal(err)
	}
	_, code, err = runRelay(t, "down", "--forget", "--wait", "300ms", "--socket", missing, "--state-dir", dir)
	if code != 1 || err == nil || !strings.Contains(err.Error(), "nothing was removed") || !relayRegistered(t, dir) {
		t.Errorf("forget while the lock is held: exit %d, registered=%v, %v", code, relayRegistered(t, dir), err)
	}
	// The same node, asked through a socket it does not serve: the
	// state directory's lock keeps its registration.
	elseSock := filepath.Join(t.TempDir(), "other.sock")
	_, code, err = runRelay(t, "down", "--forget", "--wait", "300ms", "--socket", elseSock, "--state-dir", dir)
	if code != 1 || err == nil || !strings.Contains(err.Error(), "nothing was removed") || !relayRegistered(t, dir) {
		t.Errorf("forget through another socket while a node runs from the directory: exit %d, registered=%v, %v", code, relayRegistered(t, dir), err)
	}
	_ = held.Close()
	// One that lets go a moment after its socket closed, as a stopping
	// node does, is waited for.
	spare := filepath.Join(t.TempDir(), "spare")
	relayStateFixture(t, spare)
	held, err = relaynode.AcquireInstance(missing, spare)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(300 * time.Millisecond)
		_ = held.Close()
	}()
	if out, code, err := runRelay(t, "down", "--forget", "--socket", missing, "--state-dir", spare); code != 0 || !strings.Contains(out, "forgot the registration") {
		t.Errorf("forget while the node lets go of its lock: exit %d, %v\n%s", code, err, out)
	}

	// The node stops, then its registration goes; the TLS key stays.
	willing := fakeRelayNode(t, own)
	out, code, err := runRelay(t, "down", "--forget", "--socket", willing.sock, "--state-dir", dir)
	if code != 0 || willing.downs.Load() != 1 || !strings.Contains(out, "relay stopped") || !strings.Contains(out, "forgot the registration as riyadh-1") ||
		!strings.Contains(out, "thawr admin relay delete riyadh-1") {
		t.Errorf("down --forget: exit %d %v\n%s", code, err, out)
	}
	if _, err := relaynode.LoadState(dir); !errors.Is(err, relaynode.ErrNotRegistered) {
		t.Errorf("state after --forget: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, relaynode.SecretFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("--forget left the relay secret: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, relaynode.KeyFile)); err != nil {
		t.Errorf("--forget removed the TLS key: %v", err)
	}
	if out, code, _ := runRelay(t, "down", "--forget", "--socket", missing, "--state-dir", dir); code != 0 || !strings.Contains(out, "not registered") {
		t.Errorf("down --forget twice: exit %d\n%s", code, out)
	}
	// A forget that was interrupted after relay.json is finished by the
	// next one.
	if err := relaynode.SaveSecret(dir, "generated-"+filepath.Base(t.TempDir())); err != nil {
		t.Fatal(err)
	}
	out, code, _ = runRelay(t, "down", "--forget", "--socket", missing, "--state-dir", dir)
	if _, err := os.Stat(filepath.Join(dir, relaynode.SecretFile)); code != 0 || !strings.Contains(out, "removed what was left") || !errors.Is(err, os.ErrNotExist) {
		t.Errorf("forget with only the secret left: exit %d, %v\n%s", code, err, out)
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
		"empty socket":             {[]string{"--socket", ""}, "--socket must not be empty"},
		"stray argument":           {[]string{"extra"}, "unknown command"},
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
	sock := fakeRelayNode(t, relayStatusFixture(time.Now())).sock
	_, code, err := runRelay(t, "up", "--socket", sock, "--state-dir", dir)
	if code != exitConfigError || err == nil || !strings.Contains(err.Error(), "already running") || !strings.Contains(err.Error(), "thawr relay down") {
		t.Errorf("second relay up: exit %d, %v", code, err)
	}

	// Two first starts at once: the one that does not get the lock is
	// refused before it spends its token or writes anything, though
	// nothing answers on the socket yet.
	held, err := relaynode.AcquireInstance(missing, filepath.Join(t.TempDir(), "other-state"))
	if err != nil {
		t.Fatal(err)
	}
	_, code, err = runRelay(t, "up", "--socket", missing, "--state-dir", dir, "--server", "https://vpn.example.com", "--token", "unused",
		"--public-url", "https://relay.example.com:443")
	if code != exitConfigError || err == nil || !strings.Contains(err.Error(), "already running") {
		t.Errorf("relay up while another start holds the lock: exit %d, %v", code, err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the start that lost the lock wrote state: %v", err)
	}
	_ = held.Close()

	// A registered relay whose --public-url differs is told how to
	// change it, not started with a URL nobody learns.
	relayStateFixture(t, dir)
	_, code, err = runRelay(t, "up", "--socket", missing, "--state-dir", dir, "--public-url", "https://other.example.com:443")
	if code != exitConfigError || err == nil || !strings.Contains(err.Error(), "differs from the one this relay registered with") {
		t.Errorf("changed --public-url: exit %d, %v", code, err)
	}
}
