package main

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sira-labs/thawr/internal/relaynode"
	"github.com/sira-labs/thawr/internal/svc"
)

// relaySvcPaths are a state directory and a socket for one test, the
// socket in a directory short enough for a Unix socket path.
func relaySvcPaths(t *testing.T) (stateDir, socket string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "thawr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(t.TempDir(), "state"), filepath.Join(dir, "relay.sock")
}

func TestRelayServiceRequiresRoot(t *testing.T) {
	env := newInstallEnv(t)
	env.deps.isRoot = func() bool { return false }
	for _, sub := range []string{"install", "uninstall", "start", "stop"} {
		_, errOut, code := env.run(t, "relay", sub)
		if code != exitConfigError || !strings.Contains(errOut, "needs root") {
			t.Errorf("relay %s: code %d, %q", sub, code, errOut)
		}
	}
	if len(env.calls) != 0 {
		t.Errorf("calls without root: %v", env.calls)
	}
}

// TestRelayInstallRegistersBeforeWritingUnit: the token is spent before
// the service definition exists, which holds neither it nor the server.
func TestRelayInstallRegistersBeforeWritingUnit(t *testing.T) {
	env := newInstallEnv(t)
	stateDir, socket := relaySvcPaths(t)
	token := "generated-" + filepath.Base(t.TempDir())
	out, errOut, code := env.run(t, "relay", "install", "--state-dir", stateDir, "--socket", socket, "--server", "https://vpn.example.com", "--token", token,
		"--accept-fingerprint", "--public-url", "https://relay.example.com:443", "--listen", ":8443", "--server-grace", "90s")
	if code != 0 {
		t.Fatalf("install: code %d\n%s%s", code, out, errOut)
	}
	if want := []string{"register https://vpn.example.com", "install", "start " + serviceRelay}; !reflect.DeepEqual(env.calls, want) {
		t.Errorf("calls %v, want %v", env.calls, want)
	}
	if !strings.Contains(out, serviceRelay+" started and enabled at boot") {
		t.Errorf("output:\n%s", out)
	}
	if len(env.mgr.installed) != 1 {
		t.Fatalf("installed %d services", len(env.mgr.installed))
	}
	s := env.mgr.installed[0]
	want := []string{"relay", "up", "--state-dir", stateDir, "--socket", socket, "--listen", ":8443", "--server-grace", "1m30s", "--log-level", "info"}
	// The binary is named with links resolved, which on Windows also
	// turns an 8.3 short name into the long one.
	exe, err := filepath.EvalSymlinks(env.exe)
	if err != nil {
		t.Fatal(err)
	}
	if s.Name != serviceRelay || s.Exec != exe || !reflect.DeepEqual(s.Args, want) {
		t.Errorf("service %+v", s)
	}
	if s.RuntimeDirectory != "thawr-relay" || !s.KeepRuntimeDirectory || !reflect.DeepEqual(s.ReadWritePaths, []string{stateDir, filepath.Dir(socket)}) || s.Reload {
		t.Errorf("service sandbox: %+v", s)
	}
	for _, word := range s.Args {
		if strings.Contains(word, token) || strings.Contains(word, "vpn.example.com") {
			t.Errorf("the service definition carries %q", word)
		}
	}
	if !relayRegistered(t, stateDir) {
		t.Error("install left no registration")
	}
	// The locks are free again for the service to take.
	inst, err := relaynode.AcquireInstance(socket, stateDir)
	if err != nil {
		t.Fatalf("install kept the node's locks: %v", err)
	}
	_ = inst.Close()
}

// TestRelayInstallRefusals: what cannot work is refused before a token
// is spent, a directory made or a unit written.
func TestRelayInstallRefusals(t *testing.T) {
	stateDir, socket := relaySvcPaths(t)
	full := []string{"--server", "https://vpn.example.com", "--token", "unused", "--public-url", "https://relay.example.com:443"}
	node := fakeRelayNode(t, relayStatusFixture(time.Now()))
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"nothing to register with": {[]string{"--socket", socket}, "--server, --token and --public-url are required"},
		"public url without https": {[]string{"--socket", socket, "--server", "https://vpn.example.com", "--token", "unused", "--public-url", "http://relay.example.com"}, "https://host:port"},
		"negative grace":           {append([]string{"--socket", socket, "--server-grace", "-1s"}, full...), "must not be negative"},
		"empty socket":             {append([]string{"--socket", ""}, full...), "--socket must not be empty"},
		"a node in the foreground": {append([]string{"--socket", node.sock}, full...), "already running"},
		"stray argument":           {[]string{"extra"}, "unknown command"},
	} {
		env := newInstallEnv(t)
		_, errOut, code := env.run(t, append([]string{"relay", "install", "--state-dir", stateDir}, tc.args...)...)
		if code != exitConfigError || !strings.Contains(errOut, tc.want) {
			t.Errorf("%s: code %d, %q", name, code, errOut)
		}
		if len(env.calls) != 0 {
			t.Errorf("%s: calls %v", name, env.calls)
		}
	}
	if _, err := os.Stat(stateDir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a refused install left a state directory: %v", err)
	}
}

// TestRelayInstallAlreadyRegistered: a relay that ran in the foreground
// before is installed as it is, without a token.
func TestRelayInstallAlreadyRegistered(t *testing.T) {
	env := newInstallEnv(t)
	stateDir, socket := relaySvcPaths(t)
	relayStateFixture(t, stateDir)
	out, errOut, code := env.run(t, "relay", "install", "--state-dir", stateDir, "--socket", socket, "--no-start")
	if code != 0 || !strings.Contains(out, "not started") {
		t.Fatalf("install: code %d\n%s%s", code, out, errOut)
	}
	if want := []string{"install"}; !reflect.DeepEqual(env.calls, want) {
		t.Errorf("calls %v, want %v", env.calls, want)
	}
}

// TestRelayInstallWhenInstalled: an installed service is started as it
// is; nothing that would change it is accepted, and it is not started
// over a foreground node that holds its socket.
func TestRelayInstallWhenInstalled(t *testing.T) {
	_, socket := relaySvcPaths(t)
	env := newInstallEnv(t)
	env.mgr.state = svc.Stopped
	env.mgr.args = []string{"relay", "up", "--socket", socket}
	out, _, code := env.run(t, "relay", "install")
	if code != 0 || !strings.Contains(out, "already installed and is started again") || !strings.Contains(out, "thawr relay uninstall") ||
		!reflect.DeepEqual(env.calls, []string{"start " + serviceRelay}) {
		t.Errorf("install of a stopped service: code %d, calls %v\n%s", code, env.calls, out)
	}

	for _, flag := range [][]string{{"--token", "unused"}, {"--listen", ":9443"}, {"--state-dir", t.TempDir()}, {"--socket", socket}, {"--server-grace", "1m"}} {
		env := newInstallEnv(t)
		env.mgr.state = svc.Stopped
		_, errOut, code := env.run(t, append([]string{"relay", "install"}, flag...)...)
		if code != exitConfigError || !strings.Contains(errOut, "cannot change it in place") || len(env.calls) != 0 {
			t.Errorf("%v on an installed service: code %d, calls %v, %q", flag, code, env.calls, errOut)
		}
	}

	env = newInstallEnv(t)
	env.mgr.state = svc.Stopped
	env.mgr.args = []string{"relay", "up", "--socket=" + fakeRelayNode(t, relayStatusFixture(time.Now())).sock}
	for _, sub := range []string{"install", "start"} {
		_, errOut, code := env.run(t, "relay", sub)
		if code != exitConfigError || !strings.Contains(errOut, "foreground `thawr relay up`") || len(env.calls) != 0 {
			t.Errorf("relay %s over a foreground node: code %d, calls %v, %q", sub, code, env.calls, errOut)
		}
	}
}

func TestRelayStartStop(t *testing.T) {
	_, socket := relaySvcPaths(t)
	for name, tc := range map[string]struct {
		sub   string
		state svc.State
		code  int
		want  string
		calls []string
	}{
		"start absent":  {"start", svc.Absent, exitConfigError, "is not installed", nil},
		"start running": {"start", svc.Running, 0, "already running", nil},
		"start stopped": {"start", svc.Stopped, 0, serviceRelay + " started", []string{"start " + serviceRelay}},
		"stop absent":   {"stop", svc.Absent, exitConfigError, "is not installed", nil},
		"stop stopped":  {"stop", svc.Stopped, 0, "is not running", nil},
		"stop running":  {"stop", svc.Running, 0, "continue over the server's relay", []string{"stop " + serviceRelay}},
	} {
		env := newInstallEnv(t)
		env.mgr.state = tc.state
		env.mgr.args = []string{"relay", "up", "--socket", socket}
		out, errOut, code := env.run(t, "relay", tc.sub)
		if code != tc.code || !strings.Contains(out+errOut, tc.want) || !slices.Equal(env.calls, tc.calls) {
			t.Errorf("%s: code %d, calls %v\n%s%s", name, code, env.calls, out, errOut)
		}
	}
	env := newInstallEnv(t)
	if _, _, code := env.run(t, "relay", "stop", "extra"); code != exitConfigError {
		t.Errorf("stop with a stray argument: code %d", code)
	}
}

// TestRelayUninstall: the registration outlives the service unless
// --purge --yes says otherwise, and nothing is deleted under a node
// that still runs from the directory.
func TestRelayUninstall(t *testing.T) {
	stateDir, socket := relaySvcPaths(t)
	relayStateFixture(t, stateDir)
	identity := []string{relaynode.StateFile, relaynode.SecretFile, relaynode.KeyFile, relaynode.CertFile}
	left := func() []string {
		var names []string
		for _, name := range identity {
			if _, err := os.Stat(filepath.Join(stateDir, name)); err == nil {
				names = append(names, name)
			}
		}
		return names
	}
	base := []string{"relay", "uninstall", "--state-dir", stateDir, "--socket", socket}

	env := newInstallEnv(t)
	env.mgr.state = svc.Running
	_, errOut, code := env.run(t, append(base, "--purge")...)
	if code != exitConfigError || !strings.Contains(errOut, "--yes") || len(env.calls) != 0 || len(left()) != len(identity) {
		t.Errorf("purge without --yes: code %d, calls %v, left %v, %q", code, env.calls, left(), errOut)
	}

	env = newInstallEnv(t)
	env.mgr.state = svc.Running
	out, errOut, code := env.run(t, base...)
	if code != 0 || !strings.Contains(out, serviceRelay+" removed") || !strings.Contains(out, "data kept") || len(left()) != len(identity) ||
		!reflect.DeepEqual(env.calls, []string{"stop " + serviceRelay, "uninstall " + serviceRelay}) {
		t.Errorf("uninstall: code %d, calls %v, left %v\n%s%s", code, env.calls, left(), out, errOut)
	}

	// A node in the foreground still runs from the directory.
	held, err := relaynode.AcquireInstance(filepath.Join(filepath.Dir(socket), "other.sock"), stateDir)
	if err != nil {
		t.Fatal(err)
	}
	env = newInstallEnv(t)
	_, errOut, code = env.run(t, append(base, "--purge", "--yes", "--wait", "200ms")...)
	if code != 1 || !strings.Contains(errOut, "nothing was deleted") || len(left()) != len(identity) {
		t.Errorf("purge under a running node: code %d, left %v, %q", code, left(), errOut)
	}
	_ = held.Close()

	env = newInstallEnv(t)
	out, errOut, code = env.run(t, append(base, "--purge", "--yes")...)
	if code != 0 || !strings.Contains(out, "was not installed") || !strings.Contains(out, "deleted ") || !strings.Contains(out, "thawr admin relay delete riyadh-1") || len(left()) != 0 {
		t.Errorf("purge: code %d, left %v\n%s%s", code, left(), out, errOut)
	}
	// Again, with nothing left, and for a directory that never was.
	never := filepath.Join(t.TempDir(), "never")
	for _, dir := range []string{stateDir, never} {
		env = newInstallEnv(t)
		if out, errOut, code := env.run(t, "relay", "uninstall", "--state-dir", dir, "--socket", socket, "--purge", "--yes"); code != 0 {
			t.Errorf("purge of nothing in %s: code %d\n%s%s", dir, code, out, errOut)
		}
	}
	if _, err := os.Stat(never); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("purge created a state directory: %v", err)
	}
}
