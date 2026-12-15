//go:build integration && linux

package tests

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestRelayInstallSystemd installs a relay node as a systemd service
// with the real binary, against a server in the foreground: the token
// is spent before the unit is written and is not in it, the service
// attaches, `relay stop` and `relay start` drive it, a node stopped
// with `relay down` stays down until started, and uninstall keeps the
// registration until --purge. Spec 016, `relay install`.
func TestRelayInstallSystemd(t *testing.T) {
	requireSystemd(t)
	dir := shortTempDir(t)
	// The unit sets ProtectHome=yes; see TestInstallSystemd.
	built, err := os.ReadFile(thawrBinary(t))
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "thawr")
	if err := os.WriteFile(bin, built, 0o755); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, "server.yaml")
	writeFile(t, config, installConfig(dir))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	// run executes the binary and returns its output and exit code.
	run := func(args ...string) (string, int) {
		out, err := exec.CommandContext(ctx, bin, args...).CombinedOutput()
		var exit *exec.ExitError
		switch {
		case errors.As(err, &exit):
			return string(out), exit.ExitCode()
		case err != nil:
			t.Fatalf("thawr %v: %v", args, err)
		}
		return string(out), 0
	}
	const unit = "thawr-relay"
	unitFile := "/etc/systemd/system/" + unit + ".service"
	stateDir, relaySock := filepath.Join(dir, "relay"), filepath.Join(dir, "relay.sock")
	relayArgs := []string{"--state-dir", stateDir, "--socket", relaySock}
	t.Cleanup(func() {
		// The test's context may be over by now.
		cctx, done := context.WithTimeout(context.Background(), 30*time.Second)
		defer done()
		_ = exec.CommandContext(cctx, bin, append([]string{"relay", "uninstall", "--purge", "--yes"}, relayArgs...)...).Run()
		if t.Failed() {
			journal, jerr := exec.CommandContext(cctx, "journalctl", "-u", unit, "-n", "60", "--no-pager").CombinedOutput()
			t.Logf("journalctl -u %s (%v):\n%s", unit, jerr, journal)
		}
	})

	var srvLog syncBuffer
	srv := exec.CommandContext(ctx, bin, "server", "--config", config)
	srv.Stdout, srv.Stderr = &srvLog, &srvLog
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = srv.Process.Signal(syscall.SIGTERM)
		_ = srv.Wait()
		if t.Failed() {
			t.Logf("foreground server:\n%s", srvLog.String())
		}
	})
	adminSock := filepath.Join(dir, "admin.sock")
	waitFor(t, 15*time.Second, "foreground server", func() bool {
		_, code := run("admin", "--socket", adminSock, "relay", "list")
		return code == 0
	})
	tokOut, code := run("admin", "--socket", adminSock, "relay", "token", "--name", "fra-1", "--json")
	var tok struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal([]byte(tokOut), &tok); code != 0 || err != nil || tok.Secret == "" {
		t.Fatalf("relay token: exit %d, %v", code, err)
	}
	redact := func(s string) string { return strings.ReplaceAll(s, tok.Secret, "<redacted>") }

	attached := func() bool {
		_, code := run(append([]string{"relay", "status"}, relayArgs...)...)
		return code == 0
	}
	active := func() bool {
		out, _ := exec.CommandContext(ctx, "systemctl", "is-active", unit).CombinedOutput()
		return strings.TrimSpace(string(out)) == "active"
	}

	out, code := run(append([]string{"relay", "install", "--bin", bin, "--server", "https://127.0.0.1:18443", "--token", tok.Secret, "--accept-fingerprint",
		"--public-url", "https://127.0.0.1:18444", "--listen", "127.0.0.1:18444"}, relayArgs...)...)
	if code != 0 || !strings.Contains(out, unit+" started") {
		t.Fatalf("relay install: exit %d\n%s", code, redact(out))
	}
	data, err := os.ReadFile(unitFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{tok.Secret, "--token", "--server ", "18443"} {
		if strings.Contains(string(data), bad) {
			t.Errorf("relay unit contains %q", redact(bad))
		}
	}
	if !strings.Contains(string(data), "RuntimeDirectory=thawr-relay\nRuntimeDirectoryPreserve=yes\n") {
		t.Errorf("relay unit's runtime directory:\n%s", data)
	}
	waitActive(t, ctx, unit)
	waitFor(t, 30*time.Second, "relay attached", attached)
	if list, _ := run("admin", "--socket", adminSock, "relay", "list"); !strings.Contains(list, "fra-1") || !strings.Contains(list, "online") {
		t.Errorf("admin relay list:\n%s", list)
	}

	// An installed relay takes no new settings.
	if out, code := run(append([]string{"relay", "install", "--token", "unused"}, relayArgs...)...); code != 2 || !strings.Contains(out, "cannot change it in place") {
		t.Errorf("install over an installed relay: exit %d\n%s", code, out)
	}

	// stop and start through the service manager.
	if out, code := run("relay", "stop"); code != 0 || !strings.Contains(out, unit+" stopped") {
		t.Fatalf("relay stop: exit %d\n%s", code, out)
	}
	if _, code := run(append([]string{"relay", "status"}, relayArgs...)...); code != 3 || active() {
		t.Errorf("after relay stop: status exit %d, active %v", code, active())
	}
	if out, code := run("relay", "start"); code != 0 || !strings.Contains(out, unit+" started") {
		t.Fatalf("relay start: exit %d\n%s", code, out)
	}
	waitFor(t, 30*time.Second, "relay attached after start", attached)

	// A node stopped with `relay down` ended cleanly; the service
	// manager leaves it down until `relay start`.
	if out, code := run(append([]string{"relay", "down"}, relayArgs...)...); code != 0 {
		t.Fatalf("relay down: exit %d\n%s", code, out)
	}
	time.Sleep(4 * time.Second) // RestartSec is 2 s
	if active() {
		t.Error("the service came back after `relay down`")
	}
	if out, code := run("relay", "start"); code != 0 {
		t.Fatalf("relay start after down: exit %d\n%s", code, out)
	}
	waitFor(t, 30*time.Second, "relay attached after down and start", attached)

	// Uninstall keeps the registration; --purge --yes removes it.
	out, code = run(append([]string{"relay", "uninstall"}, relayArgs...)...)
	if code != 0 || !strings.Contains(out, "data kept") {
		t.Fatalf("relay uninstall: exit %d\n%s", code, out)
	}
	if _, err := os.Stat(unitFile); err == nil || active() {
		t.Errorf("after uninstall: unit present %v, active %v", err == nil, active())
	}
	if _, err := os.Stat(filepath.Join(stateDir, "relay.json")); err != nil {
		t.Errorf("registration removed without --purge: %v", err)
	}
	if out, code := run(append([]string{"relay", "uninstall", "--purge", "--yes"}, relayArgs...)...); code != 0 || !strings.Contains(out, "thawr admin relay delete fra-1") {
		t.Fatalf("relay purge: exit %d\n%s", code, out)
	}
	for _, name := range []string{"relay.json", "relay.secret", "tls.key", "tls.crt"} {
		if _, err := os.Stat(filepath.Join(stateDir, name)); err == nil {
			t.Errorf("%s kept after --purge", name)
		}
	}
}
