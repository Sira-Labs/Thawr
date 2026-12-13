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

// relayNodeStatus is what `thawr relay status --json` prints, as far as
// this test reads it.
type relayNodeStatus struct {
	Name string `json:"name"`
	Link struct {
		Attached         bool  `json:"attached"`
		GraceLeftSeconds int64 `json:"grace_left_seconds"`
	} `json:"link"`
}

// TestStandaloneRelayRegisters: `thawr relay up` with a relay token
// registers from its own namespace, appears online in `admin relay
// list` within 10 s and reports itself attached; without the server it
// says so, keeps its grace period and is stopped by `relay down`. Spec
// 016, first acceptance criterion and the relay's side of "stopping the
// server".
func TestStandaloneRelayRegisters(t *testing.T) {
	requireNetns(t)
	bin := thawrBinary(t)
	dir := shortTempDir(t)

	srvNs := newNetns(t, "srv")
	relayNs := newNetns(t, "rly")
	ip(t, "link", "add", "vrs", "type", "veth", "peer", "name", "vrc")
	ip(t, "link", "set", "vrs", "netns", srvNs.name)
	ip(t, "link", "set", "vrc", "netns", relayNs.name)
	srvNs.ip(t, "addr", "add", "10.9.0.1/24", "dev", "vrs")
	srvNs.ip(t, "link", "set", "vrs", "up")
	relayNs.ip(t, "addr", "add", "10.9.0.2/24", "dev", "vrc")
	relayNs.ip(t, "link", "set", "vrc", "up")

	writeFile(t, filepath.Join(dir, "server.yaml"), starServerConfig(dir))
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	srv := srvNs.cmd(ctx, bin, "server", "--config", filepath.Join(dir, "server.yaml"))
	stderr, err := srv.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	srvStopped := false
	stopServer := func() {
		if srvStopped {
			return
		}
		srvStopped = true
		_ = srv.Process.Signal(syscall.SIGTERM)
		_ = srv.Wait()
	}
	defer stopServer()
	fingerprint := fingerprintFromLogs(t, waitForReady(t, stderr))
	adminSocket := filepath.Join(dir, "admin.sock")
	admin := func(args ...string) string {
		t.Helper()
		out, err := srvNs.cmd(ctx, bin, append([]string{"admin", "--socket", adminSocket}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("admin %v: %v\n%s", args, err, out)
		}
		return string(out)
	}

	var tok struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal([]byte(admin("relay", "token", "--name", "riyadh-1", "--json")), &tok); err != nil || tok.Secret == "" {
		t.Fatalf("relay token: %v", err)
	}

	stateDir, socket := filepath.Join(dir, "relay"), filepath.Join(dir, "relay.sock")
	var out syncBuffer
	up := relayNs.cmd(ctx, bin, "relay", "up", "--server", "https://10.9.0.1:8443", "--token", tok.Secret, "--fingerprint", fingerprint,
		"--public-url", "https://10.9.0.2:8444", "--listen", "10.9.0.2:8444", "--server-grace", "1m",
		"--state-dir", stateDir, "--socket", socket)
	up.Stdout, up.Stderr = &out, &out
	started := time.Now()
	if err := up.Start(); err != nil {
		t.Fatal(err)
	}
	// One place learns that the relay has exited, and both the test and
	// its cleanup read it: the namespace and the directory must outlive
	// the process.
	upDone := make(chan struct{})
	var upErr error
	go func() {
		upErr = up.Wait()
		close(upDone)
	}()
	defer func() {
		_ = up.Process.Signal(syscall.SIGTERM)
		select {
		case <-upDone:
		case <-time.After(10 * time.Second):
			_ = up.Process.Kill()
			<-upDone
		}
	}()
	// relayOutput is what the relay printed, without the two secrets
	// this test knows: a failure must not copy them into the test log.
	secrets := []string{tok.Secret}
	relayOutput := func() string {
		logs := out.String()
		for _, s := range secrets {
			logs = strings.ReplaceAll(logs, s, "<redacted>")
		}
		return logs
	}

	// relayStatus runs `relay status --json` and returns the document
	// and the exit code.
	relayStatus := func() (relayNodeStatus, int) {
		var st relayNodeStatus
		cmd := relayNs.cmd(ctx, bin, "relay", "status", "--json", "--socket", socket)
		stdout, err := cmd.Output()
		code := 0
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatalf("relay status: %v", err)
		}
		_ = json.Unmarshal(stdout, &st)
		return st, code
	}

	type listed struct {
		Name     string `json:"name"`
		URL      string `json:"url"`
		Online   bool   `json:"online"`
		Version  string `json:"version"`
		Sessions int    `json:"sessions"`
	}
	online := func() (listed, bool) {
		var relays []listed
		if err := json.Unmarshal([]byte(admin("relay", "list", "--json")), &relays); err != nil {
			t.Fatal(err)
		}
		if len(relays) == 1 && relays[0].Online {
			return relays[0], true
		}
		return listed{}, false
	}
	var relay listed
	waitFor(t, 10*time.Second, "the relay online at the server", func() bool {
		r, ok := online()
		relay = r
		return ok
	})
	t.Logf("relay online %s after `relay up` started", time.Since(started).Round(100*time.Millisecond))
	if relay.Name != "riyadh-1" || relay.URL != "https://10.9.0.2:8444" {
		t.Errorf("listed relay: %+v", relay)
	}
	// The server lists the relay as online a moment before the relay
	// has read the server's answer, so the relay's own view gets its
	// own wait.
	waitFor(t, 10*time.Second, "the relay reporting itself attached", func() bool {
		st, code := relayStatus()
		return code == 0 && st.Name == "riyadh-1" && st.Link.Attached
	})

	// The state directory is the operator's alone, and neither the
	// token nor the relay secret shows up in what the node printed.
	if fi, err := os.Stat(stateDir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("state directory: %v %v", fi, err)
	}
	secret, err := os.ReadFile(filepath.Join(stateDir, "relay.secret"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"relay.json", "relay.secret", "tls.key", "tls.crt"} {
		if fi, err := os.Stat(filepath.Join(stateDir, name)); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", name, fi, err)
		}
	}
	secrets = append(secrets, strings.TrimSpace(string(secret)))
	for _, s := range secrets {
		if strings.Contains(out.String(), s) {
			t.Error("the relay's output contains the token or the relay secret")
		}
	}
	if !strings.Contains(out.String(), "msg=registered name=riyadh-1") || !strings.Contains(out.String(), "server_fingerprint="+fingerprint) {
		t.Errorf("relay output: %s", relayOutput())
	}

	// A second node on the same socket is refused with exit 2.
	second := relayNs.cmd(ctx, bin, "relay", "up", "--listen", "10.9.0.2:8445", "--state-dir", stateDir, "--socket", socket)
	if secondOut, err := second.CombinedOutput(); err == nil || second.ProcessState.ExitCode() != 2 || !strings.Contains(string(secondOut), "already running") {
		t.Errorf("second relay up: %v\n%s", err, secondOut)
	}

	// The server goes away: the relay says so with exit 1 and keeps its
	// grace period running.
	stopServer()
	waitFor(t, 15*time.Second, "the relay noticing the server is gone", func() bool {
		st, code := relayStatus()
		return code == 1 && !st.Link.Attached && st.Link.GraceLeftSeconds > 0 && st.Link.GraceLeftSeconds <= 60
	})

	// `relay down` stops it cleanly; after that status is exit 3.
	if downOut, err := relayNs.cmd(ctx, bin, "relay", "down", "--socket", socket).CombinedOutput(); err != nil {
		t.Fatalf("relay down: %v\n%s", err, downOut)
	}
	// `relay down` returns once the node has stopped, so the process is
	// gone, or about to be, when it is back.
	select {
	case <-upDone:
		if upErr != nil {
			t.Errorf("relay up exited with %v:\n%s", upErr, relayOutput())
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("relay up still running 10 s after `relay down`:\n%s", relayOutput())
	}
	if _, code := relayStatus(); code != 3 {
		t.Errorf("relay status after down: exit %d, want 3", code)
	}
}
