//go:build integration && linux

package tests

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sira-labs/thawr/internal/relay"
)

// relayNodeIP is the standalone relay's address on the "internet"
// segment of the NAT topology, next to the server.
const relayNodeIP = "10.8.200.2"

// meshRelay is a standalone relay node in the NAT topology.
type meshRelay struct {
	t      *testing.T
	ns     *netns
	ctx    context.Context
	bin    string
	socket string
	// stop ends the node and waits for it; later calls do nothing.
	stop func()
}

// meshRelayStatus is what `thawr relay status --json` prints, as far
// as these tests read it.
type meshRelayStatus struct {
	Link struct {
		Attached         bool  `json:"attached"`
		GraceLeftSeconds int64 `json:"grace_left_seconds"`
	} `json:"link"`
	Relay struct {
		Sessions int    `json:"sessions"`
		Frames   uint64 `json:"frames"`
	} `json:"relay"`
}

// status reads the node's status; ok is false when it does not answer.
func (r *meshRelay) status() (meshRelayStatus, bool) {
	var st meshRelayStatus
	out, err := r.ns.cmd(r.ctx, r.bin, "relay", "status", "--json", "--socket", r.socket).Output()
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		return st, false
	}
	return st, json.Unmarshal(out, &st) == nil
}

// startMeshRelay registers a relay node called riyadh-1 on the server
// and runs it in a namespace of its own on the internet segment. It
// returns once the server lists it online, so every client that starts
// after it finds it in its first netmap.
func startMeshRelay(t *testing.T, ms *meshServer, grace time.Duration) *meshRelay {
	t.Helper()
	rly := newNetns(t, "rn")
	ip(t, "link", "add", "prs", "type", "veth", "peer", "name", "prn")
	ip(t, "link", "set", "prs", "netns", ms.ns.name)
	ip(t, "link", "set", "prn", "netns", rly.name)
	ms.ns.ip(t, "link", "set", "prs", "master", "inet0")
	ms.ns.ip(t, "link", "set", "prs", "up")
	rly.ip(t, "addr", "add", relayNodeIP+"/16", "dev", "prn")
	rly.ip(t, "link", "set", "prn", "up")

	var tok struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal([]byte(ms.admin("relay", "token", "--name", "riyadh-1", "--json")), &tok); err != nil || tok.Secret == "" {
		t.Fatalf("relay token: %v", err)
	}
	r := &meshRelay{t: t, ns: rly, ctx: ms.ctx, bin: ms.bin, socket: filepath.Join(ms.dir, "relay.sock")}
	var out syncBuffer
	up := rly.cmd(ms.ctx, ms.bin, "relay", "up", "--server", "https://"+serverIP+":8443", "--token", tok.Secret, "--fingerprint", ms.fingerprint,
		"--public-url", "https://"+relayNodeIP+":8444", "--listen", relayNodeIP+":8444", "--server-grace", grace.String(),
		"--state-dir", filepath.Join(ms.dir, "relay"), "--socket", r.socket)
	up.Stdout, up.Stderr = &out, &out
	if err := up.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = up.Wait(); close(done) }()
	stopped := false
	r.stop = func() {
		if stopped {
			return
		}
		stopped = true
		_ = up.Process.Signal(syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			_ = up.Process.Kill()
			<-done
		}
	}
	t.Cleanup(func() {
		r.stop()
		if t.Failed() {
			// Without the token: a failure must not copy it into the log.
			t.Logf("relay node output:\n%s", strings.ReplaceAll(out.String(), tok.Secret, "<redacted>"))
		}
	})
	waitFor(t, 10*time.Second, "the relay node online at the server", func() bool {
		var relays []struct {
			Online bool `json:"online"`
		}
		return json.Unmarshal([]byte(ms.admin("relay", "list", "--json")), &relays) == nil && len(relays) == 1 && relays[0].Online
	})
	return r
}

// serverRelayFrames reads how many frames the server's own relay has
// forwarded, from /metrics on the admin socket.
func serverRelayFrames(t *testing.T, ms *meshServer) uint64 {
	t.Helper()
	socket := filepath.Join(ms.dir, "admin.sock")
	c := http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", socket)
	}}}
	req, err := http.NewRequestWithContext(ms.ctx, http.MethodGet, "http://admin/metrics", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("metrics: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	const line = `thawr_relay_frames_total{relay="server"} `
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), line); ok {
			n, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
			if err != nil {
				t.Fatalf("metrics line %q: %v", sc.Text(), err)
			}
			return uint64(n)
		}
	}
	t.Fatalf("metrics: no %q line (status %s)", strings.TrimSpace(line), resp.Status)
	return 0
}

// relayedMesh is two clients behind symmetric NATs with a standalone
// relay node: every pair is relayed, and both make the node their home.
type relayedMesh struct {
	ms       *meshServer
	node     *meshRelay
	status   func(int) clientStatus
	pingPath func(int) (string, string, error)
	sites    []natSite
	peerIP   [2]string
	// ready is when both clients were synced with each other's
	// candidates: from then on they can find a path.
	ready time.Time
}

// startRelayedMesh starts the mesh and waits until each client sends
// the other through riyadh-1 and an echo comes back.
func startRelayedMesh(t *testing.T, grace time.Duration) *relayedMesh {
	t.Helper()
	m := &relayedMesh{}
	m.status, m.pingPath, m.sites, m.ms = natMeshWith(t, []natKind{natSymmetric, natSymmetric}, false, func(ms *meshServer) {
		m.node = startMeshRelay(t, ms, grace)
	})
	m.ready = time.Now()
	for i := range 2 {
		if state, _, _ := m.pingPath(i); state != "relay" {
			t.Fatalf("client-%d: path %s, want relay", i+1, state)
		}
	}
	waitFor(t, 20*time.Second, "both clients sending through riyadh-1", func() bool {
		for i := range 2 {
			st := m.status(i)
			if st.HomeRelay != "riyadh-1" || len(st.Peers) != 1 || st.Peers[0].Path != "relay" || st.Peers[0].Relay != "riyadh-1" {
				return false
			}
			m.peerIP[i] = st.Peers[0].IPv4
		}
		return true
	})
	return m
}

// ping sends count echoes from client i to the other and reports
// whether every one came back.
func (m *relayedMesh) ping(i, count int) bool {
	return m.sites[i].client.cmd(context.Background(), "ping", "-c", strconv.Itoa(count), "-W", "1", m.peerIP[i]).Run() == nil
}

// waitPing waits until one echo from client i comes back, by deadline.
func (m *relayedMesh) waitPing(t *testing.T, i int, deadline time.Time, what string) {
	t.Helper()
	waitBy(t, deadline, what, func() bool { return m.ping(i, 1) })
}

// waitBy is waitFor with a deadline that also holds for success: a
// check that first passes after the deadline fails the test, since a
// ping can take its whole timeout.
func waitBy(t *testing.T, deadline time.Time, what string, ok func() bool) {
	t.Helper()
	waitFor(t, max(time.Until(deadline), 0), what, ok)
	if late := time.Since(deadline); late > 0 {
		t.Fatalf("%s: passed %s after its deadline", what, late.Round(10*time.Millisecond))
	}
}

// TestStandaloneRelaySymmetricNATs: two devices behind symmetric NATs
// exchange pings through a standalone relay node, and `client status`
// names it on both sides. The server's own relay carries none of those
// frames: the node does (spec 016).
func TestStandaloneRelaySymmetricNATs(t *testing.T) {
	requireNAT(t)
	m := startRelayedMesh(t, time.Minute)
	// One budget of 10 s from the moment the clients could find a path:
	// choosing riyadh-1 on both sides and the first echo through it.
	m.waitPing(t, 0, m.ready.Add(10*time.Second), "riyadh-1 chosen on both sides and an echo through it within 10 s of the clients being synced")
	t.Logf("first echo through riyadh-1 %s after the clients were synced", time.Since(m.ready).Round(100*time.Millisecond))

	before := serverRelayFrames(t, m.ms)
	nodeBefore, ok := m.node.status()
	if !ok {
		t.Fatal("relay status did not answer")
	}
	for i := range 2 {
		if !m.ping(i, 5) {
			t.Fatalf("client-%d: ping %s through riyadh-1 failed", i+1, m.peerIP[i])
		}
	}
	nodeAfter, _ := m.node.status()
	if nodeAfter.Relay.Sessions != 2 || nodeAfter.Relay.Frames < nodeBefore.Relay.Frames+20 {
		t.Errorf("relay node: sessions %d, frames %d -> %d, want 2 sessions and 20 more frames",
			nodeAfter.Relay.Sessions, nodeBefore.Relay.Frames, nodeAfter.Relay.Frames)
	}
	if after := serverRelayFrames(t, m.ms); after != before {
		t.Errorf("the server's relay forwarded %d frames while the pair was on riyadh-1", after-before)
	}
}

// TestStandaloneRelayFailover: when the relay node stops, the relayed
// pair goes on through the server's relay within 15 s, without either
// client restarting (spec 016).
func TestStandaloneRelayFailover(t *testing.T) {
	requireNAT(t)
	m := startRelayedMesh(t, time.Minute)
	m.waitPing(t, 0, time.Now().Add(10*time.Second), "an echo through riyadh-1")

	// One budget of 15 s from the stop, for both directions and the
	// status: stopping the node may itself take a while.
	deadline := time.Now().Add(15 * time.Second)
	m.node.stop()
	m.waitPing(t, 0, deadline, "an echo through the server's relay within 15 s of riyadh-1 stopping")
	t.Logf("first echo through the server's relay %s after riyadh-1 was stopped", (15*time.Second - time.Until(deadline)).Round(100*time.Millisecond))
	m.waitPing(t, 1, deadline, "an echo from client-2 within 15 s of riyadh-1 stopping")
	waitBy(t, deadline, "both clients on the server's relay within 15 s of riyadh-1 stopping", func() bool {
		for i := range 2 {
			st := m.status(i)
			if st.HomeRelay != "" || len(st.Peers) != 1 || st.Peers[0].Path != "relay" || st.Peers[0].Relay != "" {
				return false
			}
		}
		return true
	})
}

// TestStandaloneRelayServerDown: with the server gone, the relay node
// goes on forwarding for its sessions through the grace period, refuses
// a device it cannot check, and closes every session once the grace
// period is over (spec 016).
func TestStandaloneRelayServerDown(t *testing.T) {
	requireNAT(t)
	const grace = 20 * time.Second
	m := startRelayedMesh(t, grace)
	m.waitPing(t, 0, time.Now().Add(10*time.Second), "an echo through riyadh-1")
	if code := m.admitStatus(t); code != http.StatusUnauthorized {
		t.Fatalf("an unknown ticket with the server up: HTTP %d, want 401", code)
	}

	// The grace clock starts when the control stream ends, which can
	// be before the server process has exited.
	stopped := time.Now()
	m.ms.stop()
	waitFor(t, 15*time.Second, "the relay node noticing the server is gone", func() bool {
		st, ok := m.node.status()
		return ok && !st.Link.Attached && st.Link.GraceLeftSeconds > 0
	})
	// A device the node has not admitted is refused: it cannot ask.
	if code := m.admitStatus(t); code != http.StatusServiceUnavailable {
		t.Errorf("a ticket with the server gone: HTTP %d, want 503", code)
	}
	// The pair keeps talking through the node until shortly before the
	// grace period ends: tolerance covers the pings' own timeouts and
	// scheduling, as the node's clock started at or after stopped.
	const tolerance = 3 * time.Second
	cutoff := stopped.Add(grace - tolerance)
	probes := 0
	for time.Now().Before(cutoff) {
		if !m.ping(0, 1) || !m.ping(1, 1) {
			t.Fatalf("ping through riyadh-1 failed %s after the server stopped, within the grace period of %s", time.Since(stopped).Round(time.Second), grace)
		}
		// A round trip counts only if it was over before the cutoff.
		if time.Now().Before(cutoff) {
			probes++
		}
		time.Sleep(200 * time.Millisecond)
	}
	// Stopping the server and the checks above must leave time to see
	// the node forward without it.
	if probes == 0 {
		t.Fatalf("no forwarding checked: the grace period was nearly over %s after the server stopped", time.Since(stopped).Round(time.Second))
	}
	t.Logf("%d round trips through riyadh-1 after the server stopped", probes)
	// After the grace period every session is closed.
	waitFor(t, grace+10*time.Second, "the relay node closing its sessions", func() bool {
		st, ok := m.node.status()
		return ok && st.Relay.Sessions == 0
	})
	if took := time.Since(stopped); took < grace {
		t.Errorf("sessions closed %s after the server stopped, before the grace period of %s", took.Round(time.Second), grace)
	}
}

// admitStatus asks the relay node to admit a ticket it never issued,
// from client-1's namespace, and returns the HTTP status: the node's
// answer before any frame, 401 for a ticket the server refused, 503
// when it cannot ask. The ticket is random and opens nothing.
func (m *relayedMesh) admitStatus(t *testing.T) int {
	t.Helper()
	ticket := make([]byte, relay.TicketLen)
	if _, err := rand.Read(ticket); err != nil {
		t.Fatal(err)
	}
	out, err := m.sites[0].client.cmd(context.Background(), "curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "10",
		"-H", "Authorization: Bearer "+relay.EncodeTicket(ticket), "-H", "Upgrade: "+relay.Protocol, "-H", "Connection: Upgrade",
		fmt.Sprintf("https://%s:8444/relay", relayNodeIP)).Output()
	if err != nil {
		t.Fatalf("curl the relay node: %v %s", err, out)
	}
	code, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatalf("curl status %q", out)
	}
	return code
}
