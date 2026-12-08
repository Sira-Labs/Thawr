package relay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeServer plays the control plane for a relay node: it knows which
// tickets it issued and what their devices may reach.
type fakeServer struct {
	handler *TicketHandler

	mu      sync.Mutex
	tickets map[string]Admission
	fail    error         // returned instead of an answer
	hang    chan struct{} // when set, Admit waits for it or the context
	asked   int
	// then runs after the answer was handed to the handler and before
	// the request that asked gets it: the place of a message the server
	// sent right behind its answer.
	then func(Key)
}

func (f *fakeServer) Admit(ctx context.Context, ticket []byte) (Grant, error) {
	f.mu.Lock()
	f.asked++
	fail, hang, then := f.fail, f.hang, f.then
	adm, ok := f.tickets[string(ticket)]
	f.mu.Unlock()
	if hang != nil {
		select {
		case <-hang:
		case <-ctx.Done():
			return Grant{}, ctx.Err()
		}
	}
	if fail != nil {
		return Grant{}, fail
	}
	if !ok {
		return Grant{}, ErrTicketRefused
	}
	g := f.handler.Grant(adm)
	if then != nil {
		then(adm.Key)
	}
	return g, nil
}

func (f *fakeServer) setThen(fn func(Key)) {
	f.mu.Lock()
	f.then = fn
	f.mu.Unlock()
}

// issue makes a ticket for key that lets it reach visible.
func (f *fakeServer) issue(t *testing.T, key Key, visible ...Key) []byte {
	t.Helper()
	ticket := make([]byte, TicketLen)
	if _, err := rand.Read(ticket); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.tickets[string(ticket)] = Admission{Key: key, Visible: visible}
	f.mu.Unlock()
	return ticket
}

type relayNode struct {
	t       *testing.T
	srv     *Server
	vis     *RemoteVisibility
	handler *TicketHandler
	control *fakeServer
	http    *httptest.Server
	logs    *lockedBuffer
	closed  chan Key
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func newRelayNode(t *testing.T, timeout time.Duration) *relayNode {
	t.Helper()
	logs := &lockedBuffer{}
	log := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	vis := NewRemoteVisibility()
	srv := NewServer(vis, ServerOptions{Logger: log})
	n := &relayNode{t: t, srv: srv, vis: vis, control: &fakeServer{tickets: map[string]Admission{}}, logs: logs, closed: make(chan Key, 16)}
	n.handler = NewTicketHandler(srv, vis, n.control, TicketHandlerOptions{Timeout: timeout, Logger: log, Closed: func(k Key, _ uint64) { n.closed <- k }})
	n.control.handler = n.handler
	mux := http.NewServeMux()
	mux.Handle("/relay", n.handler)
	n.http = httptest.NewServer(mux)
	t.Cleanup(func() { srv.Close(); n.http.Close() })
	return n
}

// request sends the upgrade request with the given headers and returns
// the response and the connection it came on.
func (n *relayNode) request(method string, headers map[string]string) (*http.Response, net.Conn, *bufio.Reader) {
	n.t.Helper()
	ctx := context.Background()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", n.http.Listener.Addr().String())
	if err != nil {
		n.t.Fatal(err)
	}
	n.t.Cleanup(func() { _ = conn.Close() })
	req, err := http.NewRequestWithContext(ctx, method, n.http.URL+"/relay", nil)
	if err != nil {
		n.t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if err := req.Write(conn); err != nil {
		n.t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		n.t.Fatal(err)
	}
	return resp, conn, br
}

func upgradeHeaders(bearer string) map[string]string {
	h := map[string]string{"Connection": "Upgrade", "Upgrade": Protocol}
	if bearer != "" {
		h["Authorization"] = "Bearer " + bearer
	}
	return h
}

// join opens a session with ticket and returns its frame stream.
func (n *relayNode) join(key Key, ticket []byte) *testConn {
	n.t.Helper()
	resp, conn, br := n.request(http.MethodGet, upgradeHeaders(EncodeTicket(ticket)))
	// A 101 has no body; the stream that follows is read from br.
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols || !strings.EqualFold(resp.Header.Get("Upgrade"), Protocol) {
		n.t.Fatalf("upgrade: %s", resp.Status)
	}
	stream := BufferedConn(conn, br)
	tc := &testConn{t: n.t, conn: stream, in: make(chan Frame, 1024), done: make(chan error, 1), errs: make(chan error, 1)}
	go func() {
		buf := make([]byte, HeaderLen+MaxPayload)
		for {
			f, err := ReadFrame(stream, buf)
			if err != nil {
				tc.errs <- err
				return
			}
			f.Payload = append([]byte(nil), f.Payload...)
			tc.in <- f
		}
	}()
	waitFor(n.t, "session registered", func() bool { return n.srv.Connected(key) })
	return tc
}

// recvData returns the next frame that is not a keepalive.
func recvData(tc *testConn, timeout time.Duration) (Frame, bool) {
	deadline := time.Now().Add(timeout)
	for {
		f, ok := tc.recv(time.Until(deadline))
		if !ok {
			return Frame{}, false
		}
		if f.Type != TypePing {
			return f, true
		}
	}
}

// TestTicketAuth: a relay node lets in a device with a ticket the
// server accepts and nobody else, and says no before a frame is read.
func TestTicketAuth(t *testing.T) {
	n := newRelayNode(t, time.Second)
	alice, bob := newKey(t), newKey(t)
	ticket := n.control.issue(t, alice, bob)
	unknown := make([]byte, TicketLen)
	if _, err := rand.Read(unknown); err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct {
		method  string
		headers map[string]string
		want    int
	}{
		"no credential":            {http.MethodGet, upgradeHeaders(""), http.StatusUnauthorized},
		"not a bearer":             {http.MethodGet, map[string]string{"Connection": "Upgrade", "Upgrade": Protocol, "Authorization": "Basic " + EncodeTicket(ticket)}, http.StatusUnauthorized},
		"empty bearer":             {http.MethodGet, map[string]string{"Connection": "Upgrade", "Upgrade": Protocol, "Authorization": "Bearer "}, http.StatusUnauthorized},
		"a node secret":            {http.MethodGet, upgradeHeaders("thawr_node_0123456789abcdef0123456789abcdef"), http.StatusUnauthorized},
		"too short":                {http.MethodGet, upgradeHeaders(EncodeTicket(ticket[:16])), http.StatusUnauthorized},
		"not base64":               {http.MethodGet, upgradeHeaders(strings.Repeat("!", 43)), http.StatusUnauthorized},
		"unknown ticket":           {http.MethodGet, upgradeHeaders(EncodeTicket(unknown)), http.StatusUnauthorized},
		"no ticket, no upgrade":    {http.MethodGet, map[string]string{}, http.StatusUnauthorized},
		"valid ticket, no upgrade": {http.MethodGet, map[string]string{"Authorization": "Bearer " + EncodeTicket(ticket)}, http.StatusUpgradeRequired},
		"post":                     {http.MethodPost, upgradeHeaders(EncodeTicket(ticket)), http.StatusMethodNotAllowed},
	} {
		resp, _, _ := n.request(tc.method, tc.headers)
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("%s: %s, want %d", name, resp.Status, tc.want)
		}
		// Every refusal of a credential reads the same.
		if tc.want == http.StatusUnauthorized && strings.TrimSpace(string(body)) != "ticket required" {
			t.Errorf("%s: body %q", name, body)
		}
	}
	if n.srv.Stats().Sessions != 0 || n.vis.Known(alice) {
		t.Errorf("refusals left state behind: %d sessions, alice known=%v", n.srv.Stats().Sessions, n.vis.Known(alice))
	}
	// Only what has a ticket's shape reaches the server: the unknown
	// ticket, the node secret (which happens to have the length of
	// one) and the valid ticket sent without the upgrade.
	if asked := n.control.asked; asked != 3 {
		t.Errorf("the server was asked %d times, want 3", asked)
	}

	// The valid ticket without the upgrade was accepted by the server,
	// which now counts a session here; it is told that none opened.
	select {
	case k := <-n.closed:
		if k != alice {
			t.Error("closed reported for another key")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the server was not told that the admitted request opened no session")
	}

	// The ticket is not used up: a device reconnects with it.
	for i := 0; i < 2; i++ {
		tc := n.join(alice, ticket)
		if !n.vis.Known(alice) {
			t.Fatal("an admitted device has no visibility set")
		}
		_ = tc.conn.Close()
		select {
		case k := <-n.closed:
			if k != alice {
				t.Errorf("closed reported for another key")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("the end of the session was not reported")
		}
		if n.vis.Known(alice) || n.srv.Connected(alice) {
			t.Error("a closed session left its visibility behind")
		}
	}

	// No ticket in any log line, in either form.
	logs := n.logs.String()
	for _, secret := range []string{EncodeTicket(ticket), EncodeTicket(unknown), string(ticket)} {
		if strings.Contains(logs, secret) {
			t.Error("a ticket appears in the log")
		}
	}
}

// TestTicketServerUnavailable: without the server's answer nobody is
// let in, and that is not a refusal of the ticket.
func TestTicketServerUnavailable(t *testing.T) {
	n := newRelayNode(t, 100*time.Millisecond)
	alice := newKey(t)
	ticket := n.control.issue(t, alice)

	n.control.fail = errors.New("control stream down")
	resp, _, _ := n.request(http.MethodGet, upgradeHeaders(EncodeTicket(ticket)))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" {
		t.Errorf("server error: %s, Retry-After %q", resp.Status, resp.Header.Get("Retry-After"))
	}

	n.control.mu.Lock()
	n.control.fail, n.control.hang = nil, make(chan struct{})
	n.control.mu.Unlock()
	start := time.Now()
	resp, _, _ = n.request(http.MethodGet, upgradeHeaders(EncodeTicket(ticket)))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("no answer in time: %s", resp.Status)
	}
	if waited := time.Since(start); waited > 2*time.Second {
		t.Errorf("waited %s for a server that does not answer", waited)
	}
	if n.srv.Stats().Sessions != 0 || n.vis.Known(alice) {
		t.Error("a device was let in without the server's answer")
	}

	// Once the server answers again the same ticket works.
	n.control.mu.Lock()
	n.control.hang = nil
	n.control.mu.Unlock()
	n.join(alice, ticket)
}

// TestRemoteVisibility: a relay node forwards exactly between the keys
// the server named, follows the server's updates and stops for a device
// the server revokes.
func TestRemoteVisibility(t *testing.T) {
	n := newRelayNode(t, time.Second)
	alice, bob, carol := newKey(t), newKey(t), newKey(t)
	a := n.join(alice, n.control.issue(t, alice, bob))
	b := n.join(bob, n.control.issue(t, bob, alice))
	c := n.join(carol, n.control.issue(t, carol))

	a.send(Frame{Type: TypeSend, Key: bob, Payload: wgPayload(1)})
	if f, ok := recvData(b, 2*time.Second); !ok || f.Type != TypeRecv || f.Key != alice {
		t.Fatalf("bob got %+v %v", f, ok)
	}
	// Carol is on the relay but not in alice's set: PEER_GONE, nothing
	// delivered, exactly as if she were not there.
	a.send(Frame{Type: TypeSend, Key: carol, Payload: wgPayload(2)})
	if f, ok := recvData(a, 2*time.Second); !ok || f.Type != TypePeerGone || f.Key != carol {
		t.Fatalf("alice got %+v %v, want PEER_GONE", f, ok)
	}
	if f, ok := recvData(c, 150*time.Millisecond); ok {
		t.Fatalf("carol got %+v from a device that may not reach her", f)
	}
	// And carol, whose set is empty, reaches nobody.
	c.send(Frame{Type: TypeSend, Key: alice, Payload: wgPayload(3)})
	if f, ok := recvData(c, 2*time.Second); !ok || f.Type != TypePeerGone {
		t.Fatalf("carol got %+v %v, want PEER_GONE", f, ok)
	}

	// The server grants alice carol and takes bob away.
	if !n.handler.Update(alice, []Key{carol}) {
		t.Fatal("update for an admitted device was dropped")
	}
	a.send(Frame{Type: TypeSend, Key: carol, Payload: wgPayload(4)})
	if f, ok := recvData(c, 2*time.Second); !ok || f.Type != TypeRecv || f.Key != alice {
		t.Fatalf("carol got %+v %v after the grant", f, ok)
	}
	a.send(Frame{Type: TypeSend, Key: bob, Payload: wgPayload(5)})
	if f, ok := recvData(b, 150*time.Millisecond); ok {
		t.Fatalf("bob got %+v after the grant was removed", f)
	}

	// Revoked: the session ends, and an update right behind the
	// revocation, while the old session is still winding down, does not
	// bring the key back.
	n.handler.Revoke(alice)
	if n.handler.Update(alice, []Key{bob, carol}) || n.vis.Known(alice) {
		t.Error("an update after the revocation was applied")
	}
	if !a.closed(3 * time.Second) {
		t.Fatal("a revoked session stayed open")
	}
	if n.vis.Known(alice) {
		t.Error("a revoked device still has a visibility set")
	}
	waitFor(t, "alice's session gone", func() bool { return !n.srv.Connected(alice) })
	// The server revoked it and needs no word that it ended.
	select {
	case <-n.closed:
		t.Error("the end of a revoked session was reported to the server")
	case <-time.After(150 * time.Millisecond):
	}
	if n.handler.Update(newKey(t), []Key{bob}) {
		t.Error("an update for a device that was never admitted was applied")
	}
	// The others are untouched.
	if !n.srv.Connected(bob) || !n.srv.Connected(carol) || !n.vis.Known(bob) {
		t.Error("revoking alice touched another session")
	}
}

// TestTicketReconnectKeepsVisibility: a device that reconnects overlaps
// with its old session; when the old one ends, what the new one may
// reach stays.
func TestTicketReconnectKeepsVisibility(t *testing.T) {
	n := newRelayNode(t, time.Second)
	alice, bob := newKey(t), newKey(t)
	ticket := n.control.issue(t, alice, bob)
	b := n.join(bob, n.control.issue(t, bob, alice))
	first := n.join(alice, ticket)
	second := n.join(alice, ticket)
	if !first.closed(3 * time.Second) {
		t.Fatal("the replaced session stayed open")
	}
	// Give the old handler time to return and release its admission.
	time.Sleep(100 * time.Millisecond)
	select {
	case <-n.closed:
		t.Fatal("the device was reported closed while its new session is open")
	default:
	}
	second.send(Frame{Type: TypeSend, Key: bob, Payload: wgPayload(9)})
	if f, ok := recvData(b, 2*time.Second); !ok || f.Type != TypeRecv || f.Key != alice {
		t.Fatalf("bob got %+v %v from the reconnected device", f, ok)
	}
	_ = second.conn.Close()
	select {
	case <-n.closed:
	case <-time.After(3 * time.Second):
		t.Fatal("the end of the last session was not reported")
	}
	if n.vis.Known(alice) {
		t.Error("visibility outlived the last session")
	}
}

func TestRemoteVisibilityTable(t *testing.T) {
	v := NewRemoteVisibility()
	a, b, c := newKey(t), newKey(t), newKey(t)
	ctx := context.Background()
	see := func(src, dst Key) bool {
		ok, err := v.Visible(ctx, src, dst)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if see(a, b) || v.Known(a) {
		t.Error("an empty table lets someone through")
	}
	v.Set(a, []Key{b})
	// One direction only: b was not told it may reach a.
	if !see(a, b) || see(b, a) || see(a, c) || !v.Known(a) || v.Known(b) {
		t.Error("after Set(a, [b])")
	}
	v.Set(a, []Key{c})
	if see(a, b) || !see(a, c) {
		t.Error("Set did not replace the earlier set")
	}
	v.Set(b, nil)
	if !v.Known(b) || see(b, a) {
		t.Error("an empty set: known, and reaches nobody")
	}
	v.Drop(a)
	if see(a, c) || v.Known(a) || !v.Known(b) {
		t.Error("after Drop(a)")
	}
	v.Set(a, []Key{b})
	v.Clear()
	if see(a, b) || v.Known(a) || v.Known(b) {
		t.Error("after Clear")
	}
}

// TestRelaySetRate: the limit a relay node gets from the server applies
// to sessions that are already open.
func TestRelaySetRate(t *testing.T) {
	now := time.Now()
	srv := NewServer(visFunc(func(Key, Key) bool { return true }), ServerOptions{Now: func() time.Time { return now }})
	defer srv.Close()
	alice, bob := newKey(t), newKey(t)
	a := connect(t, srv, alice, true)
	b := connect(t, srv, bob, true)
	big := wgPayload(make([]byte, 600)...)
	a.send(Frame{Type: TypeSend, Key: bob, Payload: big})
	if _, ok := recvData(b, 2*time.Second); !ok {
		t.Fatal("no limit: frame not delivered")
	}
	srv.SetMaxBytesPerSecond(100)
	a.send(Frame{Type: TypeSend, Key: bob, Payload: big})
	if f, ok := recvData(b, 150*time.Millisecond); ok {
		t.Fatalf("a frame over the new limit was delivered: %d bytes", len(f.Payload))
	}
	srv.SetMaxBytesPerSecond(0)
	a.send(Frame{Type: TypeSend, Key: bob, Payload: big})
	if _, ok := recvData(b, 2*time.Second); !ok {
		t.Fatal("limit removed: frame not delivered")
	}
}

// TestTicketRevokedWhileAdmitting: the server says yes and, right
// behind it, revokes the device. The request that asked is still on its
// way back; it must not open a session with the answer it holds.
func TestTicketRevokedWhileAdmitting(t *testing.T) {
	n := newRelayNode(t, time.Second)
	alice, bob := newKey(t), newKey(t)
	ticket := n.control.issue(t, alice, bob)

	n.control.setThen(func(k Key) { n.handler.Revoke(k) })
	resp, _, _ := n.request(http.MethodGet, upgradeHeaders(EncodeTicket(ticket)))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("admission revoked before the session opened: %s", resp.Status)
	}
	if n.srv.Connected(alice) || n.vis.Known(alice) {
		t.Error("a revoked device got a session or a visibility set")
	}
	select {
	case <-n.closed:
		t.Error("a session that never opened was reported closed")
	case <-time.After(100 * time.Millisecond):
	}

	// A fresh yes from the server lets the device in again.
	n.control.setThen(nil)
	b := n.join(bob, n.control.issue(t, bob, alice))
	a := n.join(alice, ticket)
	a.send(Frame{Type: TypeSend, Key: bob, Payload: wgPayload(1)})
	if f, ok := recvData(b, 2*time.Second); !ok || f.Type != TypeRecv || f.Key != alice {
		t.Fatalf("after a fresh admission bob got %+v %v", f, ok)
	}
}

// TestTicketUpdateWhileAdmitting: the server says yes with one set and,
// right behind it, sends a smaller one. The session that then opens is
// held to the later set, not to the answer its request carried back.
func TestTicketUpdateWhileAdmitting(t *testing.T) {
	n := newRelayNode(t, time.Second)
	alice, bob, carol := newKey(t), newKey(t), newKey(t)
	b := n.join(bob, n.control.issue(t, bob, alice))
	c := n.join(carol, n.control.issue(t, carol, alice))

	// Also for a device that already has a session, whose reconnect
	// must not bring back what an update took away meanwhile.
	for round, ticket := range [][]byte{n.control.issue(t, alice, bob, carol), n.control.issue(t, alice, bob, carol)} {
		n.control.setThen(func(k Key) {
			if !n.handler.Update(k, []Key{carol}) {
				t.Error("the update behind the answer was dropped")
			}
		})
		a := n.join(alice, ticket)
		n.control.setThen(nil)
		a.send(Frame{Type: TypeSend, Key: bob, Payload: wgPayload(1)})
		if f, ok := recvData(a, 2*time.Second); !ok || f.Type != TypePeerGone || f.Key != bob {
			t.Fatalf("round %d: alice got %+v %v, want PEER_GONE for the key the update removed", round, f, ok)
		}
		if f, ok := recvData(b, 100*time.Millisecond); ok {
			t.Fatalf("round %d: bob got %+v through a set the server had replaced", round, f)
		}
		a.send(Frame{Type: TypeSend, Key: carol, Payload: wgPayload(2)})
		if f, ok := recvData(c, 2*time.Second); !ok || f.Type != TypeRecv || f.Key != alice {
			t.Fatalf("round %d: carol got %+v %v", round, f, ok)
		}
	}
}

// TestTicketGrantNobodyCameFor: an answer that arrives after its
// request gave up is given back, and leaves nothing behind.
func TestTicketGrantNobodyCameFor(t *testing.T) {
	n := newRelayNode(t, time.Second)
	alice, bob := newKey(t), newKey(t)
	g := n.handler.Grant(Admission{Key: alice, Visible: []Key{bob}})
	if g.Key() != alice || !n.vis.Known(alice) {
		t.Fatal("a grant records what its device may reach")
	}
	n.handler.Release(g)
	if n.vis.Known(alice) {
		t.Error("a released grant left its visibility set behind")
	}
	select {
	case k := <-n.closed:
		if k != alice {
			t.Error("closed reported for another key")
		}
	case <-time.After(time.Second):
		t.Error("the server was not told the device is not here")
	}
	// Giving it back twice, or after a revocation, changes nothing.
	n.handler.Release(g)
	g2 := n.handler.Grant(Admission{Key: alice, Visible: []Key{bob}})
	n.handler.Release(g)
	if !n.vis.Known(alice) {
		t.Error("a stale release took a newer grant's set away")
	}
	// Revoked while the grant is still held: an update that arrives
	// before the holder lets go finds nothing to apply to.
	n.handler.Revoke(alice)
	if n.handler.Update(alice, []Key{bob}) || n.vis.Known(alice) {
		t.Error("an update between the revocation and the release was applied")
	}
	n.handler.Release(g2)
	if n.vis.Known(alice) {
		t.Error("the late release brought the set back")
	}
	select {
	case <-n.closed:
		t.Error("a release after the revocation was reported")
	case <-time.After(100 * time.Millisecond):
	}
}

func TestServeIfRefuses(t *testing.T) {
	srv := NewServer(visFunc(func(Key, Key) bool { return true }), ServerOptions{})
	defer srv.Close()
	key := newKey(t)
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	if err := srv.ServeIf(context.Background(), server, key, func() bool { return false }); !errors.Is(err, ErrNotAdmitted) {
		t.Fatalf("ServeIf with a no: %v", err)
	}
	if srv.Connected(key) {
		t.Error("a refused session was registered")
	}
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Error("the refused connection was left open")
	}
}

// TestTicketRevokeAll: when the relay node stops vouching for what it
// last heard, every session ends, nothing is reported for them, and a
// device is back only with a new answer from the server.
func TestTicketRevokeAll(t *testing.T) {
	n := newRelayNode(t, time.Second)
	alice, bob := newKey(t), newKey(t)
	aliceTicket := n.control.issue(t, alice, bob)
	a := n.join(alice, aliceTicket)
	b := n.join(bob, n.control.issue(t, bob, alice))
	held := n.handler.Grant(Admission{Key: alice, Visible: []Key{bob}})

	n.handler.RevokeAll()
	if !a.closed(3*time.Second) || !b.closed(3*time.Second) {
		t.Fatal("a session outlived RevokeAll")
	}
	if n.vis.Known(alice) || n.vis.Known(bob) {
		t.Error("a visibility set outlived RevokeAll")
	}
	if n.handler.Update(alice, []Key{bob}) {
		t.Error("an update after RevokeAll was applied")
	}
	n.handler.Release(held)
	waitFor(t, "sessions gone", func() bool { return !n.srv.Connected(alice) && !n.srv.Connected(bob) })
	select {
	case <-n.closed:
		t.Error("the end of a session closed by RevokeAll was reported")
	case <-time.After(150 * time.Millisecond):
	}
	// The same ticket opens a session again once the server says yes.
	n.join(alice, aliceTicket)
	if !n.vis.Known(alice) {
		t.Error("a device admitted after RevokeAll has no visibility set")
	}
}

// TestTicketClosedNamesLastAdmission: the report that a device left
// names the last of the server's answers it covers, and a new stay
// starts counting again.
func TestTicketClosedNamesLastAdmission(t *testing.T) {
	srv := NewServer(NewRemoteVisibility(), ServerOptions{})
	defer srv.Close()
	type report struct {
		key  Key
		last uint64
	}
	reports := make(chan report, 4)
	h := NewTicketHandler(srv, NewRemoteVisibility(), nil, TicketHandlerOptions{Closed: func(k Key, last uint64) { reports <- report{k, last} }})
	alice := newKey(t)
	g7 := h.Grant(Admission{Key: alice, Seq: 7})
	g9 := h.Grant(Admission{Key: alice, Seq: 9})
	h.Release(g9)
	select {
	case r := <-reports:
		t.Fatalf("reported %+v while a session stands", r)
	default:
	}
	h.Release(g7)
	if r := <-reports; r.key != alice || r.last != 9 {
		t.Errorf("report %+v, want the highest answer of the stay", r)
	}
	h.Release(h.Grant(Admission{Key: alice, Seq: 12}))
	if r := <-reports; r.last != 12 {
		t.Errorf("report of the next stay: %+v", r)
	}
}
