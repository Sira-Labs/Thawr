package relay_test

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sira-labs/thawr/internal/relay"
)

// ticketBook is the server's side of a relay node in these tests: it
// knows which ticket belongs to which device.
type ticketBook struct {
	mu      sync.Mutex
	handler *relay.TicketHandler
	tickets map[string]relay.Admission
}

func (b *ticketBook) Admit(_ context.Context, ticket []byte) (relay.Grant, error) {
	b.mu.Lock()
	adm, ok := b.tickets[string(ticket)]
	b.mu.Unlock()
	if !ok {
		return relay.Grant{}, relay.ErrTicketRefused
	}
	return b.handler.Grant(adm), nil
}

// nodeHost is a standalone relay node: a relay server behind the
// ticket handler, on its own TLS listener.
type nodeHost struct {
	id   string
	srv  *relay.Server
	ts   *httptest.Server
	book *ticketBook
	tls  *tls.Config
	// down makes every connection attempt of the clients in the test
	// fail, as a node that is switched off.
	down atomic.Bool
}

func startNode(t *testing.T, id string) *nodeHost {
	t.Helper()
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	vis := relay.NewRemoteVisibility()
	srv := relay.NewServer(vis, relay.ServerOptions{PingInterval: 200 * time.Millisecond, Logger: quiet})
	book := &ticketBook{tickets: map[string]relay.Admission{}}
	book.handler = relay.NewTicketHandler(srv, vis, book, relay.TicketHandlerOptions{Logger: quiet})
	mux := http.NewServeMux()
	mux.Handle("/relay", book.handler)
	ts := httptest.NewTLSServer(mux)
	t.Cleanup(func() { srv.Close(); ts.Close() })
	return &nodeHost{id: id, srv: srv, ts: ts, book: book, tls: ts.Client().Transport.(*http.Transport).TLSClientConfig.Clone()}
}

// node is the netmap entry a device with key gets for the host: its
// own ticket, good for reaching visible.
func (n *nodeHost) node(t *testing.T, key relay.Key, visible ...relay.Key) relay.Node {
	t.Helper()
	ticket := make([]byte, relay.TicketLen)
	if _, err := rand.Read(ticket); err != nil {
		t.Fatal(err)
	}
	n.book.mu.Lock()
	n.book.tickets[string(ticket)] = relay.Admission{Key: key, Visible: visible}
	n.book.mu.Unlock()
	return relay.Node{ID: n.id, URL: n.ts.URL, TLS: n.tls, Ticket: ticket}
}

// dialNodes is a DialNode that honours the hosts' down switches.
func dialNodes(hosts ...*nodeHost) func(context.Context, relay.Node) (net.Conn, error) {
	return func(ctx context.Context, n relay.Node) (net.Conn, error) {
		for _, h := range hosts {
			if h.id == n.ID && h.down.Load() {
				return nil, errors.New("connection refused")
			}
		}
		return relay.Dial(ctx, n.URL, n.TLS, relay.EncodeTicket(n.Ticket))
	}
}

// fixedLatency is a Measure that answers from a table; a node that is
// not in it does not answer.
type fixedLatency struct {
	mu  sync.Mutex
	lat map[string]time.Duration
}

func (f *fixedLatency) set(lat map[string]time.Duration) {
	f.mu.Lock()
	f.lat = lat
	f.mu.Unlock()
}

func (f *fixedLatency) measure(_ context.Context, n relay.Node) (time.Duration, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := f.lat[n.ID]
	if !ok {
		return 0, errors.New("no answer")
	}
	return d, nil
}

// homes records what a client reported as its home relay.
type homes struct {
	mu   sync.Mutex
	seen []string
}

func (h *homes) on(id string) {
	h.mu.Lock()
	h.seen = append(h.seen, id)
	h.mu.Unlock()
}

func (h *homes) all() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.seen...)
}

func (h *homes) last() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.seen) == 0 {
		return "none"
	}
	return h.seen[len(h.seen)-1]
}

// TestClientPerHomeConnections: with relay nodes a peer is sent to
// through its home relay, this device sits on its own, and the
// server's relay carries nothing. A peer whose home changes keeps its
// proxy address.
func TestClientPerHomeConnections(t *testing.T) {
	host := startHost(t, "sa", "sb")
	keyA, keyB := host.keys["sa"], host.keys["sb"]
	n1, n2 := startNode(t, "rl_one"), startNode(t, "rl_two")
	wgA, wgB := newFakeWG(t), newFakeWG(t)
	var homeA, homeB homes
	latA := &fixedLatency{lat: map[string]time.Duration{"rl_one": 5 * time.Millisecond, "rl_two": 80 * time.Millisecond}}
	latB := &fixedLatency{lat: map[string]time.Duration{"rl_one": 80 * time.Millisecond, "rl_two": 5 * time.Millisecond}}
	a := newClient(t, host, "sa", wgA.port, func(o *relay.ClientOptions) { o.Measure, o.OnHome = latA.measure, homeA.on })
	b := newClient(t, host, "sb", wgB.port, func(o *relay.ClientOptions) { o.Measure, o.OnHome = latB.measure, homeB.on })
	a.SetNodes([]relay.Node{n1.node(t, keyA, keyB), n2.node(t, keyA, keyB)})
	b.SetNodes([]relay.Node{n1.node(t, keyB, keyA), n2.node(t, keyB, keyA)})
	if a.Connected() || a.Home() != "" || len(homeA.all()) != 0 {
		t.Fatalf("before any peer needed a relay: connected=%v home=%q reported=%v", a.Connected(), a.Home(), homeA.all())
	}

	ctx := context.Background()
	// Each side knows the other's home from the netmap.
	proxyAB, err := a.EndpointVia(ctx, keyB, relay.Route{Home: "rl_two"})
	if err != nil {
		t.Fatal(err)
	}
	proxyBA, err := b.EndpointVia(ctx, keyA, relay.Route{Home: "rl_one"})
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "homes chosen and reported", func() bool { return homeA.last() == "rl_one" && homeB.last() == "rl_two" })
	if a.Home() != "rl_one" || b.Home() != "rl_two" {
		t.Errorf("homes: a=%q b=%q", a.Home(), b.Home())
	}
	// One session per device on each node it uses: a is on its home
	// and on b's, and so is b.
	waitFor(t, "sessions on both nodes", func() bool { return n1.srv.Stats().Sessions == 2 && n2.srv.Stats().Sessions == 2 })
	if via, ok := a.Via(keyB); !ok || via != "rl_two" {
		t.Errorf("a reaches b through %q (relayed=%v)", via, ok)
	}

	payload := []byte{1, 0, 0, 0, 9, 9, 9}
	from, ok := exchange(t, wgA, net.UDPAddrFromAddrPort(proxyAB), wgB, payload)
	if !ok || from.AddrPort() != proxyBA {
		t.Fatalf("b: ok=%v from %v (want from %s)", ok, from, proxyBA)
	}
	reply := []byte{4, 0, 0, 0, 1}
	from, ok = exchange(t, wgB, net.UDPAddrFromAddrPort(proxyBA), wgA, reply)
	if !ok || from.AddrPort() != proxyAB {
		t.Fatalf("a: ok=%v from %v (want from %s)", ok, from, proxyAB)
	}
	if n1.srv.Stats().Frames == 0 || n2.srv.Stats().Frames == 0 {
		t.Errorf("a frame took the wrong relay: one=%+v two=%+v", n1.srv.Stats(), n2.srv.Stats())
	}

	// b's home moves to rl_one: a sends there now, from the same proxy.
	before := n1.srv.Stats().Frames
	a.SetRoute(keyB, relay.Route{Home: "rl_one"})
	if again, _ := a.EndpointVia(ctx, keyB, relay.Route{Home: "rl_one"}); again != proxyAB {
		t.Errorf("proxy address changed with the peer's home: %s vs %s", again, proxyAB)
	}
	if via, _ := a.Via(keyB); via != "rl_one" {
		t.Errorf("after b's home moved a reaches it through %q", via)
	}
	if _, ok := exchange(t, wgA, net.UDPAddrFromAddrPort(proxyAB), wgB, payload); !ok || n1.srv.Stats().Frames == before {
		t.Errorf("after b's home moved: delivered=%v, frames on rl_one %d -> %d", ok, before, n1.srv.Stats().Frames)
	}
	// The home does not move while nothing changed, and is reported
	// once.
	if got := homeA.all(); len(got) != 1 {
		t.Errorf("a reported its home %v", got)
	}
	// The server was the first home, before anything was measured, and
	// saw no frame.
	if st := host.srv.Stats(); st.Frames != 0 {
		t.Errorf("the server's relay carried %d frames", st.Frames)
	}
	// A peer whose home is no relay this device has a ticket for is
	// reached through the server.
	var stranger relay.Key
	stranger[0] = 7
	if _, err := a.EndpointVia(ctx, stranger, relay.Route{Home: "rl_unknown"}); err != nil {
		t.Fatal(err)
	}
	if via, ok := a.Via(stranger); !ok || via != "" {
		t.Errorf("a peer with an unlisted home goes through %q", via)
	}
}

// TestClientMeasuresLatency: without an injected measurement the client
// pings every node, on its session there or on a connection of its
// own, and makes one that answered its home.
func TestClientMeasuresLatency(t *testing.T) {
	host := startHost(t, "sa")
	keyA := host.keys["sa"]
	n1, n2 := startNode(t, "rl_one"), startNode(t, "rl_two")
	n2.down.Store(true)
	var home homes
	a := newClient(t, host, "sa", newFakeWG(t).port, func(o *relay.ClientOptions) {
		o.OnHome, o.DialNode, o.MeasureInterval = home.on, dialNodes(n1, n2), 50*time.Millisecond
	})
	var peer relay.Key
	peer[0] = 3
	a.SetNodes([]relay.Node{n1.node(t, keyA, peer), n2.node(t, keyA, peer)})
	if _, err := a.EndpointVia(context.Background(), peer, relay.Route{Home: "rl_one"}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the node that answers is the home", func() bool { return home.last() == "rl_one" })
	// Measured again on the session it has there, which stays the one
	// session: a second connection would have replaced it.
	time.Sleep(200 * time.Millisecond)
	if st := n1.srv.Stats(); st.Sessions != 1 || a.Home() != "rl_one" || len(home.all()) != 1 {
		t.Errorf("after more measurements: sessions=%d home=%q reported=%v", st.Sessions, a.Home(), home.all())
	}
}

// TestClientFallsBackToServer: a peer whose home relay takes no
// connection is sent through the server's relay, returns to its home
// when that connects, and a device that loses its own home takes the
// next best and reports it.
func TestClientFallsBackToServer(t *testing.T) {
	host := startHost(t, "sa", "sb")
	keyA, keyB := host.keys["sa"], host.keys["sb"]
	n1, n2 := startNode(t, "rl_one"), startNode(t, "rl_two")
	n2.down.Store(true)
	wgA, wgB := newFakeWG(t), newFakeWG(t)
	var homeA homes
	latA := &fixedLatency{lat: map[string]time.Duration{"rl_one": 5 * time.Millisecond}}
	a := newClient(t, host, "sa", wgA.port, func(o *relay.ClientOptions) {
		o.Measure, o.OnHome, o.DialNode, o.ConnectTimeout = latA.measure, homeA.on, dialNodes(n1, n2), 500*time.Millisecond
	})
	// b knows no relay nodes: it is on the server's relay, as a device
	// that was asked to join there.
	b := newClient(t, host, "sb", wgB.port, nil)
	a.SetNodes([]relay.Node{n1.node(t, keyA, keyB), n2.node(t, keyA, keyB)})
	ctx := context.Background()
	proxyAB, err := a.EndpointVia(ctx, keyB, relay.Route{Home: "rl_two"})
	if err != nil {
		t.Fatal(err)
	}
	proxyBA, err := b.EndpointVia(ctx, keyA, relay.Route{Join: true})
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "a sends through the server", func() bool { via, ok := a.Via(keyB); return ok && via == "" && host.srv.Stats().Sessions == 2 })
	payload := []byte{1, 0, 0, 0, 9, 9, 9}
	if from, ok := exchange(t, wgA, net.UDPAddrFromAddrPort(proxyAB), wgB, payload); !ok || from.AddrPort() != proxyBA {
		t.Fatalf("through the server: ok=%v from %v", ok, from)
	}
	waitFor(t, "a's home", func() bool { return homeA.last() == "rl_one" })

	// The node comes back: asking for the peer again tries it, and the
	// peer moves there once it has connected, not before.
	n2.down.Store(false)
	if again, err := a.EndpointVia(ctx, keyB, relay.Route{Home: "rl_two"}); err != nil || again != proxyAB {
		t.Fatalf("asking again: %s %v", again, err)
	}
	waitFor(t, "a sends through the peer's home again", func() bool { via, _ := a.Via(keyB); return via == "rl_two" })

	// A ticket the node refuses is the same to the peer: the server.
	var other relay.Key
	other[0] = 9
	refused := n2.node(t, keyA, keyB)
	refused.ID, refused.Ticket = "rl_three", make([]byte, relay.TicketLen)
	a.SetNodes([]relay.Node{n1.node(t, keyA, keyB), n2.node(t, keyA, keyB), refused})
	if _, err := a.EndpointVia(ctx, other, relay.Route{Home: "rl_three"}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "a refused ticket falls back", func() bool { via, ok := a.Via(other); return ok && via == "" })

	// a's own home stops: it takes the server, the only one left that
	// answers, and says so.
	n1.down.Store(true)
	latA.set(map[string]time.Duration{})
	n1.srv.Close()
	waitFor(t, "a reports the server as its home", func() bool { return homeA.last() == "" && a.Home() == "" })

	// A node that is no longer listed takes its peers to the server at
	// once.
	a.SetNodes(nil)
	if via, ok := a.Via(keyB); !ok || via != "" {
		t.Errorf("after the nodes were unlisted b goes through %q", via)
	}
}

// TestHomeChoiceHysteresis: the home is the node with the lowest
// latency, the server only when none answers, and it moves only for a
// node that is a fifth and 10 ms faster.
func TestHomeChoiceHysteresis(t *testing.T) {
	ms := func(n int) time.Duration { return time.Duration(n) * time.Millisecond }
	for name, tc := range map[string]struct {
		current string
		latency map[string]time.Duration
		want    string
	}{
		"no node answers":                    {"", nil, ""},
		"home gone and nothing else":         {"rl_a", map[string]time.Duration{}, ""},
		"first choice is the fastest":        {"", map[string]time.Duration{"rl_a": ms(40), "rl_b": ms(12)}, "rl_b"},
		"a node beats the server":            {"", map[string]time.Duration{"rl_a": ms(900)}, "rl_a"},
		"equal latencies choose by id":       {"", map[string]time.Duration{"rl_b": ms(20), "rl_a": ms(20)}, "rl_a"},
		"slightly faster does not move":      {"rl_a", map[string]time.Duration{"rl_a": ms(50), "rl_b": ms(45)}, "rl_a"},
		"a fifth faster but under 10 ms":     {"rl_a", map[string]time.Duration{"rl_a": ms(20), "rl_b": ms(12)}, "rl_a"},
		"10 ms faster but under a fifth":     {"rl_a", map[string]time.Duration{"rl_a": ms(100), "rl_b": ms(88)}, "rl_a"},
		"a fifth and 10 ms faster moves":     {"rl_a", map[string]time.Duration{"rl_a": ms(100), "rl_b": ms(80)}, "rl_b"},
		"exactly at both thresholds moves":   {"rl_a", map[string]time.Duration{"rl_a": ms(50), "rl_b": ms(40)}, "rl_b"},
		"the home stopped answering":         {"rl_a", map[string]time.Duration{"rl_b": ms(300)}, "rl_b"},
		"the home is still the fastest":      {"rl_a", map[string]time.Duration{"rl_a": ms(10), "rl_b": ms(300)}, "rl_a"},
		"the fastest of three, past the bar": {"rl_c", map[string]time.Duration{"rl_a": ms(70), "rl_b": ms(30), "rl_c": ms(60)}, "rl_b"},
	} {
		if got := relay.ChooseHome(tc.current, tc.latency); got != tc.want {
			t.Errorf("%s: home %q, want %q", name, got, tc.want)
		}
	}

	// The same through a client that measures on a timer.
	host := startHost(t, "sa")
	keyA := host.keys["sa"]
	n1, n2 := startNode(t, "rl_one"), startNode(t, "rl_two")
	var home homes
	lat := &fixedLatency{lat: map[string]time.Duration{"rl_one": ms(50), "rl_two": ms(60)}}
	a := newClient(t, host, "sa", newFakeWG(t).port, func(o *relay.ClientOptions) {
		o.Measure, o.OnHome, o.MeasureInterval = lat.measure, home.on, 20*time.Millisecond
	})
	var peer relay.Key
	peer[0] = 3
	a.SetNodes([]relay.Node{n1.node(t, keyA, peer), n2.node(t, keyA, peer)})
	if _, err := a.EndpointVia(context.Background(), peer, relay.Route{}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "first home", func() bool { return home.last() == "rl_one" })
	lat.set(map[string]time.Duration{"rl_one": ms(50), "rl_two": ms(44)})
	time.Sleep(150 * time.Millisecond)
	if got := home.all(); len(got) != 1 || a.Home() != "rl_one" {
		t.Errorf("a slightly faster node moved the home: %v, now %q", got, a.Home())
	}
	lat.set(map[string]time.Duration{"rl_one": ms(50), "rl_two": ms(20)})
	waitFor(t, "home moves past the bar", func() bool { return home.last() == "rl_two" })
	if got := home.all(); len(got) != 2 {
		t.Errorf("home reports: %v", got)
	}
	// With no peer relayed any more the measuring stops, and so does
	// the session on the home.
	a.Release(peer)
	waitFor(t, "proxy released", func() bool { return a.Peers() == 0 })
}
