package client

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	thawrv1 "github.com/sira-labs/thawr/internal/api/proto/thawr/v1"
	"github.com/sira-labs/thawr/internal/control"
	"github.com/sira-labs/thawr/internal/relay"
	"github.com/sira-labs/thawr/internal/wg"
)

// relayNodeHost is a standalone relay node registered with the test
// control plane: a relay server behind the ticket handler, which asks
// the control plane about every ticket.
type relayNodeHost struct {
	cp       *controlPlane
	id, name string
	srv      *relay.Server
	hello    control.RelayHello
	epoch    uint64
}

// attach reports the node online again, as a reconnected node does.
func (n *relayNodeHost) attach() {
	n.cp.t.Helper()
	epoch, err := n.cp.relays.Attach(context.Background(), n.id, n.hello)
	if err != nil {
		n.cp.t.Fatal(err)
	}
	n.epoch = epoch
}

// detach reports the node gone.
func (n *relayNodeHost) detach() {
	n.cp.t.Helper()
	if err := n.cp.relays.Detach(context.Background(), n.id, n.epoch); err != nil {
		n.cp.t.Fatal(err)
	}
}

// admitFunc adapts a function to relay.Admitter.
type admitFunc func(ctx context.Context, ticket []byte) (relay.Grant, error)

func (f admitFunc) Admit(ctx context.Context, ticket []byte) (relay.Grant, error) {
	return f(ctx, ticket)
}

// startRelayNode registers a relay node called name and reports it
// online. Every admitted device may reach every other device.
func (cp *controlPlane) startRelayNode(name string) *relayNodeHost {
	cp.t.Helper()
	if cp.relays == nil {
		cp.t.Fatal("the control plane was started without relays")
	}
	ctx := context.Background()
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	vis := relay.NewRemoteVisibility()
	srv := relay.NewServer(vis, relay.ServerOptions{PingInterval: 200 * time.Millisecond, Logger: quiet})
	n := &relayNodeHost{cp: cp, name: name, srv: srv}
	var handler *relay.TicketHandler
	handler = relay.NewTicketHandler(srv, vis, admitFunc(func(ctx context.Context, ticket []byte) (relay.Grant, error) {
		p, err := cp.relays.Admit(ctx, n.id, ticket)
		if err != nil {
			return relay.Grant{}, relay.ErrTicketRefused
		}
		self, err := wg.ParseKey(p.PublicKey)
		if err != nil {
			return relay.Grant{}, relay.ErrTicketRefused
		}
		peers, err := cp.st.Peers().List(ctx)
		if err != nil {
			return relay.Grant{}, err
		}
		var visible []relay.Key
		for _, o := range peers {
			if k, err := wg.ParseKey(o.PublicKey); err == nil && o.ID != p.ID {
				visible = append(visible, relay.Key(k))
			}
		}
		return handler.Grant(relay.Admission{Key: relay.Key(self), Visible: visible}), nil
	}), relay.TicketHandlerOptions{Logger: quiet})
	mux := http.NewServeMux()
	mux.Handle("/relay", handler)
	ts := httptest.NewTLSServer(mux)
	cp.t.Cleanup(func() { srv.Close(); ts.Close() })
	fp := Fingerprint(ts.Certificate().Raw)
	tok, err := cp.relays.CreateToken(ctx, cp.admin, name, 0)
	if err != nil {
		cp.t.Fatal(err)
	}
	reg, err := cp.relays.Register(ctx, control.RelayRegistration{Token: tok.Secret, Name: name, URL: ts.URL, Fingerprint: fp, Version: "0.1.0"})
	if err != nil {
		cp.t.Fatal(err)
	}
	n.id, n.hello = reg.Relay.ID, control.RelayHello{URL: ts.URL, Fingerprint: fp, Version: "0.1.0"}
	n.attach()
	return n
}

// TestDaemonUsesRelayNodes: a device says it can use relay nodes, gets
// them with its tickets, chooses one as its home and reports it, and
// sends a relayed peer through that peer's home: the server's relay
// first, the node once the peer reports it as its home (spec 016).
func TestDaemonUsesRelayNodes(t *testing.T) {
	cp := newControlPlane(t, func(o *cpOptions) { o.relays = true })
	node := cp.startRelayNode("riyadh-1")
	dirA, stA, stB, keyB := twoPeers(t, cp, []control.Endpoint{{Addr: candRefl, Kind: control.EndpointReflexive}}, true)
	ctx := context.Background()
	for _, id := range []string{stA.PeerID, stB.PeerID} {
		if p, err := cp.st.Peers().GetByID(ctx, id); err != nil || !p.RelayCapable {
			t.Fatalf("enrolment did not say the device can use relay nodes: %+v %v", p, err)
		}
	}
	keyA, err := LoadKey(dirA)
	if err != nil {
		t.Fatal(err)
	}
	d, _, stop := startDaemon(t, dirA, func(o *DaemonOptions) { o.STUN = fixedSTUN("203.0.113.5:4444", true) })
	defer stop()
	waitApplied(t, d, func(nm NetMap) bool {
		return len(nm.Peers) == 1 && len(nm.Relays) == 1 && nm.Relays[0].Name == "riyadh-1" && len(nm.Relays[0].Ticket) == relay.TicketLen
	})
	lc := NewLocalClient(d.opts.Socket)
	if res, err := lc.Ping(ctx, "b"); err != nil || res.State != "relay" {
		t.Fatalf("ping: %+v err=%v", res, err)
	}

	// The node answers the measurement and becomes the home; the server
	// learns it from the endpoint report.
	waitFor(t, "home relay reported", func() bool {
		st, err := lc.Status(ctx)
		return err == nil && st.HomeRelay == "riyadh-1" && cp.endpoints.HomeRelay(stA.PeerID) == node.id
	})
	// b has no home relay: it is reached through the server's relay.
	waitFor(t, "b through the server's relay", func() bool {
		st, err := lc.Status(ctx)
		return err == nil && len(st.Peers) == 1 && st.Peers[0].Path == "relay" && st.Peers[0].Relay == "" &&
			cp.relay.Stats().Sessions == 1
	})

	// b reports the node as its home: the next netmap moves b's route
	// there, and a's session on the node carries it.
	cp.endpoints.SetHomeRelay(stB.PeerID, node.id)
	cp.hub.Changed()
	waitApplied(t, d, func(nm NetMap) bool { return len(nm.Peers) == 1 && nm.Peers[0].HomeRelay == node.id })
	waitFor(t, "b through its home relay", func() bool {
		st, err := lc.Status(ctx)
		return err == nil && len(st.Peers) == 1 && st.Peers[0].Relay == "riyadh-1" && node.srv.Connected(relay.Key(keyA.PublicKey()))
	})
	if via, ok := d.relay.Via(relay.Key(keyB)); !ok || via != node.id {
		t.Errorf("b goes through %q", via)
	}
}

// TestDaemonRelaysThroughAKnownHome: a peer whose home relay the
// netmap names before it is relayed is sent there from the start.
func TestDaemonRelaysThroughAKnownHome(t *testing.T) {
	cp := newControlPlane(t, func(o *cpOptions) { o.relays = true })
	node := cp.startRelayNode("riyadh-1")
	dirA, _, stB, keyB := twoPeers(t, cp, []control.Endpoint{{Addr: candRefl, Kind: control.EndpointReflexive}}, true)
	cp.endpoints.SetHomeRelay(stB.PeerID, node.id)
	d, _, stop := startDaemon(t, dirA, func(o *DaemonOptions) { o.STUN = fixedSTUN("203.0.113.6:5555", true) })
	defer stop()
	waitApplied(t, d, func(nm NetMap) bool { return len(nm.Peers) == 1 && nm.Peers[0].HomeRelay == node.id })
	ctx := context.Background()
	lc := NewLocalClient(d.opts.Socket)
	if res, err := lc.Ping(ctx, "b"); err != nil || res.State != "relay" {
		t.Fatalf("ping: %+v err=%v", res, err)
	}
	if via, ok := d.relay.Via(relay.Key(keyB)); !ok || via != node.id {
		t.Fatalf("b starts on %q", via)
	}
	waitFor(t, "status names the node", func() bool {
		st, err := lc.Status(ctx)
		return err == nil && len(st.Peers) == 1 && st.Peers[0].Relay == "riyadh-1"
	})

	// The node goes offline and the netmap drops it: b goes through the
	// server. It comes back: b returns to it, without leaving the relay
	// path in between.
	node.detach()
	waitFor(t, "b through the server while its home is away", func() bool {
		via, ok := d.relay.Via(relay.Key(keyB))
		return ok && via == ""
	})
	node.attach()
	waitFor(t, "b back on its home", func() bool {
		via, ok := d.relay.Via(relay.Key(keyB))
		return ok && via == node.id
	})
}

// TestDaemonReturnsToAHomeThatWasAway: a node whose heartbeats stop
// drops out of the keepalives without a new netmap, and its peers go
// through the server; when it is back they return to it.
func TestDaemonReturnsToAHomeThatWasAway(t *testing.T) {
	var skew atomic.Int64
	clock := func() time.Time { return time.Now().Add(time.Duration(skew.Load())) }
	cp := newControlPlane(t, func(o *cpOptions) { o.relays, o.relaysNow = true, clock })
	node := cp.startRelayNode("riyadh-1")
	dirA, _, stB, keyB := twoPeers(t, cp, []control.Endpoint{{Addr: candRefl, Kind: control.EndpointReflexive}}, true)
	cp.endpoints.SetHomeRelay(stB.PeerID, node.id)
	d, _, stop := startDaemon(t, dirA, func(o *DaemonOptions) { o.STUN = fixedSTUN("203.0.113.8:7777", true) })
	defer stop()
	waitApplied(t, d, func(nm NetMap) bool { return len(nm.Peers) == 1 && nm.Peers[0].HomeRelay == node.id })
	if res, err := NewLocalClient(d.opts.Socket).Ping(context.Background(), "b"); err != nil || res.State != "relay" {
		t.Fatalf("ping: %+v err=%v", res, err)
	}
	waitFor(t, "b on its home", func() bool { via, ok := d.relay.Via(relay.Key(keyB)); return ok && via == node.id })

	// No heartbeat for longer than the online window: the keepalives
	// leave the node out.
	skew.Store(int64(control.RelayOnlineWindow + time.Second))
	waitFor(t, "b through the server", func() bool { via, ok := d.relay.Via(relay.Key(keyB)); return ok && via == "" })
	if err := cp.relays.Heartbeat(context.Background(), node.id, node.epoch, control.RelayStats{}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "b back on its home", func() bool { via, ok := d.relay.Via(relay.Key(keyB)); return ok && via == node.id })
}

// TestDaemonRenewsRelayTicketsFromKeepalives: the server renews a
// ticket at half its lifetime in whatever netmap it builds next; on a
// quiet network that is a keepalive, and the device takes the new
// ticket from it.
func TestDaemonRenewsRelayTicketsFromKeepalives(t *testing.T) {
	var skew atomic.Int64
	clock := func() time.Time { return time.Now().Add(time.Duration(skew.Load())) }
	cp := newControlPlane(t, func(o *cpOptions) { o.relays, o.relaysNow = true, clock })
	node := cp.startRelayNode("frankfurt-1")
	dirA, _, _, _ := twoPeers(t, cp, []control.Endpoint{{Addr: candRefl, Kind: control.EndpointReflexive}}, true)
	d, _, stop := startDaemon(t, dirA, func(o *DaemonOptions) { o.STUN = fixedSTUN("203.0.113.7:6666", true) })
	defer stop()
	waitApplied(t, d, func(nm NetMap) bool { return len(nm.Relays) == 1 })
	// Let the start settle: the first endpoint report bumps the
	// generation once.
	time.Sleep(500 * time.Millisecond)
	d.mu.Lock()
	first, gen := string(d.netmap.Relays[0].Ticket), d.netmap.Generation
	d.mu.Unlock()

	// Past half the ticket's lifetime, in steps the node's heartbeats
	// keep up with, so it never goes offline and nothing but the
	// ticket changes.
	for step := 20 * time.Second; time.Duration(skew.Load()) < control.DefaultTicketTTL/2+time.Minute; {
		skew.Add(int64(step))
		if err := cp.relays.Heartbeat(context.Background(), node.id, node.epoch, control.RelayStats{}); err != nil {
			t.Fatal(err)
		}
	}
	waitFor(t, "a renewed ticket", func() bool {
		d.mu.Lock()
		defer d.mu.Unlock()
		return d.netmap != nil && len(d.netmap.Relays) == 1 && string(d.netmap.Relays[0].Ticket) != first
	})
	d.mu.Lock()
	got := d.netmap.Generation
	d.mu.Unlock()
	if got != gen {
		t.Errorf("generation %d -> %d: the ticket came with a netmap, not a keepalive", gen, got)
	}

	// A reapply (a lock or pin change) starts from the offered netmap
	// and keeps the renewed ticket.
	if err := d.reapply(context.Background()); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	after := string(d.netmap.Relays[0].Ticket)
	d.mu.Unlock()
	if after == first {
		t.Error("a reapply brought back the ticket the keepalive replaced")
	}
}

// TestNetMapRelaysFromProto: the netmap's relay nodes and a peer's home
// relay survive the conversion.
func TestNetMapRelaysFromProto(t *testing.T) {
	ticket := make([]byte, relay.TicketLen)
	ticket[0] = 7
	m := &thawrv1.NetMap{
		Relays: []*thawrv1.RelayNode{{Id: "rl_one", Name: "riyadh-1", Url: "https://relay.example:443", TlsFingerprint: "sha256:" + strings.Repeat("ab", 32), Ticket: ticket, TicketExpires: 1_900_000_000}},
		Peers:  []*thawrv1.NetPeer{{Id: "p1", Name: "b", HomeRelay: "rl_one"}},
	}
	nm := NetMapFromProto(m, time.Now())
	if len(nm.Relays) != 1 || nm.Relays[0].ID != "rl_one" || nm.Relays[0].Name != "riyadh-1" || nm.Relays[0].URL != "https://relay.example:443" ||
		nm.Relays[0].Ticket[0] != 7 || !nm.Relays[0].TicketExpires.Equal(time.Unix(1_900_000_000, 0)) {
		t.Fatalf("relays: %+v", nm.Relays)
	}
	ticket[0] = 9
	if nm.Relays[0].Ticket[0] != 7 {
		t.Error("the ticket shares the message's memory")
	}
	if nm.Peers[0].HomeRelay != "rl_one" {
		t.Errorf("home relay %q", nm.Peers[0].HomeRelay)
	}
	if nm.relayName("rl_one") != "riyadh-1" || nm.relayName("rl_gone") != "rl_gone" || nm.relayName("") != "" {
		t.Error("relay names")
	}
}

// TestRelayNodesLeaveOutUnusable: a node without a usable fingerprint,
// URL or ticket is not handed to the relay client.
func TestRelayNodesLeaveOutUnusable(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	fp := "sha256:" + strings.Repeat("ab", 32)
	good := RelayNode{ID: "rl_good", Name: "good", URL: "https://relay.example:443", TLSFingerprint: fp, Ticket: make([]byte, relay.TicketLen), TicketExpires: now.Add(time.Hour)}
	badFP, noURL, shortTicket, expired := good, good, good, good
	badFP.ID, badFP.TLSFingerprint = "rl_fp", "sha256:zz"
	noURL.ID, noURL.URL = "rl_url", ""
	shortTicket.ID, shortTicket.Ticket = "rl_ticket", []byte{1, 2, 3}
	expired.ID, expired.TicketExpires = "rl_expired", now
	d := &Daemon{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	nodes := d.relayNodes(NetMap{Relays: []RelayNode{badFP, good, noURL, shortTicket, expired}}, now)
	if len(nodes) != 1 || nodes[0].ID != "rl_good" || nodes[0].URL != good.URL || nodes[0].TLS == nil {
		t.Fatalf("nodes: %+v", nodes)
	}
}

// TestRefreshRelaysBeforeFirstApply: a keepalive that arrives while no
// apply has succeeded still renews the offered netmap's tickets, which
// the next reapply starts from.
func TestRefreshRelaysBeforeFirstApply(t *testing.T) {
	old := RelayNode{ID: "rl_one", Ticket: []byte{1}}
	renewed := RelayNode{ID: "rl_one", Ticket: []byte{2}}
	d := &Daemon{offered: &NetMap{Generation: 3, Relays: []RelayNode{old}}}
	d.refreshRelays([]RelayNode{renewed})
	if d.netmap != nil {
		t.Fatal("refreshRelays applied a netmap")
	}
	if len(d.offered.Relays) != 1 || d.offered.Relays[0].Ticket[0] != 2 || d.offered.Generation != 3 {
		t.Errorf("offered netmap: %+v", d.offered)
	}
}
