package relay

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Node is a standalone relay node a device may use, as its netmap
// lists it (spec 016).
type Node struct {
	// ID is the relay id; the server's own relay has the empty id and
	// is never a Node.
	ID  string
	URL string
	// TLS pins the node's certificate.
	TLS *tls.Config
	// Ticket is this device's ticket for the node. It is presented in
	// place of the node secret, which no relay node ever sees.
	Ticket []byte
}

// Route says where a relayed peer is reached.
type Route struct {
	// Home is the peer's home relay: the relay it keeps a session on,
	// through which frames for it are sent. Empty is the server.
	Home string
	// Join keeps a session on the server's relay while the proxy is
	// open, whatever the homes are: the peer asked to be reached and
	// may be sending there because it could not reach this device's
	// home.
	Join bool
}

// ClientOptions configure a Client. Zero values select the spec
// defaults.
type ClientOptions struct {
	ServerURL  string
	TLS        *tls.Config
	NodeSecret string
	// WireGuardPort is the local WireGuard listen port RECV payloads are
	// delivered to.
	WireGuardPort int
	// IdleTimeout closes a connection after that long without use
	// (5 min); ReleaseDelay keeps a released proxy open briefly (10 s)
	// so in-flight packets still arrive.
	IdleTimeout  time.Duration
	ReleaseDelay time.Duration
	MinBackoff   time.Duration
	MaxBackoff   time.Duration
	PingInterval time.Duration
	MissedPings  int
	// ConnectTimeout is how long a relay node gets to take a connection
	// before its peers are sent through the server instead (5 s).
	ConnectTimeout time.Duration
	// MeasureInterval is how often the relay nodes' latency is taken
	// while a peer is relayed (10 min).
	MeasureInterval time.Duration
	Logger          *slog.Logger
	Now             func() time.Time
	// Dial overrides the connection to the server's relay (tests); the
	// default is Dial with ServerURL, TLS and NodeSecret.
	Dial func(ctx context.Context) (net.Conn, error)
	// DialNode overrides the connection to a relay node (tests); the
	// default is Dial with the node's URL, TLS and ticket.
	DialNode func(ctx context.Context, n Node) (net.Conn, error)
	// Measure overrides how a node's latency is taken (tests); the
	// default is the round trip of one PING.
	Measure func(ctx context.Context, n Node) (time.Duration, error)
	// OnHome is told this device's home relay whenever it changes, so
	// the server can be told; empty is the server. It is called without
	// locks held and must not block for long.
	OnHome func(id string)
}

func (o ClientOptions) withDefaults() ClientOptions {
	if o.IdleTimeout <= 0 {
		o.IdleTimeout = 5 * time.Minute
	}
	if o.ReleaseDelay <= 0 {
		o.ReleaseDelay = 10 * time.Second
	}
	if o.MinBackoff <= 0 {
		o.MinBackoff = time.Second
	}
	if o.MaxBackoff <= 0 {
		o.MaxBackoff = 60 * time.Second
	}
	if o.PingInterval <= 0 {
		o.PingInterval = 30 * time.Second
	}
	if o.MissedPings <= 0 {
		o.MissedPings = 3
	}
	if o.ConnectTimeout <= 0 {
		o.ConnectTimeout = 5 * time.Second
	}
	if o.MeasureInterval <= 0 {
		o.MeasureInterval = 10 * time.Minute
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Dial == nil {
		url, cfg, secret := o.ServerURL, o.TLS, o.NodeSecret
		o.Dial = func(ctx context.Context) (net.Conn, error) { return Dial(ctx, url, cfg, secret) }
	}
	if o.DialNode == nil {
		o.DialNode = func(ctx context.Context, n Node) (net.Conn, error) {
			return Dial(ctx, n.URL, n.TLS, EncodeTicket(n.Ticket))
		}
	}
	if o.OnHome == nil {
		o.OnHome = func(string) {}
	}
	return o
}

// Client relays for the peers that have no direct path. It keeps one
// loopback UDP proxy per relayed peer: WireGuard's endpoint for such a
// peer is the proxy address, datagrams it sends there become SEND
// frames, and RECV frames come back out of the proxy toward the
// WireGuard port.
//
// Frames travel over links, one connection per relay, each opened
// lazily. Without relay nodes there is one link, to the server, as in
// spec 005. With them (spec 016) a peer is sent to through its home
// relay, this device keeps a session on its own home, where others
// send to it, and frames are accepted on every link whoever they come
// from, so both directions keep working while homes change. A peer's
// proxy address never changes with its relay.
type Client struct {
	opts ClientOptions
	log  *slog.Logger

	mu        sync.Mutex
	proxies   map[Key]*proxy
	releasing map[Key]*time.Timer
	// links are the connections by relay id; the server's is "".
	links map[string]*link
	nodes map[string]Node
	// home is this device's home relay; latency is what the last
	// measurement found for the nodes that answered.
	home      string
	latency   map[string]time.Duration
	measuring bool
	closed    bool
	// reported is the home OnHome was last told; notifying is set while
	// a goroutine is telling it.
	reported  string
	notifying bool
	// failures counts the times a node took no connection, and
	// failedAt is the count at each node's last time: a latency taken
	// before that says nothing about the node now.
	failures uint64
	failedAt map[string]uint64
	// probing holds, per node, the end of a measurement on a
	// connection of its own: the node's link waits for it before it
	// dials, as the relay would end one session for the other.
	probing map[string]chan struct{}
	// stop ends the measuring loop; remeasure asks it for a sweep now.
	stop      chan struct{}
	remeasure chan struct{}
	// runs counts the connection loops, for Close.
	runs sync.WaitGroup
}

type proxy struct {
	key  Key
	conn *net.UDPConn
	addr netip.AddrPort
	// link is where frames for the peer go now; read without the lock
	// for every datagram.
	link atomic.Pointer[link]
	// Guarded by Client.mu. home is the relay the peer is to be reached
	// through and via the one it is reached through now: the server
	// while the home takes no connection; the peer moves to its home
	// once that has connected.
	home, via string
	join      bool
}

// link is the connection to one relay.
type link struct {
	id        string
	out       chan Frame
	connected atomic.Bool
	// probe hands a latency measurement to the connection's writer;
	// kick ends the wait before the next connection attempt.
	probe chan chan time.Duration
	kick  chan struct{}
	// Guarded by Client.mu. down is set while a relay node takes no
	// connection: nothing new is sent to it until it has connected.
	running   bool
	down      bool
	cancel    context.CancelFunc
	done      chan struct{}
	idleSince time.Time
}

// NewClient returns a client that connects on first use.
func NewClient(opts ClientOptions) *Client {
	opts = opts.withDefaults()
	return &Client{opts: opts, log: opts.Logger, proxies: map[Key]*proxy{}, releasing: map[Key]*time.Timer{},
		links: map[string]*link{}, nodes: map[string]Node{}, latency: map[string]time.Duration{}, failedAt: map[string]uint64{}, probing: map[string]chan struct{}{},
		stop: make(chan struct{}), remeasure: make(chan struct{}, 1)}
}

// ErrClientClosed is returned after Close.
var ErrClientClosed = errors.New("relay: client closed")

// Endpoint is EndpointVia for a peer whose home is the server.
func (c *Client) Endpoint(ctx context.Context, key Key) (netip.AddrPort, error) {
	return c.EndpointVia(ctx, key, Route{})
}

// EndpointVia returns the loopback address WireGuard should use for
// peer key, creating the proxy and the connections its route needs.
// A peer whose home relay takes no connection is sent through the
// server and moves to its home once that has connected; calling this
// again for it makes the next attempt at the home now.
func (c *Client) EndpointVia(ctx context.Context, key Key, r Route) (netip.AddrPort, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return netip.AddrPort{}, ErrClientClosed
	}
	if t, ok := c.releasing[key]; ok {
		t.Stop()
		delete(c.releasing, key)
	}
	p, ok := c.proxies[key]
	if !ok {
		var lc net.ListenConfig
		pc, err := lc.ListenPacket(ctx, "udp4", "127.0.0.1:0")
		if err != nil {
			c.mu.Unlock()
			return netip.AddrPort{}, fmt.Errorf("relay: proxy socket: %w", err)
		}
		uc, isUDP := pc.(*net.UDPConn)
		if !isUDP {
			_ = pc.Close()
			c.mu.Unlock()
			return netip.AddrPort{}, errors.New("relay: proxy socket is not UDP")
		}
		p = &proxy{key: key, conn: uc, addr: uc.LocalAddr().(*net.UDPAddr).AddrPort()}
		c.proxies[key] = p
		// Routed before the reader starts: its first datagram needs a
		// link.
		c.routeLocked(p, r)
		go c.readProxy(p)
		if len(c.proxies) == 1 {
			// Relaying starts, or starts again: what was measured
			// while nothing was relayed is old.
			c.sweepSoon()
		}
	} else {
		c.routeLocked(p, r)
	}
	if home := c.links[p.home]; p.via != p.home && home != nil {
		home.wake()
	}
	c.refreshLocked()
	c.measureLocked()
	addr := p.addr
	c.mu.Unlock()
	return addr, nil
}

// sweepSoon asks the measuring loop for a sweep now.
func (c *Client) sweepSoon() {
	select {
	case c.remeasure <- struct{}{}:
	default:
	}
}

// wake ends the link's wait before its next connection attempt.
func (l *link) wake() {
	select {
	case l.kick <- struct{}{}:
	default:
	}
}

// SetRoute updates where an already relayed peer is reached, when the
// netmap says its home changed; it does nothing for a peer without a
// proxy.
func (c *Client) SetRoute(key Key, r Route) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p, ok := c.proxies[key]; ok && !c.closed {
		c.routeLocked(p, r)
		c.refreshLocked()
	}
}

// routeLocked points p at its home. A home this device has no ticket
// for is the server. A peer is sent through its home from the first
// frame, which waits there while the connection is set up, unless the
// home is known to take none: then, and for as long as that lasts, the
// peer is sent through the server.
func (c *Client) routeLocked(p *proxy, r Route) {
	home := r.Home
	if _, known := c.nodes[home]; !known {
		home = ""
	}
	moved := p.link.Load() == nil || home != p.home
	p.home, p.join = home, r.Join
	// The home's link runs even while the peer is on the server: when
	// it connects, the peer moves to it.
	l := c.ensureLocked(home)
	switch {
	case l.down:
		if p.via != "" || p.link.Load() == nil {
			c.sendViaLocked(p, "")
		}
	case !moved:
	case p.link.Load() == nil || l.connected.Load():
		c.sendViaLocked(p, home)
	default:
		// The peer keeps the route it has, which works, until its new
		// home has connected: nodeConnected moves it then.
	}
	if r.Join {
		c.ensureLocked("")
	}
	if len(c.proxies) > 0 {
		c.ensureLocked(c.home)
	}
}

// sendViaLocked makes id the link p's frames go to.
func (c *Client) sendViaLocked(p *proxy, id string) {
	p.via = id
	p.link.Store(c.ensureLocked(id))
}

// ensureLocked returns the link to relay id, started.
func (c *Client) ensureLocked(id string) *link {
	l, ok := c.links[id]
	if !ok {
		l = &link{id: id, out: make(chan Frame, 256), probe: make(chan chan time.Duration), kick: make(chan struct{}, 1)}
		c.links[id] = l
	}
	if !l.running {
		l.running = true
		l.idleSince = time.Time{}
		ctx, cancel := context.WithCancel(context.Background())
		l.cancel, l.done = cancel, make(chan struct{})
		c.runs.Add(1)
		go c.run(ctx, l, cancel, l.done)
	}
	return l
}

// usedLocked reports whether anything needs the link: a peer sent
// through it or meant to be, this device's own home while any peer is
// relayed (others send to it there), and the server for a peer that
// asked to be reached.
func (c *Client) usedLocked(l *link) bool {
	if l.id == c.home && len(c.proxies) > 0 {
		return true
	}
	for _, p := range c.proxies {
		if p.via == l.id || p.home == l.id || (l.id == "" && p.join) {
			return true
		}
	}
	return false
}

// refreshLocked notes, after routes or the home changed, since when
// each link has been without use.
func (c *Client) refreshLocked() {
	for _, l := range c.links {
		switch {
		case c.usedLocked(l):
			l.idleSince = time.Time{}
		case l.idleSince.IsZero():
			l.idleSince = c.opts.Now()
		}
	}
}

// SetNodes replaces the relay nodes this device may use, with their
// current tickets. Peers whose home is no longer listed are reached
// through the server, and so is this device if its home went.
func (c *Client) SetNodes(nodes []Node) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	listed := make(map[string]Node, len(nodes))
	for _, n := range nodes {
		if n.ID != "" {
			listed[n.ID] = n
		}
	}
	// A link to a node that is not listed any more is given up, its
	// loop told to end. It leaves the table now, so a node that is
	// listed again starts with a link of its own, which the old loop
	// cannot touch.
	for id, l := range c.links {
		if _, ok := listed[id]; id != "" && !ok {
			l.running = false
			if l.cancel != nil {
				l.cancel()
			}
			delete(c.links, id)
		}
	}
	for id := range c.latency {
		if _, ok := listed[id]; !ok {
			delete(c.latency, id)
		}
	}
	// An unlisted node counts as failed: a sweep that measured it
	// before does not make it a home when it is listed again. measure
	// forgets the entry once no sweep can hold such a sample.
	for id := range c.nodes {
		if _, ok := listed[id]; !ok {
			c.failures++
			c.failedAt[id] = c.failures
		}
	}
	c.nodes = listed
	for _, p := range c.proxies {
		_, homeListed := listed[p.home]
		_, viaListed := listed[p.via]
		switch {
		case p.home != "" && !homeListed:
			p.home = ""
			c.sendViaLocked(p, "")
		case p.via != "" && !viaListed:
			// A peer whose listed home is still connecting, sent
			// meanwhile through a node that went: the server until
			// the home has connected.
			c.sendViaLocked(p, "")
		}
	}
	c.rehomeLocked()
	c.refreshLocked()
	c.measureLocked()
	c.mu.Unlock()
	c.notifyHome()
}

// rehomeLocked chooses the home again from the last measurement. The
// caller tells OnHome with notifyHome once it has let go of the lock.
func (c *Client) rehomeLocked() {
	home := ChooseHome(c.home, c.latency)
	if home == c.home {
		return
	}
	c.log.Info("home relay", "relay", relayName(home), "was", relayName(c.home))
	c.home = home
	if len(c.proxies) > 0 {
		c.ensureLocked(home)
	}
}

// notifyHome tells OnHome the home when it is not the one it was told
// last. The calls are made one at a time, without the lock, and in the
// order the home changed: whoever finds a call in progress leaves the
// newer home to it. So the last thing OnHome heard is the home, also
// when it changed again while OnHome ran or from within it.
func (c *Client) notifyHome() {
	c.mu.Lock()
	if c.notifying {
		c.mu.Unlock()
		return
	}
	c.notifying = true
	for c.home != c.reported && !c.closed {
		home := c.home
		c.reported = home
		c.mu.Unlock()
		c.opts.OnHome(home)
		c.mu.Lock()
	}
	c.notifying = false
	c.mu.Unlock()
}

// relayName is a relay id for a log line.
func relayName(id string) string {
	if id == "" {
		return "server"
	}
	return id
}

// Home returns this device's home relay; empty is the server.
func (c *Client) Home() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.home
}

// Via returns the relay peer key is sent through now, empty for the
// server, and whether the peer is relayed at all.
func (c *Client) Via(key Key) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.proxies[key]
	if !ok {
		return "", false
	}
	return p.via, true
}

// Release closes the proxy for key after ReleaseDelay unless Endpoint
// asks for it again first.
func (c *Client) Release(key Key) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.proxies[key]; !ok || c.releasing[key] != nil {
		return
	}
	c.releasing[key] = time.AfterFunc(c.opts.ReleaseDelay, func() { c.dropProxy(key) })
}

func (c *Client) dropProxy(key Key) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.releasing, key)
	if p, ok := c.proxies[key]; ok {
		_ = p.conn.Close()
		delete(c.proxies, key)
	}
	c.refreshLocked()
}

// Connected reports whether a relay connection is up.
func (c *Client) Connected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, l := range c.links {
		if l.connected.Load() {
			return true
		}
	}
	return false
}

// Peers counts the relayed peers (open proxies).
func (c *Client) Peers() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.proxies)
}

// Close drops every proxy and every connection.
func (c *Client) Close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	close(c.stop)
	for k, t := range c.releasing {
		t.Stop()
		delete(c.releasing, k)
	}
	for k, p := range c.proxies {
		_ = p.conn.Close()
		delete(c.proxies, k)
	}
	for _, l := range c.links {
		if l.cancel != nil {
			l.cancel()
		}
	}
	c.mu.Unlock()
	// Every loop, also those of links given up earlier.
	c.runs.Wait()
}

// readProxy turns datagrams WireGuard sends to the proxy into frames.
func (c *Client) readProxy(p *proxy) {
	buf := make([]byte, MaxPayload+1)
	for {
		n, _, err := p.conn.ReadFromUDP(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// Windows reports an ICMP unreachable for an earlier send as
			// a read error; the socket itself is fine.
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if n > MaxPayload || !IsWireGuard(buf[:n]) {
			continue
		}
		// Frames wait in the link's bounded queue while its connection
		// is still being set up and leave once it is up: the first one
		// is usually the handshake that opened the relay path, and
		// dropping it cost a 5 s WireGuard retry. A full queue drops, as
		// UDP does.
		p.link.Load().enqueue(Frame{Type: TypeSend, Key: p.key, Payload: append([]byte(nil), buf[:n]...)})
	}
}

// dial opens the link's connection. A relay node gets ConnectTimeout:
// past it its peers are better off on the server.
func (c *Client) dial(ctx context.Context, l *link) (net.Conn, error) {
	if l.id == "" {
		return c.opts.Dial(ctx)
	}
	c.mu.Lock()
	n, ok := c.nodes[l.id]
	probe := c.probing[l.id]
	c.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("relay: %s is not listed any more", l.id)
	}
	// ConnectTimeout covers the wait for a probe too: past it the
	// peers are better off on the server, however the time was spent.
	ctx, cancel := context.WithTimeout(ctx, c.opts.ConnectTimeout)
	defer cancel()
	// No new probe starts once the link runs, so one wait is enough.
	if probe != nil {
		select {
		case <-probe:
		case <-ctx.Done():
			return nil, fmt.Errorf("relay: %s: waiting for a measurement: %w", l.id, ctx.Err())
		}
	}
	return c.opts.DialNode(ctx, n)
}

// run keeps the link's connection alive until the client closes, the
// link idles out or it is given up. It owns cancel and done: by the
// time it returns after idling out, ensureLocked may already have
// started the next run with its own pair.
func (c *Client) run(ctx context.Context, l *link, cancel context.CancelFunc, done chan struct{}) {
	ended := false
	defer func() {
		if !ended {
			c.mu.Lock()
			if l.done == done {
				l.running = false
			}
			c.mu.Unlock()
		}
		cancel()
		close(done)
		c.runs.Done()
	}()
	name := relayName(l.id)
	attempt := 0
	for {
		if ended = c.stopIfIdle(l); ended {
			c.log.Info("relay connection closed: no relayed peers", "relay", name)
			return
		}
		conn, err := c.dial(ctx, l)
		if err == nil && ctx.Err() != nil {
			// Given up while the connection was being made.
			_ = conn.Close()
			return
		}
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			attempt++
			delay := backoff(attempt, c.opts.MinBackoff, c.opts.MaxBackoff)
			c.log.Warn("relay connect failed", "relay", name, "err", err, "retry_in", delay)
			if l.id != "" {
				ended = c.nodeFailed(l)
				// Not from this loop, which Close waits for: OnHome
				// may call Close.
				go c.notifyHome()
				if ended {
					return
				}
			}
			if !l.wait(ctx, delay) {
				return
			}
			continue
		}
		attempt = 0
		c.log.Info("relay connected", "relay", name)
		// Connected before nodeConnected looks: the sweep it asks for
		// measures the link, and a route that finds it not connected
		// yet leaves its peer to nodeConnected.
		l.connected.Store(true)
		c.nodeConnected(l)
		err = c.serve(ctx, l, conn)
		c.log.Info("relay disconnected", "relay", name, "reason", closeReason(err))
		if !l.wait(ctx, backoff(1, c.opts.MinBackoff, c.opts.MaxBackoff)) {
			return
		}
	}
}

// wait sleeps for d before the next connection attempt, less when the
// link is woken, and reports false when ctx ended.
func (l *link) wait(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-l.kick:
	case <-timer.C:
	}
	return ctx.Err() == nil
}

// nodeFailed sends the peers of a relay node that takes no connection
// through the server, and gives this device another home if the node
// was it. It reports that the run should end because nothing needs the
// link any more, having marked it as not running under the same lock.
func (c *Client) nodeFailed(l *link) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.links[l.id] != l {
		// Given up: the id may name another link by now.
		return true
	}
	l.down = true
	// Also the peers whose home it is and which still go through
	// another node while it is tried: that node may not reach them
	// any more. They keep l as their home, and return when it connects.
	for _, p := range c.proxies {
		if p.via == l.id || (p.home == l.id && p.via != "") {
			c.sendViaLocked(p, "")
			c.log.Info("relay node unreachable; peer sent through the server", "relay", l.id, "peer", fingerprint(p.key))
		}
	}
	c.failures++
	c.failedAt[l.id] = c.failures
	delete(c.latency, l.id)
	c.rehomeLocked()
	c.refreshLocked()
	if c.usedLocked(l) {
		return false
	}
	l.running = false
	return true
}

// nodeConnected moves the peers whose home is l, and that were sent
// elsewhere while it took no connection or was still connecting, to
// it, and has a node measured: a sweep that ran while it was still
// connecting has no latency for it.
func (c *Client) nodeConnected(l *link) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.links[l.id] != l {
		return
	}
	l.down = false
	for _, p := range c.proxies {
		if p.home == l.id && p.via != l.id {
			c.sendViaLocked(p, l.id)
		}
	}
	c.refreshLocked()
	if l.id != "" {
		c.sweepSoon()
	}
}

// idleLocked reports whether the link has been without use for
// IdleTimeout.
func (c *Client) idleLocked(l *link) bool {
	return !c.usedLocked(l) && !l.idleSince.IsZero() && c.opts.Now().Sub(l.idleSince) >= c.opts.IdleTimeout
}

func (c *Client) idle(l *link) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.idleLocked(l)
}

// stopIfIdle decides that run ends and marks the link as not running
// in one step under the lock. Decided apart, an Endpoint call between
// the two saw a run that was about to exit, started none, and its proxy
// stayed without a connection.
func (c *Client) stopIfIdle(l *link) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.idleLocked(l) {
		return false
	}
	l.running = false
	return true
}

// pings pairs the PONGs of one connection with the measurements whose
// PINGs they answer. A measurement's PING carries a number of its own in
// Key, which the PONG echoes; a heartbeat's carries zero. A relay that
// drops a PONG on a full queue therefore only fails that measurement:
// it shifts no later pairing, and a heartbeat's PONG ends none.
type pings struct {
	mu      sync.Mutex
	last    uint64
	waiting map[Key]pingWaiter
}

type pingWaiter struct {
	start time.Time
	done  chan time.Duration
}

// pingWaitLimit is how long a measurement's PING is waited for at most;
// past it its PONG is taken as lost. The measurement itself gave up
// long before, after ConnectTimeout.
const pingWaitLimit = time.Minute

// measurement returns the PING of a new measurement, whose round trip
// done is told once its PONG has come.
func (p *pings) measurement(done chan time.Duration) Frame {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if p.waiting == nil {
		p.waiting = make(map[Key]pingWaiter)
	}
	for k, w := range p.waiting {
		if now.Sub(w.start) > pingWaitLimit {
			delete(p.waiting, k)
		}
	}
	p.last++
	var k Key
	binary.BigEndian.PutUint64(k[len(k)-8:], p.last)
	p.waiting[k] = pingWaiter{start: now, done: done}
	return Frame{Type: TypePing, Key: k}
}

// gotPong answers the measurement whose PING carried k, if one waits.
func (p *pings) gotPong(k Key) {
	p.mu.Lock()
	defer p.mu.Unlock()
	w, ok := p.waiting[k]
	if !ok {
		return
	}
	delete(p.waiting, k)
	select {
	case w.done <- time.Since(w.start):
	default:
	}
}

// serve runs one connection: writer, pinger, idle check and the reader
// in this goroutine.
func (c *Client) serve(ctx context.Context, l *link, conn net.Conn) error {
	defer l.connected.Store(false)
	done := make(chan struct{})
	var once sync.Once
	stop := func() { once.Do(func() { close(done); _ = conn.Close() }) }
	defer stop()
	// A reader or writer blocked on the connection does not see ctx:
	// closing it ends both when the link is given up or the client
	// closes.
	defer context.AfterFunc(ctx, stop)()
	var (
		missed atomic.Int32
		seen   pings
	)
	go func() {
		for {
			var f Frame
			select {
			case <-done:
				return
			case <-ctx.Done():
				stop()
				return
			case f = <-l.out:
			case measured := <-l.probe:
				f = seen.measurement(measured)
			}
			if err := WriteFrame(conn, f); err != nil {
				stop()
				return
			}
		}
	}()
	go func() {
		ping := time.NewTicker(c.opts.PingInterval)
		defer ping.Stop()
		idle := time.NewTicker(c.opts.IdleTimeout / 4)
		defer idle.Stop()
		for {
			select {
			case <-done:
				return
			case <-ping.C:
				if int(missed.Add(1)) > c.opts.MissedPings {
					c.log.Warn("relay stopped answering pings", "relay", relayName(l.id))
					stop()
					return
				}
				l.enqueue(Frame{Type: TypePing})
			case <-idle.C:
				if c.idle(l) {
					stop()
					return
				}
			}
		}
	}()
	buf := make([]byte, HeaderLen+MaxPayload)
	for {
		f, err := ReadFrame(conn, buf)
		if err != nil {
			return err
		}
		switch f.Type {
		case TypeRecv:
			c.deliver(f)
		case TypePing:
			l.enqueue(Frame{Type: TypePong, Key: f.Key})
		case TypePong:
			missed.Store(0)
			seen.gotPong(f.Key)
		case TypePeerGone:
			c.log.Debug("relay: peer gone", "peer", fingerprint(f.Key))
		}
	}
}

func (l *link) enqueue(f Frame) {
	select {
	case l.out <- f:
	default:
	}
}

// deliver writes a RECV payload to the WireGuard port from the proxy of
// its source peer, so WireGuard sees the proxy as the peer's endpoint.
// It does not ask which link the frame came on: a peer may send through
// any relay this device has a session on.
func (c *Client) deliver(f Frame) {
	c.mu.Lock()
	p, ok := c.proxies[f.Key]
	c.mu.Unlock()
	if !ok {
		return
	}
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: c.opts.WireGuardPort}
	_, _ = p.conn.WriteToUDP(f.Payload, dst)
}

// backoff is exponential from min with ±20 % jitter, capped at max.
func backoff(attempt int, minDelay, maxDelay time.Duration) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	d := math.Min(float64(minDelay)*math.Pow(2, float64(attempt-1)), float64(maxDelay))
	var b [1]byte
	_, _ = rand.Read(b[:])
	d *= 1 + (float64(b[0])/255-0.5)*0.4
	return time.Duration(math.Max(float64(minDelay), math.Min(d, float64(maxDelay))))
}
