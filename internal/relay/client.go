package relay

import (
	"context"
	"crypto/rand"
	"crypto/tls"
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
	// stop ends the measuring loop.
	stop chan struct{}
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
	// while the home does not take a connection. failed is the home
	// that did not; the peer returns to it once it connects.
	home, via, failed string
	join              bool
}

// link is the connection to one relay.
type link struct {
	id        string
	out       chan Frame
	connected atomic.Bool
	// pong is told about the next PONG, for a latency measurement.
	pong atomic.Pointer[chan struct{}]
	// Guarded by Client.mu.
	running   bool
	cancel    context.CancelFunc
	done      chan struct{}
	idleSince time.Time
}

// NewClient returns a client that connects on first use.
func NewClient(opts ClientOptions) *Client {
	opts = opts.withDefaults()
	return &Client{opts: opts, log: opts.Logger, proxies: map[Key]*proxy{}, releasing: map[Key]*time.Timer{},
		links: map[string]*link{}, nodes: map[string]Node{}, latency: map[string]time.Duration{}, stop: make(chan struct{})}
}

// ErrClientClosed is returned after Close.
var ErrClientClosed = errors.New("relay: client closed")

// Endpoint is EndpointVia for a peer whose home is the server.
func (c *Client) Endpoint(ctx context.Context, key Key) (netip.AddrPort, error) {
	return c.EndpointVia(ctx, key, Route{})
}

// EndpointVia returns the loopback address WireGuard should use for
// peer key, creating the proxy and the connections its route needs.
// Calling it again for a peer that fell back to the server tries the
// peer's home relay once more.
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
		c.routeLocked(p, r, true)
		go c.readProxy(p)
	} else {
		c.routeLocked(p, r, true)
	}
	c.refreshLocked()
	c.measureLocked()
	addr := p.addr
	c.mu.Unlock()
	return addr, nil
}

// SetRoute updates where an already relayed peer is reached, when the
// netmap says its home changed; it does nothing for a peer without a
// proxy.
func (c *Client) SetRoute(key Key, r Route) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p, ok := c.proxies[key]; ok && !c.closed {
		c.routeLocked(p, r, false)
		c.refreshLocked()
	}
}

// routeLocked points p at its home. A home this device has no ticket
// for is the server. retry gives a home that failed before another
// chance; without it the peer stays on the server until that home
// connects.
func (c *Client) routeLocked(p *proxy, r Route, retry bool) {
	home := r.Home
	if _, known := c.nodes[home]; !known {
		home = ""
	}
	changed := p.link.Load() == nil || home != p.home
	p.home, p.join = home, r.Join
	if changed || (retry && p.via != home) {
		p.failed = ""
		c.sendViaLocked(p, home)
	}
	// The home's link runs even while the peer is on the server: when
	// it connects, the peer moves back.
	c.ensureLocked(home)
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
		l = &link{id: id, out: make(chan Frame, 256)}
		c.links[id] = l
	}
	if !l.running {
		l.running = true
		l.idleSince = time.Time{}
		ctx, cancel := context.WithCancel(context.Background())
		l.cancel, l.done = cancel, make(chan struct{})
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
	c.nodes = listed
	for id, l := range c.links {
		if _, ok := listed[id]; id != "" && !ok {
			delete(c.latency, id)
			if l.running {
				// Not running from now on, so that a node listed again
				// gets a new run and does not wait for this one to end.
				l.running = false
				l.cancel()
			}
		}
	}
	for _, p := range c.proxies {
		if _, ok := listed[p.home]; p.home != "" && !ok {
			p.home, p.failed = "", ""
			c.sendViaLocked(p, "")
		}
	}
	home, moved := c.rehomeLocked()
	c.refreshLocked()
	c.measureLocked()
	c.mu.Unlock()
	if moved {
		c.opts.OnHome(home)
	}
}

// rehomeLocked chooses the home again from the last measurement and
// reports whether it moved.
func (c *Client) rehomeLocked() (string, bool) {
	home := ChooseHome(c.home, c.latency)
	if home == c.home {
		return home, false
	}
	c.log.Info("home relay", "relay", relayName(home), "was", relayName(c.home))
	c.home = home
	if len(c.proxies) > 0 {
		c.ensureLocked(home)
	}
	return home, true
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
	var waits []chan struct{}
	for _, l := range c.links {
		if l.cancel != nil {
			l.cancel()
			waits = append(waits, l.done)
		}
	}
	c.mu.Unlock()
	for _, done := range waits {
		<-done
	}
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
	c.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("relay: %s is not listed any more", l.id)
	}
	ctx, cancel := context.WithTimeout(ctx, c.opts.ConnectTimeout)
	defer cancel()
	return c.opts.DialNode(ctx, n)
}

// run keeps the link's connection alive until the client closes or the
// link idles out. It owns cancel and done: by the time it returns after
// idling out, ensureLocked may already have started the next run with
// its own pair.
func (c *Client) run(ctx context.Context, l *link, cancel context.CancelFunc, done chan struct{}) {
	idledOut := false
	defer func() {
		if !idledOut {
			c.mu.Lock()
			if l.done == done {
				l.running = false
			}
			c.mu.Unlock()
		}
		cancel()
		close(done)
	}()
	name := relayName(l.id)
	attempt := 0
	for {
		if idledOut = c.stopIfIdle(l); idledOut {
			c.log.Info("relay connection closed: no relayed peers", "relay", name)
			return
		}
		conn, err := c.dial(ctx, l)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			attempt++
			delay := backoff(attempt, c.opts.MinBackoff, c.opts.MaxBackoff)
			c.log.Warn("relay connect failed", "relay", name, "err", err, "retry_in", delay)
			if l.id != "" {
				if idledOut = c.nodeFailed(l); idledOut {
					return
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
			continue
		}
		attempt = 0
		c.log.Info("relay connected", "relay", name)
		c.nodeConnected(l)
		err = c.serve(ctx, l, conn)
		c.log.Info("relay disconnected", "relay", name, "reason", closeReason(err))
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff(1, c.opts.MinBackoff, c.opts.MaxBackoff)):
		}
	}
}

// nodeFailed sends the peers of a relay node that takes no connection
// through the server, and gives this device another home if the node
// was it. It reports that the run should end because nothing needs the
// link any more, having marked it as not running under the same lock.
func (c *Client) nodeFailed(l *link) bool {
	c.mu.Lock()
	for _, p := range c.proxies {
		if p.via == l.id {
			p.failed = l.id
			c.sendViaLocked(p, "")
			c.log.Info("relay node unreachable; peer sent through the server", "relay", l.id, "peer", fingerprint(p.key))
		}
	}
	delete(c.latency, l.id)
	home, moved := c.rehomeLocked()
	c.refreshLocked()
	stop := !c.usedLocked(l)
	if stop {
		l.running = false
	}
	c.mu.Unlock()
	if moved {
		c.opts.OnHome(home)
	}
	return stop
}

// nodeConnected moves the peers whose home is l, and that were sent
// through the server while it took no connection, back to it.
func (c *Client) nodeConnected(l *link) {
	if l.id == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, p := range c.proxies {
		if p.home == l.id && p.via != l.id {
			p.failed = ""
			c.sendViaLocked(p, l.id)
		}
	}
	c.refreshLocked()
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

// serve runs one connection: writer, pinger, idle check and the reader
// in this goroutine.
func (c *Client) serve(ctx context.Context, l *link, conn net.Conn) error {
	l.connected.Store(true)
	defer l.connected.Store(false)
	done := make(chan struct{})
	var once sync.Once
	stop := func() { once.Do(func() { close(done); _ = conn.Close() }) }
	defer stop()
	var missed atomic.Int32
	go func() {
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				stop()
				return
			case f := <-l.out:
				if err := WriteFrame(conn, f); err != nil {
					stop()
					return
				}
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
			l.enqueue(Frame{Type: TypePong})
		case TypePong:
			missed.Store(0)
			if waiter := l.pong.Swap(nil); waiter != nil {
				close(*waiter)
			}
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
