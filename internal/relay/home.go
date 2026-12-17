package relay

import (
	"context"
	"errors"
	"sort"
	"time"
)

// Hysteresis of the home choice (spec 016): a device leaves its home
// only for a relay that is at least a fifth and 10 ms faster, so two
// relays that are close do not trade places.
const (
	homeGainDivisor = 5
	homeGainMin     = 10 * time.Millisecond
)

// ChooseHome returns the home relay for a device whose home is current
// and that measured latency for the relay nodes that answered. The
// server, the empty id, is the home only when no node answered; it is
// not measured against them, since taking relayed traffic off it is
// what the nodes are for.
func ChooseHome(current string, latency map[string]time.Duration) string {
	ids := make([]string, 0, len(latency))
	for id := range latency {
		ids = append(ids, id)
	}
	// Sorted, so equal latencies choose the same relay every time.
	sort.Strings(ids)
	best := ""
	for _, id := range ids {
		if best == "" || latency[id] < latency[best] {
			best = id
		}
	}
	now, measured := latency[current]
	if best == "" || current == "" || !measured || best == current {
		return best
	}
	if gain := now - latency[best]; gain >= homeGainMin && gain*homeGainDivisor >= now {
		return best
	}
	return current
}

// measureLocked starts the measuring loop when there is something to
// measure for: a relayed peer and a relay node. The loop ends by itself
// when either is gone.
func (c *Client) measureLocked() {
	if c.measuring || c.closed || len(c.proxies) == 0 || len(c.nodes) == 0 {
		return
	}
	c.measuring = true
	go c.measureLoop()
}

// measureLoop takes every node's latency when the first peer needs a
// relay, every MeasureInterval while any peer is relayed, and when it
// is asked to: relaying started again, or a node has connected that a
// sweep found still connecting.
func (c *Client) measureLoop() {
	for {
		c.measure()
		timer := time.NewTimer(c.opts.MeasureInterval)
		select {
		case <-c.stop:
			timer.Stop()
			return
		case <-c.remeasure:
			timer.Stop()
		case <-timer.C:
		}
		c.mu.Lock()
		if len(c.proxies) == 0 || len(c.nodes) == 0 || c.closed {
			c.measuring = false
			c.mu.Unlock()
			return
		}
		c.mu.Unlock()
	}
}

// measure takes the latency of every listed node and chooses the home
// from it. A node that does not answer has no latency and is no
// candidate.
func (c *Client) measure() {
	c.mu.Lock()
	nodes := make([]Node, 0, len(c.nodes))
	for _, n := range c.nodes {
		nodes = append(nodes, n)
	}
	began := c.failures
	c.mu.Unlock()
	// In the order of their ids, so a sweep is the same every time.
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-c.stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	found := make(map[string]time.Duration, len(nodes))
	for _, n := range nodes {
		mctx, done := context.WithTimeout(ctx, c.opts.ConnectTimeout)
		d, err := c.latencyOf(mctx, n)
		done()
		if err != nil {
			c.log.Debug("relay node did not answer the measurement", "relay", n.ID, "err", err)
			continue
		}
		found[n.ID] = d
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	for id := range found {
		// Not a home: a node that was unlisted while it was measured,
		// and one that took no connection since the sweep began, whose
		// latency is from before that.
		if _, listed := c.nodes[id]; !listed || c.failedAt[id] > began {
			delete(found, id)
		}
	}
	c.latency = found
	// Only one sweep runs at a time, and the next begins after this:
	// an unlisted node's mark has nothing left to invalidate.
	for id := range c.failedAt {
		if _, listed := c.nodes[id]; !listed {
			delete(c.failedAt, id)
		}
	}
	c.rehomeLocked()
	c.refreshLocked()
	c.mu.Unlock()
	c.notifyHome()
}

// latencyOf is the round trip of one PING to node n: on the session
// this device has there, or on a connection opened for it when it has
// none. A relay keeps one session per device, so a second connection to
// a node with a session, or one that is being opened, would end it.
func (c *Client) latencyOf(ctx context.Context, n Node) (time.Duration, error) {
	if c.opts.Measure != nil {
		return c.opts.Measure(ctx, n)
	}
	// The check and the mark are one step: a link started after it
	// waits for this probe to end before it dials.
	c.mu.Lock()
	l := c.links[n.ID]
	live := l != nil && l.running
	var probed chan struct{}
	if !live {
		probed = make(chan struct{})
		c.probing[n.ID] = probed
	}
	c.mu.Unlock()
	if live {
		return l.roundTrip(ctx)
	}
	defer func() {
		c.mu.Lock()
		if c.probing[n.ID] == probed {
			delete(c.probing, n.ID)
		}
		c.mu.Unlock()
		close(probed)
	}()
	conn, err := c.opts.DialNode(ctx, n)
	if err != nil {
		return 0, err
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	start := time.Now()
	if err := WriteFrame(conn, Frame{Type: TypePing}); err != nil {
		return 0, err
	}
	buf := make([]byte, HeaderLen+MaxPayload)
	for {
		f, err := ReadFrame(conn, buf)
		if err != nil {
			return 0, err
		}
		switch f.Type {
		case TypePong:
			// The only PING on this connection was the one above.
			return time.Since(start), nil
		case TypePing:
			if err := WriteFrame(conn, Frame{Type: TypePong, Key: f.Key}); err != nil {
				return 0, err
			}
		}
	}
}

// errNotConnected means a link's session is not up to be measured on.
var errNotConnected = errors.New("relay: not connected")

// roundTrip has the link's connection send one PING and returns how
// long its PONG took. A link that is still connecting is not measured:
// it asks for a sweep when it has connected.
func (l *link) roundTrip(ctx context.Context) (time.Duration, error) {
	if !l.connected.Load() {
		return 0, errNotConnected
	}
	measured := make(chan time.Duration, 1)
	select {
	case l.probe <- measured:
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	select {
	case d := <-measured:
		return d, nil
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}
