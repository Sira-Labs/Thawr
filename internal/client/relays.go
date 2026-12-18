package client

import (
	"time"

	"github.com/sira-labs/thawr/internal/relay"
)

// Standalone relay nodes on the device side (spec 016): the netmap's
// relays go to the relay client, which measures them and chooses the
// home relay; the daemon reports that home and routes each relayed
// peer through the peer's own home.

// setHomeRelay records the home relay the relay client chose and has
// the endpoint report sent with it.
func (d *Daemon) setHomeRelay(id string) {
	d.homeMu.Lock()
	changed := d.homeRelay != id
	d.homeRelay = id
	d.homeMu.Unlock()
	if !changed {
		return
	}
	d.log.Info("home relay", "relay", relayLabel(id))
	select {
	case d.reportWake <- struct{}{}:
	default:
	}
}

// home returns the home relay last reported by the relay client.
func (d *Daemon) home() string {
	d.homeMu.Lock()
	defer d.homeMu.Unlock()
	return d.homeRelay
}

// relayLabel is a relay id for a log line.
func relayLabel(id string) string {
	if id == "" {
		return "server"
	}
	return id
}

// refreshRelays takes the relay nodes and tickets of a keepalive
// netmap. The server renews a ticket at half its lifetime in whatever
// netmap it builds next, keepalives included, so on a quiet network
// they are the only ones that carry it. Under applyMu, so it falls
// between applies; the rest of the keepalive is not applied. The
// offered netmap takes them too: a reapply starts from it and must not
// bring back a ticket that has run out, also when no apply has
// succeeded yet and only the offered netmap exists.
func (d *Daemon) refreshRelays(relays []RelayNode) {
	d.applyMu.Lock()
	defer d.applyMu.Unlock()
	d.mu.Lock()
	if d.offered != nil {
		offered := *d.offered
		offered.Relays = relays
		d.offered = &offered
	}
	if d.netmap == nil {
		d.mu.Unlock()
		return
	}
	nm := *d.netmap
	nm.Relays = relays
	d.netmap = &nm
	d.mu.Unlock()
	d.relay.SetNodes(d.relayNodes(nm, d.opts.Now()))
	d.rerouteRelayed()
}

// rerouteRelayed gives every peer its route again after the node set
// changed: a peer sent through the server while its home was not
// listed goes back to that home.
func (d *Daemon) rerouteRelayed() {
	d.pmu.Lock()
	defer d.pmu.Unlock()
	for _, pp := range d.paths {
		d.relay.SetRoute(relay.Key(pp.key), pp.route)
	}
}

// relayNodes turns the netmap's relays into the relay client's nodes.
// A node whose fingerprint does not parse, whose URL is empty or whose
// ticket has expired is left out: the device could not use it.
func (d *Daemon) relayNodes(nm NetMap, now time.Time) []relay.Node {
	nodes := make([]relay.Node, 0, len(nm.Relays))
	for _, r := range nm.Relays {
		if r.ID == "" || r.URL == "" || len(r.Ticket) != relay.TicketLen || !r.TicketExpires.After(now) {
			d.log.Debug("relay node left out", "relay", r.Name, "id", r.ID)
			continue
		}
		cfg, err := PinnedTLSConfig(r.TLSFingerprint)
		if err != nil {
			d.log.Warn("relay node left out", "relay", r.Name, "id", r.ID, "err", err)
			continue
		}
		nodes = append(nodes, relay.Node{ID: r.ID, URL: r.URL, TLS: cfg, Ticket: append([]byte(nil), r.Ticket...)})
	}
	return nodes
}
