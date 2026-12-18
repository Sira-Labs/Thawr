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
