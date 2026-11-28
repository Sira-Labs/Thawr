package control

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/sira-labs/thawr/internal/lock"
	"github.com/sira-labs/thawr/internal/store"
)

// EndpointKind classifies a candidate address.
type EndpointKind int

// Endpoint kinds in probing priority order.
const (
	EndpointLocal EndpointKind = iota + 1
	EndpointReflexive
	EndpointStable
)

// String names the kind as the client and the admin API show it.
func (k EndpointKind) String() string {
	switch k {
	case EndpointLocal:
		return "local"
	case EndpointReflexive:
		return "reflexive"
	case EndpointStable:
		return "stable"
	default:
		return ""
	}
}

// Endpoint is one ip:port a peer may be reached at.
type Endpoint struct {
	Addr netip.AddrPort
	Kind EndpointKind
}

// NetPeer is one visible peer as delivered to a client.
type NetPeer struct {
	ID        string
	Name      string
	Kind      string
	Owner     string
	PublicKey string
	IPv4      netip.Addr
	// IPv6 is set when both this peer and the receiver handle IPv6
	// (spec 015); its /128 is then in AllowedIPs too.
	IPv6       netip.Addr
	Online     bool
	Endpoints  []Endpoint
	Symmetric  bool
	Keepalive  bool
	AllowedIPs []netip.Prefix
	// ViaHub marks a static (mobile) peer: the receiver adds no
	// WireGuard peer for it because the hub routes its address.
	ViaHub bool
	// Signatures are lock signatures over this peer's current record
	// (spec 012).
	Signatures []PeerSignature
	// ExitNode marks a peer the receiver may route its internet traffic
	// through (spec 013); the receiver adds 0.0.0.0/0 when it selects it,
	// and ::/0 as well when the peer has IPv6 (spec 015).
	ExitNode bool
	// Wanted marks a peer that is trying to reach the receiver, by
	// probing or on the relay (specs 004, 005).
	Wanted bool
	// WantSeq numbers the latest request behind Wanted; a new number is
	// a new request the receiver acts on once.
	WantSeq uint64
	// HomeRelay is the id of the relay node this peer keeps a session
	// on, where the receiver sends to reach it relayed (spec 016).
	// Empty means the server's own relay: nothing was reported, the
	// relay is not online, or either side cannot use relay nodes.
	HomeRelay string
}

// HubPeer is the server's own WireGuard interface as seen by a peer.
type HubPeer struct {
	PublicKey  string
	Endpoint   string
	AllowedIPs []netip.Prefix
	Signatures []PeerSignature
}

// FilterRule allows Src to reach the receiver on a port range.
type FilterRule struct {
	Src    netip.Addr
	Proto  string
	PortLo uint16
	PortHi uint16
}

// ForwardRule allows Src to reach Dst through the receiver on a
// port range; the receiver installs it on its forwarding path as a
// subnet router or exit node (spec 013).
type ForwardRule struct {
	Src    netip.Addr
	Dst    netip.Prefix
	Proto  string
	PortLo uint16
	PortHi uint16
}

// Route is one prefix reached through the peer Via (spec 013).
type Route struct {
	Prefix netip.Prefix
	Via    string
}

// Routing is what the policy grants one peer in routes (spec 013):
// the subnet prefixes it reaches and through whom, the exit nodes it
// may use, and the rules it enforces as a router.
type Routing struct {
	Routes    []Route
	ExitNodes []string
	Forward   []ForwardRule
}

// AdvertisedRoute is one prefix a peer advertises and its approval.
type AdvertisedRoute struct {
	Prefix   netip.Prefix
	Approved bool
}

// NetMap is one peer's complete view of the network.
type NetMap struct {
	Generation int64
	SelfID     string
	SelfName   string
	SelfKind   string
	// SelfSignatures are the lock signatures over the receiver's own
	// current record (spec 012).
	SelfSignatures []PeerSignature
	SelfIPv4       netip.Addr
	Overlay        netip.Prefix
	// SelfIPv6 and Overlay6 are set only for a receiver that handles
	// IPv6 (spec 015).
	SelfIPv6 netip.Addr
	Overlay6 netip.Prefix
	Peers    []NetPeer
	Hub      HubPeer
	Filter   []FilterRule
	// STUN lists the server's STUN listeners as host:port.
	STUN []string
	// Lock is the current signed lock record; nil while none was set.
	Lock *lock.Signed
	// Forward lists the rules the receiver installs as a router.
	Forward []ForwardRule
	// SelfAdvertised lists what the receiver advertises and whether an
	// admin approved it.
	SelfAdvertised []AdvertisedRoute
	// Relays lists the online relay nodes with the receiver's ticket
	// for each, sorted by name; empty for a receiver whose client did
	// not say it can use relay nodes (spec 016). The order carries no
	// preference: the device measures.
	Relays []RelayTicketGrant
}

// Visibility decides whether two peers may see each other's keys and
// which sources may reach a peer on which ports.
type Visibility interface {
	Visible(a, b store.Peer) bool
	// FilterFor lists the receiver-side rules for dst; nil means no
	// port is open (ICMP between visible peers stays implicit).
	FilterFor(dst store.Peer) []FilterRule
	// Routing lists the routes self may use and the forward rules it
	// enforces (spec 013).
	Routing(self store.Peer) Routing
}

// Snapshotter is implemented by a Visibility whose answers can change
// between calls (a policy that is recompiled). Build asks it once per
// map for a view bound to one compilation, so a map never mixes two.
type Snapshotter interface {
	Snapshot() Visibility
}

// OwnerVisibility is the rule of the early specs, kept for tests: peers
// with the same non-empty owner see each other and no port is open.
type OwnerVisibility struct{}

// Visible implements Visibility.
func (OwnerVisibility) Visible(a, b store.Peer) bool {
	return a.OwnerID != "" && a.OwnerID == b.OwnerID
}

// FilterFor implements Visibility.
func (OwnerVisibility) FilterFor(store.Peer) []FilterRule { return nil }

// Routing implements Visibility: the owner rule grants no routes.
func (OwnerVisibility) Routing(store.Peer) Routing { return Routing{} }

// HubConfig describes the server's WireGuard interface for netmaps.
type HubConfig struct {
	PublicKey string
	Endpoint  string
	Address   netip.Addr
	Overlay   netip.Prefix
	// Address6 and Overlay6 are the hub's IPv6 address and the IPv6
	// overlay prefix (spec 015).
	Address6 netip.Addr
	Overlay6 netip.Prefix
	// STUNAddrs are the public host:port of the STUN listeners.
	STUNAddrs []string
}

// Presence reports whether a peer is online.
type Presence interface {
	Online(peerID string) bool
}

// Wants tells whether peer from recently tried to reach peer to, as
// the sequence number of the latest request (0 for none); control.Hub
// implements it.
type Wants interface {
	WantSeq(to, from string) uint64
}

// NetMapBuilder computes per-peer netmaps from the store and the
// in-memory tables.
type NetMapBuilder struct {
	store      *store.Store
	visibility Visibility
	endpoints  *EndpointTable
	presence   Presence
	hub        HubConfig
	generation func() int64
	wants      Wants
	tickets    TicketSource
}

// TicketSource issues the tickets a device presents to the online
// relay nodes; control.Relays implements it.
type TicketSource interface {
	Tickets(ctx context.Context, peerID string) ([]RelayTicketGrant, error)
}

// NewNetMapBuilder builds the netmap builder. generation supplies the
// current sequence number.
func NewNetMapBuilder(st *store.Store, vis Visibility, ep *EndpointTable, pr Presence, hub HubConfig, generation func() int64) *NetMapBuilder {
	return &NetMapBuilder{store: st, visibility: vis, endpoints: ep, presence: pr, hub: hub, generation: generation}
}

// WithWants makes netmaps flag the peers that are trying to reach the
// receiver.
func (b *NetMapBuilder) WithWants(rw Wants) *NetMapBuilder {
	b.wants = rw
	return b
}

// WithRelayTickets makes netmaps list the online relay nodes, with a
// ticket for each, for receivers that can use them (spec 016).
func (b *NetMapBuilder) WithRelayTickets(ts TicketSource) *NetMapBuilder {
	b.tickets = ts
	return b
}

// Build returns the netmap for peerID or ErrNotFound when it no longer
// exists. The map contains public keys and addresses only.
func (b *NetMapBuilder) Build(ctx context.Context, peerID string) (NetMap, error) {
	self, err := b.store.Peers().GetByID(ctx, peerID)
	if errors.Is(err, store.ErrNotFound) {
		return NetMap{}, fmt.Errorf("peer %s: %w", peerID, ErrNotFound)
	}
	if err != nil {
		return NetMap{}, err
	}
	all, err := b.store.Peers().List(ctx)
	if err != nil {
		return NetMap{}, err
	}
	selfIP, err := netip.ParseAddr(self.IPv4)
	if err != nil {
		return NetMap{}, fmt.Errorf("control: peer %s address %q: %w", self.ID, self.IPv4, err)
	}
	owners, err := b.ownerNames(ctx)
	if err != nil {
		return NetMap{}, err
	}
	lockRec, err := LoadLockRecord(ctx, b.store)
	if err != nil {
		return NetMap{}, err
	}
	sigRows, err := b.store.Signatures().ListAll(ctx)
	if err != nil {
		return NetMap{}, err
	}
	sigs := IndexSignatures(sigRows)
	// One compilation answers every question of this build: the policy
	// service recompiles on each registry or route change, and a map
	// mixing two compilations can show a peer without the routes or the
	// exit-node flag the newer one grants.
	vis := b.visibility
	if s, ok := vis.(Snapshotter); ok {
		vis = s.Snapshot()
	}
	routing := vis.Routing(self)
	viaRoutes := map[string][]netip.Prefix{}
	for _, r := range routing.Routes {
		viaRoutes[r.Via] = append(viaRoutes[r.Via], r.Prefix)
	}
	exitNodes := make(map[string]bool, len(routing.ExitNodes))
	for _, id := range routing.ExitNodes {
		exitNodes[id] = true
	}
	advertised, err := b.store.Routes().ListPeer(ctx, self.ID)
	if err != nil {
		return NetMap{}, err
	}
	// IPv6 goes only to a receiver that asked for it (an older client
	// rejects IPv6 routes) and only for peers that asked too (an address
	// nobody configured would blackhole traffic).
	self6 := capableIPv6(self)
	nm := NetMap{
		Generation:     b.generation(),
		SelfID:         self.ID,
		SelfName:       self.Name,
		SelfKind:       self.Kind,
		SelfIPv4:       selfIP,
		SelfSignatures: sigs[self.ID+"\x00"+self.PublicKey],
		Overlay:        b.hub.Overlay,
		Hub: HubPeer{
			PublicKey:  b.hub.PublicKey,
			Endpoint:   b.hub.Endpoint,
			AllowedIPs: []netip.Prefix{netip.PrefixFrom(b.hub.Address, 32)},
			Signatures: sigs[lock.HubID+"\x00"+b.hub.PublicKey],
		},
		Lock:    lockRec,
		Peers:   []NetPeer{},
		Filter:  append([]FilterRule{}, vis.FilterFor(self)...),
		Forward: append([]ForwardRule{}, routing.Forward...),
		STUN:    append([]string{}, b.hub.STUNAddrs...),
	}
	if self6.IsValid() && b.hub.Overlay6.IsValid() {
		nm.SelfIPv6, nm.Overlay6 = self6, b.hub.Overlay6
		if b.hub.Address6.IsValid() {
			nm.Hub.AllowedIPs = append(nm.Hub.AllowedIPs, netip.PrefixFrom(b.hub.Address6, 128))
		}
	} else {
		self6 = netip.Addr{}
		nm.Filter = ipv4Filter(nm.Filter)
		nm.Forward = ipv4Forward(nm.Forward)
	}
	if b.tickets != nil && self.RelayCapable {
		// A ticket is a credential for this device alone, so it goes in
		// no netmap but its own.
		nm.Relays, err = b.tickets.Tickets(ctx, self.ID)
		if err != nil {
			return NetMap{}, fmt.Errorf("control: relay tickets for peer %s: %w", self.ID, err)
		}
	}
	usableRelays := make(map[string]bool, len(nm.Relays))
	for _, g := range nm.Relays {
		usableRelays[g.Relay.ID] = true
	}
	for _, a := range advertised {
		if p, err := netip.ParsePrefix(a.Prefix); err == nil {
			nm.SelfAdvertised = append(nm.SelfAdvertised, AdvertisedRoute{Prefix: p, Approved: a.Approved})
		}
	}
	for _, p := range all {
		if p.ID == self.ID {
			continue
		}
		ip, err := netip.ParseAddr(p.IPv4)
		if err != nil {
			continue
		}
		if !vis.Visible(self, p) {
			continue
		}
		var ip6 netip.Addr
		if self6.IsValid() {
			ip6 = capableIPv6(p)
		}
		online := false
		if b.presence != nil {
			online = b.presence.Online(p.ID)
		}
		// Static peers are reached through the hub: their address is
		// routed to the hub and they appear as via-hub entries so status
		// and the receiver-side filter know them.
		if p.Mode == store.ModeStatic {
			nm.Hub.AllowedIPs = append(nm.Hub.AllowedIPs, netip.PrefixFrom(ip, 32))
			if ip6.IsValid() {
				nm.Hub.AllowedIPs = append(nm.Hub.AllowedIPs, netip.PrefixFrom(ip6, 128))
			}
			nm.Peers = append(nm.Peers, NetPeer{ID: p.ID, Name: p.Name, Kind: p.Kind, Owner: owners[p.OwnerID],
				PublicKey: p.PublicKey, IPv4: ip, IPv6: ip6, Online: online, ViaHub: true, Signatures: sigs[p.ID+"\x00"+p.PublicKey]})
			continue
		}
		var (
			eps       []Endpoint
			symmetric bool
		)
		if b.endpoints != nil {
			eps, symmetric = b.endpoints.Get(p.ID)
		}
		allowed := []netip.Prefix{netip.PrefixFrom(ip, 32)}
		if ip6.IsValid() {
			allowed = append(allowed, netip.PrefixFrom(ip6, 128))
		}
		var wantSeq uint64
		if b.wants != nil {
			wantSeq = b.wants.WantSeq(peerID, p.ID)
		}
		// A home is only named to a receiver that holds a ticket for it:
		// both sides can use relay nodes and the relay is online now.
		var home string
		if b.endpoints != nil && p.RelayCapable {
			if h := b.endpoints.HomeRelay(p.ID); usableRelays[h] {
				home = h
			}
		}
		nm.Peers = append(nm.Peers, NetPeer{
			ID:         p.ID,
			Name:       p.Name,
			Kind:       p.Kind,
			Owner:      owners[p.OwnerID],
			PublicKey:  p.PublicKey,
			IPv4:       ip,
			IPv6:       ip6,
			Online:     online,
			Endpoints:  eps,
			Symmetric:  symmetric,
			AllowedIPs: append(allowed, viaRoutes[p.ID]...),
			Signatures: sigs[p.ID+"\x00"+p.PublicKey],
			ExitNode:   exitNodes[p.ID],
			Wanted:     wantSeq != 0,
			WantSeq:    wantSeq,
			HomeRelay:  home,
		})
	}
	return nm, nil
}

// capableIPv6 is p's IPv6 address when its client handles IPv6, else
// the zero Addr.
func capableIPv6(p store.Peer) netip.Addr {
	if !p.IPv6Capable || p.IPv6 == "" {
		return netip.Addr{}
	}
	a, err := netip.ParseAddr(p.IPv6)
	if err != nil || !a.Is6() {
		return netip.Addr{}
	}
	return a
}

// ipv4Filter keeps the IPv4 rules, for a receiver without IPv6.
func ipv4Filter(rules []FilterRule) []FilterRule {
	out := rules[:0:0]
	for _, r := range rules {
		if r.Src.Is4() {
			out = append(out, r)
		}
	}
	return out
}

// ipv4Forward keeps the IPv4 forward rules, for a receiver without IPv6.
func ipv4Forward(rules []ForwardRule) []ForwardRule {
	out := rules[:0:0]
	for _, r := range rules {
		if r.Src.Is4() && r.Dst.Addr().Is4() {
			out = append(out, r)
		}
	}
	return out
}

// ownerNames maps user ids to names so netmaps can show owners.
func (b *NetMapBuilder) ownerNames(ctx context.Context) (map[string]string, error) {
	users, err := b.store.Users().List(ctx)
	if err != nil {
		return nil, fmt.Errorf("control: list users: %w", err)
	}
	names := make(map[string]string, len(users))
	for _, u := range users {
		names[u.ID] = u.Name
	}
	return names, nil
}
