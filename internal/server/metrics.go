package server

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/sira-labs/thawr/internal/control"
	"github.com/sira-labs/thawr/internal/metrics"
	"github.com/sira-labs/thawr/internal/store"
)

// peerKinds are the label values of thawr_peers, always all present.
var peerKinds = []string{store.KindHuman, store.KindServer, store.KindAgent}

// relayServerLabel is the relay label of the server's built-in relay.
const relayServerLabel = "server"

// collectMetrics builds one scrape (spec 014). Every value is a count or
// a gauge; no peer name, user name, key, fingerprint or address appears.
func (s *Server) collectMetrics(ctx context.Context) ([]metrics.Family, error) {
	byKind, err := s.st.Peers().CountByKind(ctx)
	if err != nil {
		return nil, err
	}
	auditRows, err := s.st.Audit().Count(ctx)
	if err != nil {
		return nil, err
	}
	peers := make([]metrics.Sample, 0, len(peerKinds))
	for _, k := range peerKinds {
		peers = append(peers, metrics.Sample{Labels: []metrics.Label{{Name: "kind", Value: k}}, Value: float64(byKind[k])})
	}
	rs := s.relay.Stats()
	relayNodes, err := s.relays.List(ctx, control.LocalAdmin)
	if err != nil {
		return nil, err
	}
	// The relay families carry one sample for the server's own relay
	// and one per relay node that is online, told apart by the relay
	// label: "server" or the node's id, never its name or URL (spec
	// 016). An offline node has no sample; its last numbers would read
	// as current.
	relayLabel := func(id string, v float64) metrics.Sample {
		return metrics.Sample{Labels: []metrics.Label{{Name: "relay", Value: id}}, Value: v}
	}
	var (
		nodesOnline = 0
		sessions    = []metrics.Sample{relayLabel(relayServerLabel, float64(rs.Sessions))}
		frames      = []metrics.Sample{relayLabel(relayServerLabel, float64(rs.Frames))}
		bytesTotal  = []metrics.Sample{relayLabel(relayServerLabel, float64(rs.Bytes))}
		drops       = []metrics.Sample{relayLabel(relayServerLabel, float64(rs.Drops))}
	)
	for _, n := range relayNodes {
		if !n.Online {
			continue
		}
		nodesOnline++
		sessions = append(sessions, relayLabel(n.Relay.ID, float64(n.Stats.Sessions)))
		frames = append(frames, relayLabel(n.Relay.ID, float64(n.Stats.Frames)))
		bytesTotal = append(bytesTotal, relayLabel(n.Relay.ID, float64(n.Stats.Bytes)))
		drops = append(drops, relayLabel(n.Relay.ID, float64(n.Stats.Drops)))
	}
	nodeState := func(state string, n int) metrics.Sample {
		return metrics.Sample{Labels: []metrics.Label{{Name: "state", Value: state}}, Value: float64(n)}
	}
	one := func(v float64) []metrics.Sample { return []metrics.Sample{{Value: v}} }
	stun := func(result string, n uint64) metrics.Sample {
		return metrics.Sample{Labels: []metrics.Label{{Name: "result", Value: result}}, Value: float64(n)}
	}
	families := []metrics.Family{
		{Name: "thawr_build_info", Help: "Version of the running server; the value is always 1.", Type: metrics.Gauge,
			Samples: []metrics.Sample{{Labels: []metrics.Label{{Name: "version", Value: s.deps.Version}}, Value: 1}}},
		{Name: "thawr_uptime_seconds", Help: "Seconds since the server started.", Type: metrics.Gauge,
			Samples: one(s.deps.Now().Sub(s.startedAt).Seconds())},
		{Name: "thawr_peers", Help: "Registered peers by kind.", Type: metrics.Gauge, Samples: peers},
		{Name: "thawr_peers_online", Help: "Peers online now: agents holding a sync stream and static peers with a fresh hub handshake.", Type: metrics.Gauge,
			Samples: one(float64(s.hub.OnlineCount() + s.staticOnlineCount()))},
		{Name: "thawr_netmap_generation", Help: "Netmap generation; it grows with every change peers must learn about.", Type: metrics.Gauge,
			Samples: one(float64(s.hub.Generation()))},
		{Name: "thawr_relay_nodes", Help: "Standalone relay nodes registered with this server, by state.", Type: metrics.Gauge,
			Samples: []metrics.Sample{nodeState("online", nodesOnline), nodeState("offline", len(relayNodes)-nodesOnline)}},
		{Name: "thawr_relay_sessions", Help: "Relay sessions open now, per relay: the server's own or a relay node by id.", Type: metrics.Gauge, Samples: sessions},
		{Name: "thawr_relay_frames_total", Help: "Frames forwarded by a relay since it started.", Type: metrics.Counter, Samples: frames},
		{Name: "thawr_relay_bytes_total", Help: "Bytes forwarded by a relay since it started.", Type: metrics.Counter, Samples: bytesTotal},
		{Name: "thawr_relay_drops_total", Help: "Relay frames dropped (rate limit or unknown destination) since the relay started.", Type: metrics.Counter, Samples: drops},
		{Name: "thawr_relay_violations_total", Help: "Relay frames refused for breaking the protocol since start; relay nodes do not report theirs.", Type: metrics.Counter,
			Samples: []metrics.Sample{relayLabel(relayServerLabel, float64(rs.Violations))}},
		{Name: "thawr_stun_requests_total", Help: "STUN requests by outcome since start.", Type: metrics.Counter, Samples: []metrics.Sample{
			stun("ok", s.stunCounters.OK.Load()),
			stun("ratelimited", s.stunCounters.RateLimited.Load()),
			stun("malformed", s.stunCounters.Malformed.Load()),
		}},
		{Name: "thawr_login_failures_total", Help: "Failed admin UI logins since start.", Type: metrics.Counter, Samples: one(float64(s.users.LoginFailures()))},
		{Name: "thawr_audit_rows", Help: "Rows in the audit log.", Type: metrics.Gauge, Samples: one(float64(auditRows))},
	}
	if s.oidc != nil {
		r := s.oidc.Results()
		result := func(v string, n uint64) metrics.Sample {
			return metrics.Sample{Labels: []metrics.Label{{Name: "result", Value: v}}, Value: float64(n)}
		}
		families = append(families, metrics.Family{Name: "thawr_oidc_logins_total", Help: "Finished OIDC logins by result since start.",
			Type: metrics.Counter, Samples: []metrics.Sample{result("ok", r.OK), result("refused", r.Refused), result("error", r.Error)}})
	}
	return families, nil
}

// staticOnlineCount counts static peers whose hub handshake is fresh.
func (s *Server) staticOnlineCount() int {
	now := s.deps.Now()
	s.staticMu.Lock()
	defer s.staticMu.Unlock()
	n := 0
	for _, at := range s.staticSeen {
		if now.Sub(at) < staticOnline {
			n++
		}
	}
	return n
}

// listenMetrics opens the optional plain-HTTP metrics listener; it
// returns nil, nil, nil when metrics.listen is empty.
func (s *Server) listenMetrics(ctx context.Context, h http.Handler) (*http.Server, net.Listener, error) {
	addr := s.cfg.Metrics.Listen
	if addr == "" {
		return nil, nil, nil
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("server: listen metrics %s: %w", addr, err)
	}
	mux := http.NewServeMux()
	mux.Handle("/metrics", h)
	mux.Handle("/", http.NotFoundHandler())
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		// A scrape is a bodyless GET; ReadTimeout also bounds reading
		// any body a client sends, which ReadHeaderTimeout does not.
		ReadTimeout: 10 * time.Second,
		ErrorLog:    slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
	s.log.Info("metrics listener ready", "addr", ln.Addr().String())
	return srv, ln, nil
}
