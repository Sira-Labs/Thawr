package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	thawrv1 "github.com/sira-labs/thawr/internal/api/proto/thawr/v1"
	"github.com/sira-labs/thawr/internal/control"
	"github.com/sira-labs/thawr/internal/lock"
)

// Enroller is the control-plane operation behind the Enroll RPC.
type Enroller interface {
	Enroll(ctx context.Context, req control.EnrollRequest) (control.EnrollResult, error)
}

// NetMapSource builds per-peer netmaps.
type NetMapSource interface {
	Build(ctx context.Context, peerID string) (control.NetMap, error)
}

// SyncHub is what the streaming RPCs need from control.Hub.
type SyncHub interface {
	Subscribe(peerID string) (<-chan struct{}, func())
	Connected(peerID string)
	Disconnected(peerID string)
	Changed()
	Options() control.HubOptions
	// Want records that peer from is trying to reach peer to, which
	// asks to to reach back (specs 004, 005).
	Want(to, from string)
}

// PeerOps are the per-peer operations behind the authenticated RPCs.
type PeerOps interface {
	RotateKey(ctx context.Context, peerID, newPublicKey string, signed *control.SignedRotation) (int64, error)
	Leave(ctx context.Context, peerID string) error
	Touch(ctx context.Context, peerID string) error
	SetClientVersion(ctx context.Context, peerID, version string) error
	SetIPv6Capable(ctx context.Context, peerID string, capable bool) (bool, error)
	SetRelayCapable(ctx context.Context, peerID string, capable bool) (bool, error)
}

// HubInfo describes the server's own WireGuard endpoint as advertised
// to peers.
type HubInfo struct {
	PublicKey string
	Endpoint  string
	Overlay   netip.Prefix
	// Overlay6 is the IPv6 overlay prefix (spec 015).
	Overlay6 netip.Prefix
	// DNS is the hub resolver phones are told to use; invalid when the
	// server runs without one.
	DNS netip.Addr
	// DNSNoUpstream is set when the hub resolver found nowhere to send
	// names outside the zone: a phone using it resolves only .thawr
	// names while its tunnel is up.
	DNSNoUpstream bool
}

// GRPCDeps are the collaborators of the Control service. Enroller and
// Hub info are required; the rest may be nil for enroll-only tests, in
// which case the other RPCs answer Unimplemented.
type GRPCDeps struct {
	Enroller  Enroller
	Hub       HubInfo
	Version   string
	Logger    *slog.Logger
	NodeAuth  NodeAuth
	NetMaps   NetMapSource
	Sync      SyncHub
	Peers     PeerOps
	Endpoints *control.EndpointTable
	Paths     *control.PathTable
	// Lock enables the network-lock RPCs; nil answers Unimplemented.
	Lock LockOps
	// Routes enables AdvertiseRoutes; nil answers Unimplemented.
	Routes RoutesOps
	// Relay registers the RelayControl service for standalone relay
	// nodes (spec 016); nil leaves it out.
	Relay *RelayDeps
}

// NewGRPC builds the gRPC server with the Control service registered.
// It is served through Combine on the HTTPS listener.
func NewGRPC(deps GRPCDeps) (*grpc.Server, error) {
	if deps.Enroller == nil {
		return nil, fmt.Errorf("api: Enroller required")
	}
	if deps.Logger == nil {
		deps.Logger = slog.Default()
	}
	var opts []grpc.ServerOption
	if deps.NodeAuth != nil {
		opts = append(opts, grpc.ChainUnaryInterceptor(unaryAuth(deps.NodeAuth)), grpc.ChainStreamInterceptor(streamAuth(deps.NodeAuth)))
	}
	srv := grpc.NewServer(opts...)
	thawrv1.RegisterControlServer(srv, &controlServer{deps: deps})
	if deps.Relay != nil {
		rd := *deps.Relay
		if rd.Relays == nil || rd.NetMaps == nil || rd.Sync == nil || rd.Peers == nil {
			return nil, fmt.Errorf("api: the relay service needs Relays, NetMaps and Sync")
		}
		if rd.Logger == nil {
			rd.Logger = deps.Logger
		}
		thawrv1.RegisterRelayControlServer(srv, &relayControlServer{deps: rd})
	}
	return srv, nil
}

type controlServer struct {
	thawrv1.UnimplementedControlServer
	deps GRPCDeps
}

func (s *controlServer) Enroll(ctx context.Context, req *thawrv1.EnrollRequest) (*thawrv1.EnrollResponse, error) {
	res, err := s.deps.Enroller.Enroll(ctx, control.EnrollRequest{
		Token:         req.GetToken(),
		PublicKey:     req.GetPublicKey(),
		Hostname:      req.GetHostname(),
		OS:            req.GetOs(),
		Arch:          req.GetArch(),
		ClientVersion: req.GetClientVersion(),
		Name:          req.GetName(),
		RemoteIP:      remoteIP(ctx),
		IPv6:          req.GetIpv6(),
		RelayNodes:    req.GetRelayNodes(),
	})
	if err != nil {
		return nil, s.toStatus(err)
	}
	resp := &thawrv1.EnrollResponse{
		PeerId:           res.Peer.ID,
		Name:             res.Peer.Name,
		Ipv4:             res.Peer.IPv4,
		OverlayCidr:      s.deps.Hub.Overlay.String(),
		NodeSecret:       res.NodeSecret,
		HubPublicKey:     s.deps.Hub.PublicKey,
		HubEndpoint:      s.deps.Hub.Endpoint,
		ServerVersion:    s.deps.Version,
		NetmapGeneration: res.Generation,
	}
	// Only a client that asked for IPv6 gets it; an older one would not
	// know what to do with the address.
	if req.GetIpv6() && res.Peer.IPv6 != "" && s.deps.Hub.Overlay6.IsValid() {
		resp.Ipv6 = res.Peer.IPv6
		resp.OverlayIpv6 = s.deps.Hub.Overlay6.String()
	}
	return resp, nil
}

// Sync streams the caller's netmap: a full map now, a full map on every
// change, and a keepalive copy every KeepaliveInterval.
func (s *controlServer) Sync(req *thawrv1.SyncRequest, stream grpc.ServerStreamingServer[thawrv1.NetMap]) error {
	if s.deps.NetMaps == nil || s.deps.Sync == nil {
		return status.Error(codes.Unimplemented, "sync not available")
	}
	ctx := stream.Context()
	me, ok := peerFromContext(ctx)
	if !ok {
		return status.Error(codes.Unauthenticated, "node secret required")
	}
	log := s.deps.Logger.With("peer", me.Name, "peer_id", me.ID)
	log.Info("sync connected", "client_generation", req.GetGeneration(), "client_version", req.GetClientVersion(), "remote", remoteIP(ctx))
	if s.deps.Lock != nil {
		if k := req.GetLockKey(); k != "" {
			if _, err := lock.ParsePublicKey(k); err != nil {
				return status.Error(codes.InvalidArgument, "lock_key: "+err.Error())
			}
		}
		s.deps.Lock.ReportKey(me.ID, req.GetLockKey())
	}

	wake, unsubscribe := s.deps.Sync.Subscribe(me.ID)
	defer unsubscribe()
	s.deps.Sync.Connected(me.ID)
	defer s.deps.Sync.Disconnected(me.ID)
	if s.deps.Peers != nil {
		if err := s.deps.Peers.Touch(ctx, me.ID); err != nil {
			log.Warn("touch failed", "err", err)
		}
		if v := req.GetClientVersion(); v != "" && v != me.ClientVersion {
			if err := s.deps.Peers.SetClientVersion(ctx, me.ID, v); err != nil {
				log.Warn("record client version failed", "err", err)
			}
		}
		// Recorded before the first netmap is built, so it already
		// carries IPv6 when the client asked for it.
		if _, err := s.deps.Peers.SetIPv6Capable(ctx, me.ID, req.GetIpv6()); err != nil {
			log.Warn("record ipv6 capability failed", "err", err)
		}
		// Likewise for relay nodes: a client that does not ask gets no
		// list and no ticket, and loses the tickets it had.
		// Unlike the facts above this one guards credentials, so a
		// failed write ends the stream and the client tries again: a
		// downgraded client must not keep tickets, and a capable one
		// must not be told there are no relays for a whole session.
		if _, err := s.deps.Peers.SetRelayCapable(ctx, me.ID, req.GetRelayNodes()); err != nil {
			log.Error("record relay node capability failed", "err", err)
			return status.Error(codes.Unavailable, "try again")
		}
	}

	keepalive := time.NewTicker(s.deps.Sync.Options().KeepaliveInterval)
	defer keepalive.Stop()
	send := func(isKeepalive bool) error {
		nm, err := s.deps.NetMaps.Build(ctx, me.ID)
		if errors.Is(err, control.ErrNotFound) {
			log.Info("sync closed: peer removed")
			return status.Error(codes.PermissionDenied, "peer removed")
		}
		if err != nil {
			log.Error("build netmap", "err", err)
			return status.Error(codes.Internal, "internal error")
		}
		msg := netMapToProto(nm)
		msg.Keepalive = isKeepalive
		msg.ServerVersion = s.deps.Version
		if err := stream.Send(msg); err != nil {
			return err
		}
		if !isKeepalive {
			log.Debug("netmap sent", "generation", nm.Generation, "peers", len(nm.Peers))
		}
		return nil
	}
	if err := send(false); err != nil {
		return err
	}
	for {
		select {
		case <-ctx.Done():
			log.Info("sync disconnected")
			return nil
		case <-wake:
			if err := send(false); err != nil {
				return err
			}
		case <-keepalive.C:
			if err := send(true); err != nil {
				return err
			}
		}
	}
}

func (s *controlServer) ReportEndpoints(ctx context.Context, req *thawrv1.EndpointReport) (*thawrv1.Empty, error) {
	if s.deps.Endpoints == nil || s.deps.Sync == nil {
		return nil, status.Error(codes.Unimplemented, "endpoint reports not available")
	}
	me, ok := peerFromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "node secret required")
	}
	eps, err := endpointsFromProto(req.GetEndpoints())
	if err != nil {
		return nil, s.toStatus(err)
	}
	if req.GetListenPort() > 65535 {
		return nil, status.Error(codes.InvalidArgument, "listen_port out of range")
	}
	home := req.GetHomeRelay()
	if home != "" {
		// Checked before anything is stored, so a refused report leaves
		// the previous one standing as a whole.
		if !me.RelayCapable {
			return nil, status.Error(codes.InvalidArgument, "home_relay: this client did not say it can use relay nodes")
		}
		known := false
		if s.deps.Relay != nil && len(home) <= maxRelayIDLen {
			var err error
			if known, err = s.deps.Relay.Relays.Known(ctx, home); err != nil {
				s.deps.Logger.Error("look up home relay", "peer_id", me.ID, "err", err)
				return nil, status.Error(codes.Internal, "internal error")
			}
		}
		if !known {
			return nil, status.Error(codes.InvalidArgument, "home_relay: unknown relay")
		}
	}
	changed, err := s.deps.Endpoints.Set(me.ID, eps, req.GetSymmetric(), uint16(req.GetListenPort())) //nolint:gosec // range-checked above
	if err != nil {
		return nil, s.toStatus(err)
	}
	if s.deps.Endpoints.SetHomeRelay(me.ID, home) {
		s.deps.Logger.Debug("home relay changed", "peer", me.Name, "relay_id", home)
		changed = true
	}
	if changed {
		s.deps.Logger.Debug("endpoints updated", "peer", me.Name, "count", len(eps), "symmetric", req.GetSymmetric())
		s.deps.Sync.Changed()
	}
	return &thawrv1.Empty{}, nil
}

func (s *controlServer) ReportPath(ctx context.Context, req *thawrv1.PathReport) (*thawrv1.Empty, error) {
	if s.deps.Paths == nil {
		return nil, status.Error(codes.Unimplemented, "path reports not available")
	}
	me, ok := peerFromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "node secret required")
	}
	if len(req.GetPaths()) > 4096 {
		return nil, status.Error(codes.InvalidArgument, "too many paths")
	}
	paths := make([]control.PathState, 0, len(req.GetPaths()))
	for _, p := range req.GetPaths() {
		switch p.GetState() {
		case "direct", "relay", "probing", "idle", "unreachable", "hub":
		default:
			return nil, status.Errorf(codes.InvalidArgument, "unknown path state %q", p.GetState())
		}
		paths = append(paths, control.PathState{PeerID: p.GetPeerId(), State: p.GetState(), Endpoint: p.GetEndpoint()})
	}
	s.deps.Paths.Set(me.ID, paths)
	// A peer being probed or relayed to must reach back now: hole
	// punching needs both sides at once, and a relayed packet needs the
	// other side on the relay (specs 004, 005). Its netmap only carries
	// the request when it may see the reporter.
	if s.deps.Sync != nil {
		for _, p := range paths {
			if p.State == "probing" || p.State == "relay" {
				s.deps.Sync.Want(p.PeerID, me.ID)
			}
		}
	}
	return &thawrv1.Empty{}, nil
}

func (s *controlServer) RotateKey(ctx context.Context, req *thawrv1.RotateKeyRequest) (*thawrv1.RotateKeyResponse, error) {
	if s.deps.Peers == nil {
		return nil, status.Error(codes.Unimplemented, "key rotation not available")
	}
	me, ok := peerFromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "node secret required")
	}
	var signed *control.SignedRotation
	if req.GetSignerKey() != "" || req.GetSignature() != "" {
		signer, err := lock.ParsePublicKey(req.GetSignerKey())
		if err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		sig, err := lock.ParseSignature(req.GetSignature())
		if err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		signed = &control.SignedRotation{Signer: signer, Signature: sig}
	}
	gen, err := s.deps.Peers.RotateKey(ctx, me.ID, req.GetNewPublicKey(), signed)
	if err != nil {
		return nil, s.toStatus(err)
	}
	return &thawrv1.RotateKeyResponse{Generation: gen}, nil
}

func (s *controlServer) Leave(ctx context.Context, _ *thawrv1.Empty) (*thawrv1.Empty, error) {
	if s.deps.Peers == nil {
		return nil, status.Error(codes.Unimplemented, "leave not available")
	}
	me, ok := peerFromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "node secret required")
	}
	if err := s.deps.Peers.Leave(ctx, me.ID); err != nil {
		return nil, s.toStatus(err)
	}
	return &thawrv1.Empty{}, nil
}

// toStatus maps control errors to gRPC codes without leaking internals.
func (s *controlServer) toStatus(err error) error {
	switch {
	case errors.Is(err, control.ErrInvalidToken):
		return status.Error(codes.PermissionDenied, control.ErrInvalidToken.Error())
	case errors.Is(err, control.ErrValidation):
		return status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, control.ErrRateLimited):
		return status.Error(codes.ResourceExhausted, control.ErrRateLimited.Error())
	case errors.Is(err, control.ErrVersion):
		return status.Error(codes.FailedPrecondition, err.Error())
	case errors.Is(err, control.ErrExhausted):
		return status.Error(codes.ResourceExhausted, "no free overlay address")
	case errors.Is(err, control.ErrNotFound):
		return status.Error(codes.NotFound, err.Error())
	case errors.Is(err, control.ErrForbidden):
		return status.Error(codes.PermissionDenied, err.Error())
	}
	s.deps.Logger.Error("rpc failed", "err", err)
	return status.Error(codes.Internal, "internal error")
}

// remoteIP extracts the caller's IP from the gRPC peer info.
func remoteIP(ctx context.Context) string {
	p, ok := peer.FromContext(ctx)
	if !ok || p.Addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(p.Addr.String())
	if err != nil {
		return p.Addr.String()
	}
	return host
}
