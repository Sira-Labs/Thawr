package relaynode

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"

	thawrv1 "github.com/sira-labs/thawr/internal/api/proto/thawr/v1"
	"github.com/sira-labs/thawr/internal/client"
	"github.com/sira-labs/thawr/internal/relay"
)

// DefaultListen is the relay's bind address when none is given.
const DefaultListen = ":443"

// Options configure a relay node. The zero value of everything but
// Grace selects the default; Grace is taken as given, and zero ends
// sessions as soon as the server is lost.
type Options struct {
	StateDir string
	// Listen is the local bind address (":443").
	Listen string
	// Grace is --server-grace.
	Grace time.Duration
	// Instance is the claim on the local control socket for `relay
	// status` and `relay down`, taken with AcquireInstance before
	// anything was written; nil serves none. Its holder closes it after
	// Run.
	Instance *Instance
	Version  string
	Now      func() time.Time
	Logger   *slog.Logger
}

// Status is what `relay status` shows.
type Status struct {
	Name    string `json:"name"`
	RelayID string `json:"relay_id"`
	Version string `json:"version"`
	// StateDir is the node's state directory, absolute, so `relay down
	// --forget` can tell that the node it stopped is the one whose
	// registration it removes.
	StateDir  string `json:"state_dir"`
	Server    string `json:"server"`
	PublicURL string `json:"public_url"`
	// Listen is the address the listener is bound to, empty before Run.
	Listen string      `json:"listen"`
	Link   LinkStatus  `json:"link"`
	Relay  relay.Stats `json:"relay"`
}

// Node is a standalone relay: one TLS listener that serves GET /relay
// to devices with a ticket, and the control link to the server. It
// opens nothing else: no UDP, no WireGuard interface, no database.
type Node struct {
	opts    Options
	state   State
	cert    tls.Certificate
	log     *slog.Logger
	conn    *grpc.ClientConn
	srv     *relay.Server
	handler *relay.TicketHandler
	link    *Link
	addr    atomic.Pointer[string]
	// started is set once the listener is open: from then on the node's
	// connection to the server ends with Run.
	started atomic.Bool
}

// New loads a registered node from its state directory and wires it
// up; nothing is opened before Run.
func New(opts Options) (*Node, error) {
	if opts.StateDir == "" {
		opts.StateDir = DefaultDir()
	}
	if opts.Listen == "" {
		opts.Listen = DefaultListen
	}
	if opts.Version == "" {
		opts.Version = "dev"
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if abs, err := filepath.Abs(opts.StateDir); err == nil {
		opts.StateDir = abs
	}
	if opts.Instance != nil {
		if !sameDir(opts.Instance.StateDir(), opts.StateDir) {
			return nil, fmt.Errorf("relaynode: the instance lock is for %s, the node runs from %s", opts.Instance.StateDir(), opts.StateDir)
		}
		// The directory the lock is for, not the name it was reached
		// by: a link that is pointed elsewhere later must not make
		// this node answer for another directory.
		opts.StateDir = opts.Instance.StateDir()
	}
	st, err := LoadState(opts.StateDir)
	if err != nil {
		return nil, err
	}
	// A directory that was opened up since the last write is closed
	// again before the secret is read from it.
	if err := secureDir(opts.StateDir); err != nil {
		return nil, err
	}
	secret, err := LoadSecret(opts.StateDir)
	if err != nil {
		return nil, err
	}
	host, err := ValidatePublicURL(st.PublicURL)
	if err != nil {
		return nil, err
	}
	cert, fingerprint, err := LoadOrCreateCert(opts.StateDir, host, opts.Now())
	if err != nil {
		return nil, err
	}
	tlsCfg, err := client.PinnedTLSConfig(st.Fingerprint)
	if err != nil {
		return nil, err
	}
	// The server sends nothing while nothing changes, so a connection
	// that died silently is found by HTTP/2 pings, well inside the time
	// a device waits for an answer to its ticket.
	conn, err := grpc.NewClient(st.Server,
		grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: 20 * time.Second, Timeout: 10 * time.Second}))
	if err != nil {
		return nil, fmt.Errorf("relaynode: connect: %w", err)
	}
	n := &Node{opts: opts, state: st, cert: cert, log: opts.Logger, conn: conn}
	control := thawrv1.NewRelayControlClient(conn)
	vis := relay.NewRemoteVisibility()
	// The link is built around the handler and the relay reports to the
	// link, so the hooks go through the node.
	n.srv = relay.NewServer(vis, relay.ServerOptions{Now: opts.Now, Logger: opts.Logger,
		Absent: func(src, dst relay.Key) { n.link.Absent(src, dst) }})
	n.handler = relay.NewTicketHandler(n.srv, vis, nil, relay.TicketHandlerOptions{Logger: opts.Logger,
		Closed: func(k relay.Key, last uint64) { n.link.Closed(k, last) }})
	n.link, err = NewLink(LinkOptions{
		Connect: func(ctx context.Context) (Stream, error) {
			return control.Attach(metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+secret))
		},
		Sessions: n.handler, Stats: n.srv.Stats,
		Hello: Hello{Version: opts.Version, PublicURL: st.PublicURL, Fingerprint: fingerprint},
		Grace: opts.Grace, Now: opts.Now, Logger: opts.Logger,
	})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	n.handler.SetAdmitter(n.link)
	return n, nil
}

// Run serves until ctx is done or `relay down` arrives on the local
// socket. It returns an error only when the socket or the listener
// cannot be opened, or the listener fails. A node whose listener could not
// be opened can be run again; one that has served cannot and says so,
// since its connection to the server is closed with it.
func (n *Node) Run(ctx context.Context) error {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	// The local socket comes first, so status and stop work from the
	// moment the node holds a port.
	if n.opts.Instance != nil {
		local, err := openLocal(ctx, n.opts.Instance, n.Status, stop)
		if err != nil {
			return err
		}
		defer local.Close()
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", n.opts.Listen)
	if err != nil {
		return fmt.Errorf("relaynode: listen on %s: %w", n.opts.Listen, err)
	}
	if !n.started.CompareAndSwap(false, true) {
		_ = ln.Close()
		return errors.New("relaynode: this node has already served; build a new one")
	}
	defer func() { _ = n.conn.Close() }()
	addr := ln.Addr().String()
	n.addr.Store(&addr)
	mux := http.NewServeMux()
	mux.Handle("/relay", n.handler)
	httpSrv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		// Devices upgrade over HTTP/1.1; a hijacked connection is not to
		// be had from HTTP/2.
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{n.cert}, NextProtos: []string{"http/1.1"}},
		ErrorLog:  slog.NewLogLogger(n.log.Handler(), slog.LevelWarn),
	}
	n.log.Info("relay listener ready", "addr", addr, "name", n.state.Name, "public_url", n.state.PublicURL)

	linkDone := make(chan struct{})
	go func() {
		defer close(linkDone)
		n.link.Run(ctx)
	}()
	serveErr := make(chan error, 1)
	go func() { serveErr <- httpSrv.ServeTLS(ln, "", "") }()

	select {
	case <-ctx.Done():
		err = nil
	case err = <-serveErr:
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		} else {
			err = fmt.Errorf("relaynode: serve: %w", err)
		}
	}
	stop()
	// Hijacked sessions are not the HTTP server's to close; the relay
	// ends them.
	_ = httpSrv.Close()
	<-linkDone
	n.srv.Close()
	return err
}

// Addr is the listener's address once Run has opened it, empty before.
func (n *Node) Addr() string {
	if a := n.addr.Load(); a != nil {
		return *a
	}
	return ""
}

// Status reports the node's state.
func (n *Node) Status() Status {
	return Status{Name: n.state.Name, RelayID: n.state.RelayID, Version: n.opts.Version, StateDir: n.opts.StateDir, Server: n.state.Server, PublicURL: n.state.PublicURL,
		Listen: n.Addr(), Link: n.link.Status(), Relay: n.srv.Stats()}
}
