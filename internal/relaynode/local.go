package relaynode

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/sira-labs/thawr/internal/flock"
)

// EnvSocket overrides the relay node's local control socket.
const EnvSocket = "THAWR_RELAY_SOCKET"

// ErrAlreadyRunning means another relay node serves the local socket.
var ErrAlreadyRunning = errors.New("relaynode: a relay node is already running")

// DefaultSocket is the local control socket of `thawr relay`, unless
// THAWR_RELAY_SOCKET is set.
func DefaultSocket() string {
	if s := os.Getenv(EnvSocket); s != "" {
		return s
	}
	if runtime.GOOS == "windows" {
		return filepath.Join(DefaultDir(), "relay.sock")
	}
	return "/var/run/thawr/relay.sock"
}

// CheckNotRunning fails with ErrAlreadyRunning when something answers
// on socket. A socket file a dead node left behind refuses the
// connection and counts as nobody; a permission failure is returned,
// not read as "nobody there".
func CheckNotRunning(socket string) error {
	d := net.Dialer{Timeout: time.Second}
	c, err := d.Dial("unix", socket)
	if errors.Is(err, fs.ErrPermission) {
		return fmt.Errorf("relaynode: socket %s: %w", socket, err)
	}
	if err != nil {
		return nil
	}
	_ = c.Close()
	return fmt.Errorf("%w on %s", ErrAlreadyRunning, socket)
}

// localAPI is the node's local control socket: status and stop, for
// `thawr relay status` and `thawr relay down`. It has no authentication
// of its own; the socket's access list is the authentication.
type localAPI struct {
	lock *flock.Lock
	ln   net.Listener
	srv  *http.Server
}

// openLocal makes this process the one relay node on socket and starts
// listening there. Dialing tells whether a node already serves the
// socket, but two nodes starting together both see nobody; the lock
// file next to it is what makes exactly one of them the node.
func openLocal(ctx context.Context, socket string, status func() Status, stop func()) (*localAPI, error) {
	if err := os.MkdirAll(filepath.Dir(socket), 0o755); err != nil { //nolint:gosec // the socket's directory is not secret; the socket is owner only
		return nil, fmt.Errorf("relaynode: socket dir: %w", err)
	}
	lock, err := flock.TryLock(socket + ".lock")
	if errors.Is(err, flock.ErrHeld) {
		return nil, fmt.Errorf("%w (lock %s.lock)", ErrAlreadyRunning, socket)
	}
	if err != nil {
		return nil, fmt.Errorf("relaynode: %w", err)
	}
	if err := os.Remove(socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		_ = lock.Close()
		return nil, fmt.Errorf("relaynode: remove stale socket: %w", err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "unix", socket)
	if err != nil {
		_ = lock.Close()
		return nil, fmt.Errorf("relaynode: listen %s: %w", socket, err)
	}
	// A socket that could not be restricted is not served.
	if err := restrictSocket(socket); err != nil {
		_ = ln.Close()
		_ = lock.Close()
		return nil, fmt.Errorf("relaynode: socket permissions: %w", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(status())
	})
	mux.HandleFunc("POST /down", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
		go stop()
	})
	l := &localAPI{lock: lock, ln: ln, srv: &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}}
	go func() { _ = l.srv.Serve(ln) }()
	return l, nil
}

// Close stops serving, removes the socket and gives the lock back.
func (l *localAPI) Close() {
	if l == nil {
		return
	}
	_ = l.srv.Close()
	_ = l.lock.Close()
}

// LocalClient talks to a running relay node over its socket.
type LocalClient struct {
	http *http.Client
}

// NewLocalClient returns a client for socket.
func NewLocalClient(socket string) *LocalClient {
	return &LocalClient{http: &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
	}}}
}

// Status fetches the node's status.
func (c *LocalClient) Status(ctx context.Context) (Status, error) {
	var st Status
	resp, err := c.do(ctx, http.MethodGet, "/status")
	if err != nil {
		return st, err
	}
	defer func() { _ = resp.Body.Close() }()
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		return st, fmt.Errorf("relaynode: read status: %w", err)
	}
	return st, nil
}

// Down asks the node to stop.
func (c *LocalClient) Down(ctx context.Context) error {
	resp, err := c.do(ctx, http.MethodPost, "/down")
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func (c *LocalClient) do(ctx context.Context, method, path string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, "http://thawr-relay"+path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("relaynode: local api: %s", resp.Status)
	}
	return resp, nil
}
