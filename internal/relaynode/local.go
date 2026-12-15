package relaynode

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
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
// THAWR_RELAY_SOCKET is set. On Unix it has a directory of its own
// under /var/run, not the client's and the server's: systemd removes a
// service's runtime directory when the service stops, and a client
// that stops must not take the relay's socket and lock with it.
func DefaultSocket() string {
	if s := os.Getenv(EnvSocket); s != "" {
		return s
	}
	if runtime.GOOS == "windows" {
		return filepath.Join(DefaultDir(), "relay.sock")
	}
	return "/var/run/thawr-relay/relay.sock"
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

// LockFile is the name of the lock in a state directory. It does not
// end in ".lock", which is what a socket's lock ends in: a socket put
// into the state directory cannot have this file as its lock.
const LockFile = "lock"

// Instance is this process's claim to be the one relay node on a local
// socket and in a state directory: a lock file next to the socket and
// one in the directory, held until Close. Dialing the socket tells
// whether a node already serves it, but two nodes starting together
// both see nobody; the socket lock makes exactly one of them the node.
// The directory lock keeps a registration with the one node that runs
// from it, whatever socket anyone else names: no second node registers
// into it, and nobody removes it under a running node. Both are taken
// before anything is written, registration included, and the Instance
// is passed to the Node.
type Instance struct {
	socket   string
	stateDir string
	lock     *flock.Lock
	dirLock  *flock.Lock
}

// AcquireInstance takes the locks for socket and stateDir, or fails
// with ErrAlreadyRunning when another process holds one of them. The
// socket's lock comes first and the state directory is created, owner
// only, after it: a start that loses on the socket leaves no directory
// behind. The directory's lock lies in the directory, where a service
// that may write nowhere else can still take it, and where every name
// of the directory finds the same file.
func AcquireInstance(socket, stateDir string) (*Instance, error) {
	if socket == "" {
		return nil, errors.New("relaynode: the local socket path is empty")
	}
	if stateDir == "" {
		return nil, errors.New("relaynode: the state directory path is empty")
	}
	// Before anything is created: a link to nowhere is refused here,
	// and a link to a directory is followed, so that what is secured
	// and locked below is the directory and not the link.
	stateDir, err := resolveDir(stateDir)
	if err != nil {
		return nil, fmt.Errorf("relaynode: state directory: %w", err)
	}
	// The one name a socket in the state directory cannot have: the
	// lock file would lie where the socket belongs.
	if filepath.Base(socket) == LockFile && sameDir(filepath.Dir(socket), stateDir) {
		return nil, fmt.Errorf("relaynode: %s is the state directory's lock file; choose another --socket", socket)
	}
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
	if err := secureDir(stateDir); err != nil {
		_ = lock.Close()
		return nil, err
	}
	dirLock, err := flock.TryLock(filepath.Join(stateDir, LockFile))
	if err != nil {
		_ = lock.Close()
		if errors.Is(err, flock.ErrHeld) {
			return nil, fmt.Errorf("%w from %s, on another socket", ErrAlreadyRunning, stateDir)
		}
		return nil, fmt.Errorf("relaynode: %w", err)
	}
	inst := &Instance{socket: socket, stateDir: stateDir, lock: lock, dirLock: dirLock}
	// The check by name above does not see every way two names can
	// mean one file (a file system that ignores case, a link); the
	// files themselves say it.
	if at, err := os.Lstat(socket); err == nil {
		if lockFile, err := os.Stat(filepath.Join(stateDir, LockFile)); err == nil && os.SameFile(at, lockFile) {
			_ = inst.Close()
			return nil, fmt.Errorf("relaynode: %s is the state directory's lock file; choose another --socket", socket)
		}
	}
	return inst, nil
}

// resolveDir returns the one name of dir that every spelling of it
// leads to: absolute, with symbolic links followed. A node is known by
// it, so a stop that names the directory through a link still means
// this node. A directory that is not there yet is named through its
// closest ancestor that is.
func resolveDir(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err == nil {
		return resolved, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	// A link whose target is missing names no directory yet, and the
	// link's own name would stop being the directory's as soon as the
	// target appears.
	if fi, lerr := os.Lstat(abs); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%s is a symbolic link to a directory that does not exist", abs)
	}
	parent := filepath.Dir(abs)
	if parent == abs {
		return abs, nil
	}
	parent, err = resolveDir(parent)
	if err != nil {
		return "", err
	}
	return filepath.Join(parent, filepath.Base(abs)), nil
}

// sameDir reports whether two paths lead to the same directory.
func sameDir(a, b string) bool {
	ra, errA := resolveDir(a)
	rb, errB := resolveDir(b)
	return errA == nil && errB == nil && ra == rb
}

// Socket is the path the instance was acquired for.
func (i *Instance) Socket() string { return i.socket }

// StateDir is the state directory the instance was acquired for,
// absolute and with symbolic links followed.
func (i *Instance) StateDir() string { return i.stateDir }

// Close gives the locks back.
func (i *Instance) Close() error {
	if i == nil {
		return nil
	}
	return errors.Join(i.dirLock.Close(), i.lock.Close())
}

// localAPI is the node's local control socket: status and stop, for
// `thawr relay status` and `thawr relay down`. It has no authentication
// of its own; the socket's access list is the authentication.
type localAPI struct {
	socket string
	srv    *http.Server
}

// removeStaleSocket clears the way for a new socket at path. Only a
// socket a dead node left behind is removed: anything else at that
// path is somebody's file, and a path that cannot be inspected is not
// known to be free.
func removeStaleSocket(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("relaynode: inspect %s: %w", path, err)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("relaynode: %s exists and is not a socket; choose another --socket or remove it yourself", path)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("relaynode: remove stale socket: %w", err)
	}
	return nil
}

// openLocal starts serving the local API on the instance's socket. The
// socket is restricted before it can take a connection.
func openLocal(ctx context.Context, inst *Instance, status func() Status, stop func()) (*localAPI, error) {
	if err := removeStaleSocket(inst.socket); err != nil {
		return nil, err
	}
	ln, err := listenRestricted(ctx, inst.socket)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(status())
	})
	mux.HandleFunc("POST /down", func(w http.ResponseWriter, r *http.Request) {
		// A caller that is about to remove a registration names the
		// state directory it means. Checked here, where the node is,
		// there is no moment between the check and the stop in which
		// another node could have taken the socket.
		if want := r.URL.Query().Get(stateDirParam); want != "" {
			if have := status().StateDir; !sameDir(want, have) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(otherStateDir{StateDir: have})
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
		// The answer is on the wire before the stop begins: stopping
		// closes this connection, and the caller would read a stop that
		// worked as one that failed.
		_ = http.NewResponseController(w).Flush()
		go stop()
	})
	l := &localAPI{socket: inst.socket, srv: &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}}
	go func() { _ = l.srv.Serve(ln) }()
	return l, nil
}

// Close stops serving and removes the socket.
func (l *localAPI) Close() {
	if l == nil {
		return
	}
	_ = l.srv.Close()
	_ = os.Remove(l.socket)
}

// IsNotRunning reports whether err from a LocalClient call means that
// nothing listens on the socket: there is no socket, or the one that
// is there refused the connection. Any other failure, also one of the
// dial itself (no descriptors left, say) or of a node that was reached
// and did not answer in time, leaves open whether a node runs.
func IsNotRunning(err error) bool {
	var op *net.OpError
	if !errors.As(err, &op) || op.Op != "dial" {
		return false
	}
	return errors.Is(err, fs.ErrNotExist) || isRefused(err)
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

// DownFrom asks the node to stop if it runs from stateDir, an absolute
// path. A node that runs from another directory keeps running and the
// error is an *OtherStateDirError.
func (c *LocalClient) DownFrom(ctx context.Context, stateDir string) error {
	resp, err := c.do(ctx, http.MethodPost, "/down?"+url.Values{stateDirParam: {stateDir}}.Encode())
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// stateDirParam is the query parameter of a conditional stop.
const stateDirParam = "state_dir"

// otherStateDir is the body of a refused conditional stop.
type otherStateDir struct {
	StateDir string `json:"state_dir"`
}

// OtherStateDirError is returned by DownFrom when the node on the
// socket runs from another state directory than the one named.
type OtherStateDirError struct {
	// StateDir is the directory the node runs from.
	StateDir string
}

// Error implements error.
func (e *OtherStateDirError) Error() string {
	return "relaynode: the node runs from " + e.StateDir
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
	if resp.StatusCode == http.StatusConflict {
		defer func() { _ = resp.Body.Close() }()
		var other otherStateDir
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&other); err != nil {
			return nil, fmt.Errorf("relaynode: local api: %s", resp.Status)
		}
		return nil, &OtherStateDirError{StateDir: other.StateDir}
	}
	if resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("relaynode: local api: %s", resp.Status)
	}
	return resp, nil
}
