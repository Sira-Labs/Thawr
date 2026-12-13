package relaynode

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"

	"github.com/sira-labs/thawr/internal/fsperm"
)

// isRefused reports whether a dial found a socket nobody listens on.
func isRefused(err error) bool { return errors.Is(err, windows.WSAECONNREFUSED) }

// restrictDir limits dir to SYSTEM and Administrators; see fsperm.
func restrictDir(dir string) error { return fsperm.RestrictToAdmins(dir) }

// listenRestricted returns a listener on a Unix socket at path limited
// to SYSTEM and Administrators, at every moment of its life: an AF_UNIX
// connect needs write access to the socket file. Windows has no umask;
// a new socket has what its directory hands down, and a connection
// made before the access list is set would stay in the listener's
// queue. So the socket is bound inside a directory limited to
// administrators, restricted there, and only then moved to path, as on
// Unix. A socket that could not be restricted is not served.
func listenRestricted(ctx context.Context, path string) (net.Listener, error) {
	private, err := os.MkdirTemp(filepath.Dir(path), ".r")
	if err != nil {
		return nil, fmt.Errorf("relaynode: private socket dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(private) }()
	if err := fsperm.RestrictToAdmins(private); err != nil {
		return nil, fmt.Errorf("relaynode: private socket dir permissions: %w", err)
	}
	tmp := filepath.Join(private, "s")
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "unix", tmp)
	if err != nil {
		return nil, fmt.Errorf("relaynode: listen %s: %w", path, err)
	}
	// The socket no longer is where it was bound; the owner removes it
	// at its final path.
	if ul, ok := ln.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	if err := fsperm.RestrictToAdmins(tmp); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("relaynode: socket permissions: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("relaynode: place socket at %s: %w", path, err)
	}
	return ln, nil
}
