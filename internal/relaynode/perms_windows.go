package relaynode

import (
	"context"
	"fmt"
	"net"

	"github.com/sira-labs/thawr/internal/fsperm"
)

// restrictDir limits dir to SYSTEM and Administrators; see fsperm.
func restrictDir(dir string) error { return fsperm.RestrictToAdmins(dir) }

// listenRestricted returns a listener on a Unix socket at path limited
// to SYSTEM and Administrators: an AF_UNIX connect needs write access
// to the socket file. Windows has no umask; until the access list is
// set the socket has what its directory hands down, which for the
// default path is the state directory's list, administrators only. A
// socket that could not be restricted is not served.
func listenRestricted(ctx context.Context, path string) (net.Listener, error) {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "unix", path)
	if err != nil {
		return nil, fmt.Errorf("relaynode: listen %s: %w", path, err)
	}
	if ul, ok := ln.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	if err := fsperm.RestrictToAdmins(path); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("relaynode: socket permissions: %w", err)
	}
	return ln, nil
}
