//go:build !windows

package relaynode

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
)

// isRefused reports whether a dial found a socket nobody listens on.
func isRefused(err error) bool { return errors.Is(err, syscall.ECONNREFUSED) }

// restrictDir takes group and other access off dir when it has any.
func restrictDir(dir string) error {
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if fi.Mode().Perm()&0o077 == 0 {
		return nil
	}
	return os.Chmod(dir, 0o700) //nolint:gosec // a directory needs its search bit; 0700 is owner only
}

// listenRestricted returns a listener on a Unix socket at path that
// only its owner can connect to, at every moment of its life. A socket
// is created with whatever the process's umask leaves, and a chmod
// after bind would come too late for a connection made in between; so
// the socket is bound inside a directory nobody else can enter, given
// its mode there, and only then moved to path. The listener stays
// bound to the socket through the rename.
func listenRestricted(ctx context.Context, path string) (net.Listener, error) {
	private, err := os.MkdirTemp(filepath.Dir(path), ".r")
	if err != nil {
		return nil, fmt.Errorf("relaynode: private socket dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(private) }()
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
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("relaynode: socket permissions: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("relaynode: place socket at %s: %w", path, err)
	}
	return ln, nil
}
