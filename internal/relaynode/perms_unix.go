//go:build !windows

package relaynode

import (
	"fmt"
	"os"
)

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

// restrictSocket leaves the local socket to its owner: whoever can
// write to it can stop the relay.
func restrictSocket(path string) error { return os.Chmod(path, 0o600) }
