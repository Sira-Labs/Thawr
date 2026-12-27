//go:build !windows

package config

import (
	"os"
	"syscall"
)

// openSecretFile opens path for reading without blocking: a FIFO with no
// writer would otherwise stall the open before its type can be checked.
// O_NONBLOCK changes nothing for the regular file that is expected.
func openSecretFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
