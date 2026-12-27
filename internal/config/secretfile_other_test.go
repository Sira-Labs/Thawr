//go:build !windows

package config

import (
	"errors"
	"io/fs"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestReadSecretFileRefusesFIFO: a FIFO with no writer is refused at
// once instead of blocking the open.
func TestReadSecretFileRefusesFIFO(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := ReadSecretFile(path)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, fs.ErrInvalid) {
			t.Errorf("fifo: %v, want fs.ErrInvalid", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ReadSecretFile blocked on a FIFO with no writer")
	}
}
