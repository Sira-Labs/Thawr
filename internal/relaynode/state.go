package relaynode

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/sira-labs/thawr/internal/client"
)

// File names inside the state directory.
const (
	StateFile  = "relay.json"
	SecretFile = "relay.secret"
	KeyFile    = "tls.key"
	CertFile   = "tls.crt"
)

// EnvStateDir overrides the state directory.
const EnvStateDir = "THAWR_RELAY_STATE_DIR"

// Errors of the state directory.
var (
	ErrNotRegistered     = errors.New("relaynode: not registered")
	ErrAlreadyRegistered = errors.New("relaynode: already registered")
)

// State is what a relay node keeps after registering. The relay secret
// is not part of it; it has a file of its own.
type State struct {
	// Server is the server's host:port.
	Server string `json:"server"`
	// Fingerprint is the pinned fingerprint of the server's certificate.
	Fingerprint string `json:"fingerprint"`
	RelayID     string `json:"relay_id"`
	Name        string `json:"name"`
	// PublicURL is what devices dial, as registered.
	PublicURL    string    `json:"public_url"`
	RegisteredAt time.Time `json:"registered_at"`
}

// DefaultDir returns the platform's state directory unless
// THAWR_RELAY_STATE_DIR is set.
func DefaultDir() string {
	if d := os.Getenv(EnvStateDir); d != "" {
		return d
	}
	switch runtime.GOOS {
	case "darwin":
		return "/Library/Application Support/Thawr Relay"
	case "windows":
		base := os.Getenv("ProgramData")
		if base == "" {
			base = `C:\ProgramData`
		}
		return filepath.Join(base, "Thawr Relay")
	default:
		return "/var/lib/thawr-relay"
	}
}

// LoadState reads relay.json or returns ErrNotRegistered.
func LoadState(dir string) (State, error) {
	data, err := os.ReadFile(filepath.Join(dir, StateFile))
	if errors.Is(err, os.ErrNotExist) {
		return State{}, ErrNotRegistered
	}
	if err != nil {
		return State{}, fmt.Errorf("relaynode: read state: %w", err)
	}
	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		return State{}, fmt.Errorf("relaynode: parse %s: %w", StateFile, err)
	}
	if st.Server == "" || st.Fingerprint == "" || st.RelayID == "" || st.PublicURL == "" {
		return State{}, fmt.Errorf("relaynode: %s is incomplete", StateFile)
	}
	return st, nil
}

// SaveState writes relay.json with mode 0600, creating dir (0700).
func SaveState(dir string, st State) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("relaynode: encode state: %w", err)
	}
	return writeSecret(dir, StateFile, append(data, '\n'))
}

// LoadSecret reads the relay secret, the bearer credential of the
// control link.
func LoadSecret(dir string) (string, error) {
	data, err := os.ReadFile(filepath.Join(dir, SecretFile))
	if errors.Is(err, os.ErrNotExist) {
		return "", ErrNotRegistered
	}
	if err != nil {
		return "", fmt.Errorf("relaynode: read %s: %w", SecretFile, err)
	}
	secret := strings.TrimSpace(string(data))
	if secret == "" {
		return "", fmt.Errorf("relaynode: %s is empty", SecretFile)
	}
	return secret, nil
}

// SaveSecret writes relay.secret with mode 0600.
func SaveSecret(dir, secret string) error {
	return writeSecret(dir, SecretFile, []byte(secret+"\n"))
}

// Forget removes the registration so the node can register again, and
// reports whether there was anything to remove. The TLS key and
// certificate stay: a node that registers again keeps its fingerprint.
// It can be repeated: a call that removed one file and failed on the
// other is finished by the next.
func Forget(dir string) (bool, error) {
	return removeFiles(dir, StateFile, SecretFile)
}

// Purge removes everything that makes the node this node: the
// registration and the TLS key and certificate. A node that registers
// afterwards has a new fingerprint. Like Forget it can be repeated.
func Purge(dir string) (bool, error) {
	return removeFiles(dir, StateFile, SecretFile, KeyFile, CertFile)
}

// removeFiles removes the named files in dir and reports whether there
// was anything to remove; a failure on one does not keep the others.
func removeFiles(dir string, names ...string) (bool, error) {
	var (
		errs    []error
		removed bool
	)
	for _, name := range names {
		err := os.Remove(filepath.Join(dir, name))
		switch {
		case err == nil:
			removed = true
		case !errors.Is(err, os.ErrNotExist):
			errs = append(errs, fmt.Errorf("relaynode: remove %s: %w", name, err))
		}
	}
	return removed, errors.Join(errs...)
}

// secureDir makes dir, creating it when needed, a place only its owner
// reaches: 0700 on Unix, administrators on Windows. A directory that
// was there before with wider access is narrowed, since whoever can
// write to it can swap the files that say which server the relay
// trusts.
func secureDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("relaynode: create %s: %w", dir, err)
	}
	if err := restrictDir(dir); err != nil {
		return fmt.Errorf("relaynode: restrict %s: %w", dir, err)
	}
	return nil
}

// writeSecret replaces dir/name with data through a new, uniquely named
// temporary file, so the file is 0600 from its first byte and a reader
// never sees half of it. The directory is secured on every write.
func writeSecret(dir, name string, data []byte) error {
	if err := secureDir(dir); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, name+".*.tmp")
	if err != nil {
		return fmt.Errorf("relaynode: create temporary %s: %w", name, err)
	}
	tmp := f.Name()
	_, werr := f.Write(data)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("relaynode: write %s: %w", name, werr)
	}
	// On Windows a scanner reading the old file can refuse the rename
	// for a moment; the client's replace waits for it.
	if err := client.ReplaceFile(tmp, filepath.Join(dir, name)); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("relaynode: rename %s: %w", name, err)
	}
	return nil
}
