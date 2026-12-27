package config

import "os"

// openSecretFile opens path for reading; opening a named pipe that has
// no server fails at once on Windows rather than blocking.
func openSecretFile(path string) (*os.File, error) {
	return os.Open(path)
}
