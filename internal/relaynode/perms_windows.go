package relaynode

import "github.com/sira-labs/thawr/internal/fsperm"

// restrictDir limits dir to SYSTEM and Administrators; see fsperm.
func restrictDir(dir string) error { return fsperm.RestrictToAdmins(dir) }

// restrictSocket limits the local socket to SYSTEM and Administrators:
// an AF_UNIX connect needs write access to the socket file.
func restrictSocket(path string) error { return fsperm.RestrictToAdmins(path) }
