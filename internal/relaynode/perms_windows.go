package relaynode

import "github.com/sira-labs/thawr/internal/fsperm"

// restrictDir limits dir to SYSTEM and Administrators; see fsperm.
func restrictDir(dir string) error { return fsperm.RestrictToAdmins(dir) }
