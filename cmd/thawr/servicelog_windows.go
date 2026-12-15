package main

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
	winsvc "golang.org/x/sys/windows/svc"

	"github.com/sira-labs/thawr/internal/fsperm"
	"github.com/sira-labs/thawr/internal/svc"
)

// redirectServiceOutput sends stdout and stderr to the service's log
// file when this process runs as a Windows service: the control manager
// keeps no output, so log lines, the final error and a panic would be
// lost. The file is appended to and not rotated, like the launchd log,
// and opened through fsperm.OpenLog, which refuses a planted link.
func redirectServiceOutput(args []string) error {
	isService, err := winsvc.IsWindowsService()
	if err != nil || !isService {
		return nil
	}
	name := serviceNameFor(args)
	if name == "" {
		return nil
	}
	path := svc.LogPath(name)
	// LogPath is <ProgramData>\Thawr\logs\<name>.log; the Thawr folder
	// is secured as the root, since a standard user may have created it.
	f, err := fsperm.OpenLog(filepath.Dir(filepath.Dir(path)), path)
	if err != nil {
		return fmt.Errorf("open service log: %w", err)
	}
	// The runtime writes a panic through the standard handle, not
	// os.Stderr, so both are pointed at the file.
	for _, std := range []uint32{windows.STD_OUTPUT_HANDLE, windows.STD_ERROR_HANDLE} {
		if err := windows.SetStdHandle(std, windows.Handle(f.Fd())); err != nil {
			return fmt.Errorf("redirect service output: %w", err)
		}
	}
	os.Stdout, os.Stderr = f, f
	return nil
}

// serviceNameFor is the service a command line runs as: the name
// `thawr server install`, `thawr client install` or `thawr relay
// install` registered.
func serviceNameFor(args []string) string {
	if len(args) == 0 {
		return ""
	}
	switch args[0] {
	case "server":
		return serviceServer
	case "client":
		return serviceClient
	case "relay":
		return serviceRelay
	}
	return ""
}
