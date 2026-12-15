package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/sira-labs/thawr/internal/relaynode"
	"github.com/sira-labs/thawr/internal/server"
	"github.com/sira-labs/thawr/internal/svc"
)

// relayRuntimeDir is the relay service's directory under /run. It is
// the relay's own: systemd removes a runtime directory when its
// service stops, and a client on the same host must not take the
// relay's socket and lock with it. The relay's unit keeps its
// directory when it stops, for a foreground node that may be using it.
const relayRuntimeDir = "thawr-relay"

// relayInstalledFlags are the install flags an installed relay service
// cannot take: the first ones belong to a registration that is already
// made, the rest are baked into the registered service definition.
var relayInstalledFlags = []string{"server", "token", "fingerprint", "accept-fingerprint", "name", "public-url", "listen", "server-grace",
	"log-level", "state-dir", "socket", "bin"}

// refuseRelayChange rejects install flags an installed relay cannot
// apply: install would otherwise report success and change nothing.
func refuseRelayChange(cmd *cobra.Command) error {
	for _, f := range relayInstalledFlags {
		if cmd.Flags().Changed(f) {
			return &exitError{code: exitConfigError, err: fmt.Errorf("%s is already installed; --%s cannot change it in place. Run `thawr relay uninstall` first and install again, or `thawr relay start` to start it as it is", serviceRelay, f)}
		}
	}
	return nil
}

// installedRelaySocket is the --socket the installed relay service
// runs with, or the relay default when its definition names none.
func installedRelaySocket(ctx context.Context, m svc.Manager) (string, error) {
	args, err := m.Args(ctx, serviceRelay)
	if err != nil {
		return "", fmt.Errorf("read the %s service definition: %w", serviceRelay, err)
	}
	for i, a := range args {
		if v, ok := strings.CutPrefix(a, "--socket="); ok {
			return v, nil
		}
		if a == "--socket" && i+1 < len(args) {
			return args[i+1], nil
		}
	}
	return relaynode.DefaultSocket(), nil
}

// installedRelayCheck refuses to start the installed relay service
// while a foreground `relay up` answers on the socket that service
// uses: it would exit at once with "already running". The socket is
// read back from the service definition.
func installedRelayCheck(ctx context.Context, m svc.Manager) func() error {
	return func() error {
		socket, err := installedRelaySocket(ctx, m)
		if err != nil {
			return err
		}
		err = relaynode.CheckNotRunning(socket)
		if errors.Is(err, relaynode.ErrAlreadyRunning) {
			return &exitError{code: exitConfigError, err: fmt.Errorf("%w; a foreground `thawr relay up` is running: stop it (Ctrl-C or `thawr relay down`) first", err)}
		}
		// Any other error (a socket this user may not open) says
		// nothing about whether a node runs there, so nothing is
		// started.
		return err
	}
}

func newRelayInstallCmd(deps cliDeps) *cobra.Command {
	var (
		upf              relayUpFlags
		stateDir, socket string
		f                installFlags
	)
	cmd := &cobra.Command{
		Use:   "install",
		Short: "Register if needed, then run the relay node as a system service that starts at boot",
		Long: `Registers this host as a relay node first when --server, --token and
--public-url are given, exactly as relay up does, and only then
registers thawr-relay with systemd, launchd or the Windows service
manager. The token is consumed before the service definition is
written, which therefore never contains it. Requires root.`,
		Args: usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := requireRoot(deps); err != nil {
				return err
			}
			bin, err := resolveBinary(deps, f.bin)
			if err != nil {
				return &exitError{code: exitConfigError, err: err}
			}
			m, err := openManager(deps, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			// Nothing below may touch the state of a relay that runs.
			installed, err := m.Status(cmd.Context(), serviceRelay)
			if err != nil {
				return err
			}
			if installed != svc.Absent {
				if err := refuseRelayChange(cmd); err != nil {
					return err
				}
				return startInstalled(cmd.Context(), cmd.OutOrStdout(), m, serviceRelay, installed, f.noStart, installedRelayCheck(cmd.Context(), m))
			}
			// A service starts in the root directory: what it is told
			// must not depend on where this command was run.
			if stateDir, err = filepath.Abs(stateDir); err != nil {
				return fmt.Errorf("--state-dir: %w", err)
			}
			if socket != "" {
				if socket, err = filepath.Abs(socket); err != nil {
					return fmt.Errorf("--socket: %w", err)
				}
			}
			if err := precheckRelayStart(upf, stateDir, socket); err != nil {
				return err
			}
			if err := registerForService(cmd, deps, upf, stateDir, socket); err != nil {
				return err
			}
			return installService(cmd.Context(), cmd.OutOrStdout(), m, svc.Service{
				Name: serviceRelay, Description: "Thawr relay node", Exec: bin,
				Args: []string{"relay", "up", "--state-dir", stateDir, "--socket", socket, "--listen", upf.listen,
					"--server-grace", upf.grace.String(), "--log-level", upf.logLevel},
				ReadWritePaths:   uniquePaths(stateDir, filepath.Dir(socket)),
				RuntimeDirectory: relayRuntimeDir,
				// A start that fails because a foreground node holds
				// the socket must not take that node's socket and lock
				// away with the directory.
				KeepRuntimeDirectory: true,
			}, f.noStart)
		},
	}
	addRelayUpFlags(cmd, &upf)
	addRelayCommonFlags(cmd, &stateDir, &socket)
	addInstallFlags(cmd, &f)
	return cmd
}

// registerForService registers the relay under the same locks a node
// holds, so no node starts from the directory meanwhile, and gives the
// locks back for the service to take. The state directory and the
// socket's directory exist afterwards, which systemd requires of the
// paths a unit may write to.
func registerForService(cmd *cobra.Command, deps cliDeps, upf relayUpFlags, stateDir, socket string) error {
	inst, err := relaynode.AcquireInstance(socket, stateDir)
	if err != nil {
		return relayRunError(err, socket)
	}
	defer func() { _ = inst.Close() }()
	logger := server.NewLogger(logConfig(upf.logLevel), cmd.ErrOrStderr())
	// The directory the locks are held for, not the path as given.
	return registerRelayIfNeeded(cmd.Context(), deps, logger, upf, inst.StateDir())
}

func newRelayUninstallCmd(deps cliDeps) *cobra.Command {
	var (
		stateDir, socket string
		purge, yes       bool
		wait             time.Duration
	)
	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Stop and unregister the relay service; --purge also removes the registration and the TLS key",
		Args:  usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := requireRoot(deps); err != nil {
				return err
			}
			m, err := openManager(deps, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			files := []string{stateDirFile(stateDir, relaynode.StateFile), stateDirFile(stateDir, relaynode.SecretFile),
				stateDirFile(stateDir, relaynode.KeyFile), stateDirFile(stateDir, relaynode.CertFile)}
			st, loadErr := relaynode.LoadState(stateDir)
			err = uninstallService(cmd.Context(), cmd.OutOrStdout(), m, serviceRelay, purge, yes, files, func() error {
				return purgeRelay(cmd.Context(), socket, stateDir, wait)
			})
			if err != nil || !purge || loadErr != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "the server still lists the relay until an admin runs: thawr admin relay delete %s\n", st.Name)
			return err
		},
	}
	addRelayCommonFlags(cmd, &stateDir, &socket)
	cmd.Flags().BoolVar(&purge, "purge", false, "also remove relay.json, relay.secret and the TLS key and certificate")
	cmd.Flags().BoolVar(&yes, "yes", false, "confirm --purge")
	cmd.Flags().DurationVar(&wait, "wait", relayStopWait, "how long --purge waits for a stopping node to let go of its files")
	return cmd
}

// purgeRelay removes the node's identity from stateDir. The locks are
// the proof that no node runs from it: one that does, in the
// foreground beside the service that was just removed, has the secret
// in memory and would go on using a registration whose files are gone.
func purgeRelay(ctx context.Context, socket, stateDir string, wait time.Duration) error {
	// Taking the locks creates the directory; one that is not there
	// holds nothing to delete.
	if _, err := os.Stat(stateDir); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	inst, err := acquireStoppedRelay(ctx, socket, stateDir, wait)
	if errors.Is(err, relaynode.ErrAlreadyRunning) {
		return fmt.Errorf("%w; nothing was deleted. Stop it with `thawr relay down` and run `thawr relay uninstall --purge --yes` again", err)
	}
	if err != nil {
		return err
	}
	defer func() { _ = inst.Close() }()
	_, err = relaynode.Purge(inst.StateDir())
	return err
}

// newRelayStartCmd starts the installed relay service, the way back
// after `relay down` or `relay stop`: neither launchd nor systemd
// restarts a service that exited cleanly.
func newRelayStartCmd(deps cliDeps) *cobra.Command {
	return &cobra.Command{
		Use:   "start",
		Short: "Start the installed relay service (after `relay down` or `relay stop`)",
		Long: "Start the installed relay service (after `relay down` or `relay stop`).\n\n" +
			"It refuses while a foreground `relay up` answers on the socket the service uses.",
		Args: usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := requireRoot(deps); err != nil {
				return err
			}
			m, err := openManager(deps, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			state, err := m.Status(cmd.Context(), serviceRelay)
			if err != nil {
				return err
			}
			switch state {
			case svc.Absent:
				return &exitError{code: exitConfigError, err: fmt.Errorf("%s is not installed; install it with `thawr relay install --server … --token … --public-url …`, or run `thawr relay up` in the foreground", serviceRelay)}
			case svc.Running:
				_, err := fmt.Fprintf(cmd.OutOrStdout(), "%s is already running\n", serviceRelay)
				return err
			}
			if err := installedRelayCheck(cmd.Context(), m)(); err != nil {
				return err
			}
			if err := m.Start(cmd.Context(), serviceRelay); err != nil {
				return fmt.Errorf("start %s: %w", serviceRelay, err)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s started\nlogs: %s\n", serviceRelay, m.Logs(serviceRelay))
			return err
		},
	}
}

// newRelayStopCmd stops the installed relay service; it stays
// registered and starts again at boot or with `relay start`.
func newRelayStopCmd(deps cliDeps) *cobra.Command {
	return &cobra.Command{
		Use:   "stop",
		Short: "Stop the installed relay service; it starts again at boot or with `relay start`",
		Args:  usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := requireRoot(deps); err != nil {
				return err
			}
			m, err := openManager(deps, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			state, err := m.Status(cmd.Context(), serviceRelay)
			if err != nil {
				return err
			}
			switch state {
			case svc.Absent:
				return &exitError{code: exitConfigError, err: fmt.Errorf("%s is not installed; a foreground `thawr relay up` stops with Ctrl-C or `thawr relay down`", serviceRelay)}
			case svc.Stopped:
				_, err := fmt.Fprintf(cmd.OutOrStdout(), "%s is not running\n", serviceRelay)
				return err
			}
			if err := m.Stop(cmd.Context(), serviceRelay); err != nil {
				return fmt.Errorf("stop %s: %w", serviceRelay, err)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s stopped; devices that used it continue over the server's relay. It starts again at boot or with `thawr relay start`\n", serviceRelay)
			return err
		},
	}
}
