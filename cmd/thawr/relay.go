package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/sira-labs/thawr/internal/relaynode"
	"github.com/sira-labs/thawr/internal/server"
)

// relayUpFlags are the flags of `relay up`.
type relayUpFlags struct {
	serverURL, token, fingerprint, name, publicURL, listen, logLevel string
	acceptFingerprint                                                bool
	grace                                                            time.Duration
}

// relayDownHint is the way out when a relay node already runs.
const relayDownHint = "see it with `thawr relay status`, stop it with `thawr relay down`"

// relaySocketPermission turns a permission failure on the relay's local
// socket into exit 2 with the way out.
func relaySocketPermission(socket string) error {
	return &exitError{code: exitConfigError, err: fmt.Errorf("no permission to use the relay socket %s; %s", socket, elevateHint())}
}

// registerRelayIfNeeded registers this host as a relay node when
// stateDir holds no registration, using --server, --token and
// --public-url; a registered node ignores a token.
func registerRelayIfNeeded(ctx context.Context, deps cliDeps, logger *slog.Logger, f relayUpFlags, stateDir string) error {
	st, err := relaynode.LoadState(stateDir)
	switch {
	case errors.Is(err, relaynode.ErrNotRegistered):
		if err := checkRelayRegistrationFlags(f); err != nil {
			return err
		}
		st, err := deps.registerRelay(ctx, relaynode.RegisterOptions{
			Server: f.serverURL, Token: f.token, Fingerprint: f.fingerprint, AcceptFingerprint: f.acceptFingerprint,
			Name: f.name, PublicURL: f.publicURL, StateDir: stateDir, Version: version,
		})
		if err != nil {
			var fpErr *relaynode.FingerprintError
			if errors.As(err, &fpErr) {
				return &exitError{code: exitConfigError, err: err}
			}
			return err
		}
		// The pinned fingerprint is part of the message: with
		// --accept-fingerprint it is the only place the operator sees
		// what was trusted.
		logger.Info("registered", "name", st.Name, "relay_id", st.RelayID, "server", st.Server, "server_fingerprint", st.Fingerprint, "public_url", st.PublicURL)
		return nil
	case err != nil:
		return err
	}
	if f.token != "" {
		logger.Warn("already registered; ignoring --token")
	}
	// What devices dial is what the server was told at registration. A
	// different value now would be believed by nobody, so it is refused
	// rather than silently dropped.
	if f.publicURL != "" && f.publicURL != st.PublicURL {
		return &exitError{code: exitConfigError, err: fmt.Errorf("--public-url differs from the one this relay registered with (%s); to change it, delete the relay on the server with `thawr admin relay delete %s`, run `thawr relay down --forget` here and register again", st.PublicURL, st.Name)}
	}
	return nil
}

// addRelayCommonFlags registers --state-dir and --socket.
func addRelayCommonFlags(cmd *cobra.Command, stateDir, socket *string) {
	cmd.Flags().StringVar(stateDir, "state-dir", relaynode.DefaultDir(), "state directory ($"+relaynode.EnvStateDir+")")
	cmd.Flags().StringVar(socket, "socket", relaynode.DefaultSocket(), "local control socket ($"+relaynode.EnvSocket+")")
}

// addRelayUpFlags registers the flags `relay up` and `relay install`
// share.
func addRelayUpFlags(cmd *cobra.Command, f *relayUpFlags) {
	cmd.Flags().StringVar(&f.serverURL, "server", "", "server URL for registration, e.g. https://vpn.example.com")
	cmd.Flags().StringVar(&f.token, "token", "", "one-time relay token from `thawr admin relay token`")
	cmd.Flags().StringVar(&f.fingerprint, "fingerprint", "", "server TLS fingerprint (sha256:...)")
	cmd.Flags().BoolVar(&f.acceptFingerprint, "accept-fingerprint", false, "trust whatever certificate the server presents now (prints it)")
	cmd.Flags().StringVar(&f.name, "name", "", "relay name to request; a token created with --name fixes it")
	cmd.Flags().StringVar(&f.publicURL, "public-url", "", "what devices dial: https://host:port")
	cmd.Flags().StringVar(&f.listen, "listen", relaynode.DefaultListen, "local address to listen on")
	cmd.Flags().DurationVar(&f.grace, "server-grace", relaynode.DefaultGrace, "how long sessions are kept when the server is unreachable; 0 closes them at once")
	cmd.Flags().StringVar(&f.logLevel, "log-level", "info", "debug, info, warn or error")
}

// checkRelayRegistrationFlags reports what a first start lacks.
func checkRelayRegistrationFlags(f relayUpFlags) error {
	if f.serverURL == "" || f.token == "" || f.publicURL == "" {
		return &exitError{code: exitConfigError, err: errors.New("not registered: --server, --token and --public-url are required (the token comes from `thawr admin relay token` on the server)")}
	}
	if _, err := relaynode.ValidatePublicURL(f.publicURL); err != nil {
		return &exitError{code: exitConfigError, err: err}
	}
	return nil
}

// precheckRelayStart refuses a start that cannot work before anything
// is locked or created: a first start without what registration needs
// would otherwise leave an empty state directory behind. A node that
// already answers on the socket is reported first, being the likelier
// mistake. The look at the registration is only a first one;
// registerRelayIfNeeded decides again under the lock.
func precheckRelayStart(f relayUpFlags, stateDir, socket string) error {
	if f.grace < 0 {
		return &exitError{code: exitConfigError, err: errors.New("--server-grace must not be negative")}
	}
	// Without its socket a node could be neither seen nor stopped by
	// `relay status` and `relay down`, nor found by a second `relay up`.
	if socket == "" {
		return &exitError{code: exitConfigError, err: errors.New("--socket must not be empty")}
	}
	if err := relaynode.CheckNotRunning(socket); err != nil {
		return relayRunError(err, socket)
	}
	if _, err := relaynode.LoadState(stateDir); errors.Is(err, relaynode.ErrNotRegistered) {
		return checkRelayRegistrationFlags(f)
	}
	return nil
}

func newRelayCmd(deps cliDeps) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "relay",
		Short: "Run a standalone relay node close to the devices that need it",
		Long: `A relay node takes relayed traffic off the server. It is not a peer:
it has no WireGuard key and no address in the network, forwards opaque
WireGuard packets between devices the server vouches for, and opens one
TCP port and nothing else. The server's own relay stays and is what
everything falls back to.`,
	}
	var (
		upf              relayUpFlags
		stateDir, socket string
	)
	common := func(c *cobra.Command) { addRelayCommonFlags(c, &stateDir, &socket) }

	up := &cobra.Command{
		Use:   "up",
		Short: "Register this host as a relay node if needed, then run it in the foreground",
		Long: `Runs the relay node in the foreground until SIGINT, SIGTERM or
` + "`thawr relay down`" + `. On first use, --server, --token (from
` + "`thawr admin relay token`" + ` on the server) and --public-url register
it; later starts need none of them. --public-url is what devices dial
and must be https://host:port; --listen is the local address behind it.`,
		Args: usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := precheckRelayStart(upf, stateDir, socket); err != nil {
				return err
			}
			// Before registration writes state: a running node must not
			// have its files changed under it. Something that answers on
			// the socket is one (checked above); the lock settles it for
			// two that start together, and is held until this node is
			// done.
			inst, err := relaynode.AcquireInstance(socket, stateDir)
			if err != nil {
				return relayRunError(err, socket)
			}
			defer func() { _ = inst.Close() }()
			logger := server.NewLogger(logConfig(upf.logLevel), cmd.ErrOrStderr())
			// From here on the directory is the one the lock is held
			// for, whatever the path given leads to by now.
			if err := registerRelayIfNeeded(cmd.Context(), deps, logger, upf, inst.StateDir()); err != nil {
				return err
			}
			node, err := relaynode.New(relaynode.Options{StateDir: inst.StateDir(), Listen: upf.listen, Grace: upf.grace, Instance: inst,
				Version: version, Logger: logger})
			if err != nil {
				return err
			}
			ctx, stop := lifecycleContext(cmd.Context())
			err = node.Run(ctx)
			stop(err)
			return relayRunError(err, socket)
		},
	}
	addRelayUpFlags(up, &upf)
	common(up)

	var (
		forget   bool
		stopWait time.Duration
	)
	down := &cobra.Command{
		Use:   "down",
		Short: "Stop the running relay node; with --forget also remove its registration",
		Long: `Asks the running relay node to stop and waits until it has. With
--forget the registration (relay.json, relay.secret) is removed as
well, once no node runs on the socket: a node that could not be
stopped, or one that runs from another state directory, keeps it.`,
		Args: usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if stopWait < 0 {
				return &exitError{code: exitConfigError, err: errors.New("--wait must not be negative")}
			}
			return relayDown(cmd.Context(), cmd.OutOrStdout(), socket, stateDir, forget, stopWait)
		},
	}
	down.Flags().DurationVar(&stopWait, "wait", relayStopWait, "how long to wait for the node to have stopped")
	down.Flags().BoolVar(&forget, "forget", false, "remove relay.json and relay.secret (the TLS key stays, so a new registration keeps its fingerprint)")
	common(down)

	var asJSON bool
	status := &cobra.Command{
		Use:   "status",
		Short: "Show whether the server is reachable and what the relay carries",
		Long: `Prints the relay's name, the server connection, the sessions, frames,
bytes and drops, and the grace period left while the server is away.
Exit codes: 0 attached to the server, 1 running but the server is
unreachable, 2 usage error, 3 relay not running.`,
		Args: usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			st, err := relaynode.NewLocalClient(socket).Status(cmd.Context())
			switch {
			case errors.Is(err, fs.ErrPermission):
				return relaySocketPermission(socket)
			case relaynode.IsNotRunning(err):
				return &exitError{code: exitNotRunning, err: fmt.Errorf("thawr relay is not running (%w); start it with `thawr relay up`", err)}
			case err != nil:
				// Reached, or half reached, and no answer: that is not
				// "not running", and starting a second one is not the cure.
				return fmt.Errorf("the relay on %s did not answer: %w", socket, err)
			}
			if err := printRelayStatus(cmd.OutOrStdout(), st, asJSON, time.Now()); err != nil {
				return err
			}
			if !st.Link.Attached {
				return &exitError{code: exitNotConnected, err: errors.New("relay is running but not attached to the server")}
			}
			return nil
		},
	}
	status.Flags().BoolVar(&asJSON, "json", false, "print the status document as JSON")
	common(status)

	cmd.AddCommand(up, down, status, newRelayInstallCmd(deps), newRelayUninstallCmd(deps), newRelayStartCmd(deps), newRelayStopCmd(deps))
	return cmd
}

// relayStopWait is the default of `relay down --wait`: how long the
// command waits for the node to be gone after it accepted the request.
const relayStopWait = 15 * time.Second

// relayDown stops the node on socket and, with forget, removes the
// registration in stateDir. Nothing is removed unless no node runs on
// the socket any more, and none ran from another state directory.
func relayDown(ctx context.Context, out io.Writer, socket, stateDir string, forget bool, wait time.Duration) error {
	lc := relaynode.NewLocalClient(socket)
	var err error
	if forget {
		// --socket and --state-dir are separate flags; the node that
		// stops must be the one whose registration is to go. The node
		// checks that itself, so no other can take the socket between
		// a check and the stop.
		abs, absErr := filepath.Abs(stateDir)
		if absErr != nil {
			return fmt.Errorf("state directory %s: %w", stateDir, absErr)
		}
		err = lc.DownFrom(ctx, abs)
	} else {
		err = lc.Down(ctx)
	}
	var other *relaynode.OtherStateDirError
	if errors.As(err, &other) {
		return &exitError{code: exitConfigError, err: fmt.Errorf("the relay on %s runs from %s, not from %s; nothing was stopped or removed. Pass the --state-dir that belongs to it", socket, other.StateDir, stateDir)}
	}
	switch {
	case errors.Is(err, fs.ErrPermission):
		return relaySocketPermission(socket)
	case relaynode.IsNotRunning(err):
		if !forget {
			return &exitError{code: exitNotRunning, err: fmt.Errorf("thawr relay is not running (%w)", err)}
		}
	case err != nil:
		return fmt.Errorf("the relay on %s did not confirm the stop; nothing was removed: %w", socket, err)
	default:
		if err := waitRelayStopped(ctx, socket, wait); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(out, "relay stopped; devices that used it continue over the server's relay"); err != nil {
			return err
		}
	}
	if !forget {
		return nil
	}
	// The locks are the proof that no node runs, on this socket or
	// from this state directory on another: one that still holds them
	// has the secret in memory and would go on using a registration
	// whose files are gone.
	inst, err := acquireStoppedRelay(ctx, socket, stateDir, wait)
	if errors.Is(err, relaynode.ErrAlreadyRunning) {
		return fmt.Errorf("%w; nothing was removed. Run `thawr relay down --forget` again once it has stopped", err)
	}
	if err != nil {
		return err
	}
	defer func() { _ = inst.Close() }()
	// The directory the lock is held for, not the path as given.
	st, loadErr := relaynode.LoadState(inst.StateDir())
	removed, err := relaynode.Forget(inst.StateDir())
	if err != nil {
		return err
	}
	switch {
	case loadErr == nil:
		_, err = fmt.Fprintf(out, "forgot the registration as %s; the server still lists the relay until an admin runs: thawr admin relay delete %s\n", st.Name, st.Name)
	case removed:
		_, err = fmt.Fprintln(out, "removed what was left of a registration")
	default:
		_, err = fmt.Fprintln(out, "not registered")
	}
	return err
}

// acquireStoppedRelay takes the locks of a relay that was asked to
// stop. The node closes its socket a moment before it lets go of them,
// so a lock that is still held is waited for, for as long as a stop
// may take.
func acquireStoppedRelay(ctx context.Context, socket, stateDir string, wait time.Duration) (*relaynode.Instance, error) {
	deadline := time.Now().Add(wait)
	for {
		inst, err := relaynode.AcquireInstance(socket, stateDir)
		if !errors.Is(err, relaynode.ErrAlreadyRunning) || time.Now().After(deadline) {
			return inst, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// waitRelayStopped returns once nothing answers on socket any more.
func waitRelayStopped(ctx context.Context, socket string, wait time.Duration) error {
	deadline := time.Now().Add(wait)
	for {
		err := relaynode.CheckNotRunning(socket)
		if err == nil {
			return nil
		}
		if !errors.Is(err, relaynode.ErrAlreadyRunning) {
			return err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the relay accepted the stop but still answers on %s after %s", socket, wait)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// relayRunError maps what stops `relay up` before or while it runs to
// exit codes: a second node and a socket this user may not use are
// usage errors with the way out.
func relayRunError(err error, socket string) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, relaynode.ErrAlreadyRunning):
		return &exitError{code: exitConfigError, err: fmt.Errorf("%w; %s", err, relayDownHint)}
	case errors.Is(err, fs.ErrPermission):
		return relaySocketPermission(socket)
	}
	return err
}

// humanSeconds renders whole seconds like humanDuration does. It never
// turns them into a time.Duration: the longest grace period, rounded up
// to seconds, does not fit into one.
func humanSeconds(s int64) string {
	switch {
	case s < 0:
		return "0s"
	case s < 60:
		return fmt.Sprintf("%ds", s)
	case s < 3600:
		return fmt.Sprintf("%dm", s/60)
	case s < 86400:
		return fmt.Sprintf("%dh", s/3600)
	default:
		return fmt.Sprintf("%dd", s/86400)
	}
}

// printRelayStatus renders the status as JSON or as the table of
// `relay status`. now is passed in so the durations are testable.
func printRelayStatus(w io.Writer, st relaynode.Status, asJSON bool, now time.Time) error {
	if asJSON {
		return printJSON(w, st)
	}
	link := "never attached since start"
	switch {
	case st.Link.Attached && st.Link.Since != nil:
		link = "attached for " + humanDuration(now.Sub(*st.Link.Since))
		if st.Link.ServerVersion != "" {
			link += " (server " + st.Link.ServerVersion + ")"
		}
	case st.Link.Since != nil && st.Link.GraceLeftSeconds > 0:
		link = fmt.Sprintf("unreachable for %s; sessions are kept for another %s, nobody new is admitted",
			humanDuration(now.Sub(*st.Link.Since)), humanSeconds(st.Link.GraceLeftSeconds))
	case st.Link.Since != nil:
		link = fmt.Sprintf("unreachable for %s; no sessions are kept, nobody is admitted", humanDuration(now.Sub(*st.Link.Since)))
	}
	rows := [][2]string{
		{"Relay", fmt.Sprintf("%s (%s, version %s)", st.Name, st.RelayID, st.Version)},
		{"Server", st.Server + "  " + link},
		{"State", st.StateDir},
		{"Public URL", st.PublicURL},
		{"Listening", st.Listen},
		{"Sessions", fmt.Sprintf("%d", st.Relay.Sessions)},
		{"Forwarded", fmt.Sprintf("%d frames, %s", st.Relay.Frames, humanBytes(st.Relay.Bytes))},
		{"Dropped", fmt.Sprintf("%d frames, %d visibility violations", st.Relay.Drops, st.Relay.Violations)},
	}
	for _, r := range rows {
		if _, err := fmt.Fprintf(w, "%-11s %s\n", r[0]+":", r[1]); err != nil {
			return err
		}
	}
	return nil
}
