package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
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
func registerRelayIfNeeded(ctx context.Context, logger *slog.Logger, f relayUpFlags, stateDir string) error {
	st, err := relaynode.LoadState(stateDir)
	switch {
	case errors.Is(err, relaynode.ErrNotRegistered):
		if f.serverURL == "" || f.token == "" || f.publicURL == "" {
			return &exitError{code: exitConfigError, err: errors.New("not registered: --server, --token and --public-url are required (the token comes from `thawr admin relay token` on the server)")}
		}
		if _, err := relaynode.ValidatePublicURL(f.publicURL); err != nil {
			return &exitError{code: exitConfigError, err: err}
		}
		st, err := relaynode.Register(ctx, relaynode.RegisterOptions{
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
		logger.Info("registered", "name", st.Name, "relay_id", st.RelayID, "server", st.Server, "public_url", st.PublicURL)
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

func newRelayCmd() *cobra.Command {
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
	common := func(c *cobra.Command) {
		c.Flags().StringVar(&stateDir, "state-dir", relaynode.DefaultDir(), "state directory ($"+relaynode.EnvStateDir+")")
		c.Flags().StringVar(&socket, "socket", relaynode.DefaultSocket(), "local control socket ($"+relaynode.EnvSocket+")")
	}

	up := &cobra.Command{
		Use:   "up",
		Short: "Register this host as a relay node if needed, then run it in the foreground",
		Long: `Runs the relay node in the foreground until SIGINT, SIGTERM or
` + "`thawr relay down`" + `. On first use, --server, --token (from
` + "`thawr admin relay token`" + ` on the server) and --public-url register
it; later starts need none of them. --public-url is what devices dial
and must be https://host:port; --listen is the local address behind it.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if upf.grace < 0 {
				return &exitError{code: exitConfigError, err: errors.New("--server-grace must not be negative")}
			}
			// Before registration writes state: a running node must not
			// have its files changed under it.
			if err := relaynode.CheckNotRunning(socket); err != nil {
				return relayRunError(err, socket)
			}
			logger := server.NewLogger(logConfig(upf.logLevel), cmd.ErrOrStderr())
			if err := registerRelayIfNeeded(cmd.Context(), logger, upf, stateDir); err != nil {
				return err
			}
			node, err := relaynode.New(relaynode.Options{StateDir: stateDir, Listen: upf.listen, Grace: upf.grace, Socket: socket,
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
	up.Flags().StringVar(&upf.serverURL, "server", "", "server URL for registration, e.g. https://vpn.example.com")
	up.Flags().StringVar(&upf.token, "token", "", "one-time relay token from `thawr admin relay token`")
	up.Flags().StringVar(&upf.fingerprint, "fingerprint", "", "server TLS fingerprint (sha256:...)")
	up.Flags().BoolVar(&upf.acceptFingerprint, "accept-fingerprint", false, "trust whatever certificate the server presents now (prints it)")
	up.Flags().StringVar(&upf.name, "name", "", "relay name to request; a token created with --name fixes it")
	up.Flags().StringVar(&upf.publicURL, "public-url", "", "what devices dial: https://host:port")
	up.Flags().StringVar(&upf.listen, "listen", relaynode.DefaultListen, "local address to listen on")
	up.Flags().DurationVar(&upf.grace, "server-grace", relaynode.DefaultGrace, "how long sessions are kept when the server is unreachable; 0 closes them at once")
	up.Flags().StringVar(&upf.logLevel, "log-level", "info", "debug, info, warn or error")
	common(up)

	var forget bool
	down := &cobra.Command{
		Use:   "down",
		Short: "Stop the running relay node; with --forget also remove its registration",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			err := relaynode.NewLocalClient(socket).Down(cmd.Context())
			switch {
			case errors.Is(err, fs.ErrPermission):
				return relaySocketPermission(socket)
			case err != nil && !forget:
				return &exitError{code: exitNotRunning, err: fmt.Errorf("thawr relay is not running (%w)", err)}
			case err == nil:
				if _, err := fmt.Fprintln(cmd.OutOrStdout(), "relay stopping; devices that used it continue over the server's relay"); err != nil {
					return err
				}
			}
			if !forget {
				return nil
			}
			st, err := relaynode.LoadState(stateDir)
			if errors.Is(err, relaynode.ErrNotRegistered) {
				_, err := fmt.Fprintln(cmd.OutOrStdout(), "not registered")
				return err
			}
			if err != nil {
				return err
			}
			if err := relaynode.Forget(stateDir); err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "forgot the registration as %s; the server still lists the relay until an admin runs: thawr admin relay delete %s\n", st.Name, st.Name)
			return err
		},
	}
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
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			st, err := relaynode.NewLocalClient(socket).Status(cmd.Context())
			if errors.Is(err, fs.ErrPermission) {
				return relaySocketPermission(socket)
			}
			if err != nil {
				return &exitError{code: exitNotRunning, err: fmt.Errorf("thawr relay is not running (%w); start it with `thawr relay up`", err)}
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

	cmd.AddCommand(up, down, status)
	return cmd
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
			humanDuration(now.Sub(*st.Link.Since)), humanDuration(time.Duration(st.Link.GraceLeftSeconds)*time.Second))
	case st.Link.Since != nil:
		link = fmt.Sprintf("unreachable for %s; no sessions are kept, nobody is admitted", humanDuration(now.Sub(*st.Link.Since)))
	}
	rows := [][2]string{
		{"Relay", fmt.Sprintf("%s (%s, version %s)", st.Name, st.RelayID, st.Version)},
		{"Server", st.Server + "  " + link},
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
