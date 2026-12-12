package relaynode

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	thawrv1 "github.com/sira-labs/thawr/internal/api/proto/thawr/v1"
	"github.com/sira-labs/thawr/internal/client"
)

// RegisterOptions control a registration.
type RegisterOptions struct {
	// Server is https://host[:port] or host[:port].
	Server string
	// Token is the one-time relay token from `thawr admin relay token`.
	Token string
	// Fingerprint pins the server certificate. When empty the server is
	// probed and, unless AcceptFingerprint is set, a *FingerprintError
	// reports what was seen so the operator can confirm it.
	Fingerprint       string
	AcceptFingerprint bool
	// Name optionally requests the relay's name; a token issued for a
	// name fixes it.
	Name string
	// PublicURL is what devices dial: https://host:port.
	PublicURL string
	StateDir  string
	Version   string
	Timeout   time.Duration
	// Now is injectable for tests.
	Now func() time.Time
}

// FingerprintError is returned when no fingerprint was given and the
// server's was not accepted explicitly.
type FingerprintError struct {
	Server   string
	Observed string
}

func (e *FingerprintError) Error() string {
	return fmt.Sprintf("relaynode: %s presents certificate %s; re-run with --fingerprint %s or --accept-fingerprint if you trust it",
		e.Server, e.Observed, e.Observed)
}

// ErrPublicURL is returned for a public URL that is not exactly
// https://host:port. The URL is not repeated in the error: what was
// typed may hold a password.
var ErrPublicURL = errors.New("relaynode: the public url must be https://host:port, with a port between 1 and 65535 and nothing else")

// ValidatePublicURL checks what the server will check: https, a host, a
// port, and nothing else. It returns the host the relay's certificate
// is issued for.
func ValidatePublicURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", ErrPublicURL
	}
	if u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return "", ErrPublicURL
	}
	if port, err := strconv.Atoi(u.Port()); err != nil || port < 1 || port > 65535 {
		return "", ErrPublicURL
	}
	return u.Hostname(), nil
}

// Register makes this host a relay node: it pins the server's
// certificate, creates the TLS key and certificate of its own listener,
// redeems the relay token and stores the relay secret. Later starts
// need no token.
func Register(ctx context.Context, opts RegisterOptions) (State, error) {
	if opts.Token == "" {
		return State{}, errors.New("relaynode: token required")
	}
	if opts.StateDir == "" {
		opts.StateDir = DefaultDir()
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 15 * time.Second
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Version == "" {
		opts.Version = "dev"
	}
	host, err := ValidatePublicURL(opts.PublicURL)
	if err != nil {
		return State{}, err
	}
	addr, err := client.ServerAddr(opts.Server)
	if err != nil {
		return State{}, err
	}
	if existing, err := LoadState(opts.StateDir); err == nil {
		return State{}, fmt.Errorf("%w as %s at %s; delete the relay on the server and remove %s to register again",
			ErrAlreadyRegistered, existing.Name, existing.Server, StateFile)
	} else if !errors.Is(err, ErrNotRegistered) {
		return State{}, err
	}

	// The certificate is checked before anything is sent: a probe shows
	// what the server presents, and the call itself pins it again.
	observed, err := client.ProbeFingerprint(ctx, addr, opts.Timeout)
	if err != nil {
		return State{}, err
	}
	fingerprint := strings.ToLower(opts.Fingerprint)
	switch {
	case fingerprint == "" && !opts.AcceptFingerprint:
		return State{}, &FingerprintError{Server: addr, Observed: observed}
	case fingerprint == "":
		fingerprint = observed
	case !client.ValidFingerprint(fingerprint):
		return State{}, fmt.Errorf("relaynode: fingerprint %q must be sha256:<64 hex characters>", opts.Fingerprint)
	case fingerprint != observed:
		return State{}, fmt.Errorf("%w (server presented %s)", client.ErrFingerprintMismatch, observed)
	}
	tlsCfg, err := client.PinnedTLSConfig(fingerprint)
	if err != nil {
		return State{}, err
	}
	_, ownFingerprint, err := LoadOrCreateCert(opts.StateDir, host, opts.Now())
	if err != nil {
		return State{}, err
	}

	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
	if err != nil {
		return State{}, fmt.Errorf("relaynode: connect: %w", err)
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	resp, err := thawrv1.NewRelayControlClient(conn).Register(ctx, &thawrv1.RegisterRelayRequest{
		Token: opts.Token, Name: opts.Name, PublicUrl: opts.PublicURL, TlsFingerprint: ownFingerprint, Version: opts.Version,
	})
	if err != nil {
		switch status.Code(err) {
		case codes.PermissionDenied, codes.InvalidArgument, codes.Unauthenticated, codes.Unimplemented:
			// The server said no before it registered anything.
			return State{}, fmt.Errorf("relaynode: register: %w", err)
		}
		// No answer is not a no: the server may have registered the
		// relay and used up the token while its answer was lost.
		return State{}, fmt.Errorf("relaynode: register: %w; if `thawr admin relay list` on the server now shows this relay, delete it and register with a new token", err)
	}
	if resp.GetRelayId() == "" || resp.GetRelaySecret() == "" {
		return State{}, errors.New("relaynode: register: the server's answer names no relay")
	}

	st := State{Server: addr, Fingerprint: fingerprint, RelayID: resp.GetRelayId(), Name: resp.GetName(),
		PublicURL: opts.PublicURL, RegisteredAt: opts.Now()}
	// The token is spent. If the secret cannot be kept, the relay on the
	// server is one nobody can attach as, and the admin has to delete it.
	if err := SaveSecret(opts.StateDir, resp.GetRelaySecret()); err != nil {
		return State{}, fmt.Errorf("%w; the token is used up: delete relay %s on the server and register with a new one", err, st.Name)
	}
	if err := SaveState(opts.StateDir, st); err != nil {
		_, _ = Forget(opts.StateDir)
		return State{}, fmt.Errorf("%w; the token is used up: delete relay %s on the server and register with a new one", err, st.Name)
	}
	return st, nil
}
