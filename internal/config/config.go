package config

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"runtime"
	"time"
)

// Config is the complete server configuration. Every field has a default
// except PublicAddr. Field names and YAML keys mirror
// config/server.example.yaml.
type Config struct {
	// PublicAddr is the host or host:port peers use to reach the server.
	PublicAddr string `yaml:"public_addr"`
	// DataDir holds the SQLite database, keys, TLS files and admin socket.
	DataDir string  `yaml:"data_dir"`
	Listen  Listen  `yaml:"listen"`
	Overlay Overlay `yaml:"overlay"`
	TLS     TLS     `yaml:"tls"`
	// PolicyFile is the YAML ACL file. Absent means empty policy.
	PolicyFile string `yaml:"policy_file"`
	// AdminSocket is the Unix socket path for the local admin API.
	AdminSocket string `yaml:"admin_socket"`
	Log         Log    `yaml:"log"`
	// MinClientVersion is MAJOR.MINOR; empty means the server's own.
	MinClientVersion string  `yaml:"min_client_version"`
	Relay            Relay   `yaml:"relay"`
	DNS              DNS     `yaml:"dns"`
	Audit            Audit   `yaml:"audit"`
	Metrics          Metrics `yaml:"metrics"`
	Auth             Auth    `yaml:"auth"`
}

// Auth configures how people log in to the admin UI besides local
// passwords, which always work (ADR 0006).
type Auth struct {
	OIDC OIDC `yaml:"oidc"`
}

// EnvOIDCClientSecret holds the OIDC client secret when
// auth.oidc.client_secret_file is not used.
const EnvOIDCClientSecret = "THAWR_OIDC_CLIENT_SECRET" //nolint:gosec // the name of an environment variable, not a credential

// OIDCCallbackPath is the only path a redirect URL may have: the state
// cookie is scoped to /oidc/, so any other path would lose it.
const OIDCCallbackPath = "/oidc/callback"

// OIDC configures admin UI login through an OpenID Connect provider
// (spec 017). An empty Issuer turns it off.
type OIDC struct {
	// Issuer is the provider's issuer URL; https, or http on a loopback
	// host for tests.
	Issuer   string `yaml:"issuer"`
	ClientID string `yaml:"client_id"`
	// ClientSecretFile holds the client secret (mode 0600). The
	// environment variable THAWR_OIDC_CLIENT_SECRET is the alternative;
	// exactly one of them is required.
	ClientSecretFile string `yaml:"client_secret_file"`
	// Name labels the login button: "Sign in with <Name>".
	Name string `yaml:"name"`
	// RedirectURL is what the provider sends the browser back to; empty
	// means https://<public_addr>/oidc/callback. Only scheme, host and
	// port may differ from that.
	RedirectURL string `yaml:"redirect_url"`
	// Scopes are requested in addition to openid, which is always sent.
	Scopes []string `yaml:"scopes"`
	// UsernameClaim names the claim a new user's name comes from.
	UsernameClaim string `yaml:"username_claim"`
	// GroupsClaim names the claim with the user's groups; empty turns
	// group sync off.
	GroupsClaim string `yaml:"groups_claim"`
	// AllowedGroups, when set, admits only members of one of them.
	AllowedGroups []string `yaml:"allowed_groups"`
	// AdminGroups, when set, makes their members admins and everyone
	// else a member at each login.
	AdminGroups []string `yaml:"admin_groups"`
	// CreateUsers creates a member on the first login of an unknown
	// subject; false admits only subjects an admin linked.
	CreateUsers bool `yaml:"create_users"`
	// CAFile adds roots for a provider with a private CA.
	CAFile string `yaml:"ca_file"`

	// secretInEnv records that Parse found EnvOIDCClientSecret set, so
	// Validate can insist on exactly one secret source. The value itself
	// is never kept in the Config.
	secretInEnv bool
}

// Enabled reports whether OIDC login is configured.
func (o *OIDC) Enabled() bool { return o.Issuer != "" }

// AllScopes is Scopes with openid first, once.
func (o *OIDC) AllScopes() []string {
	out := []string{"openid"}
	for _, s := range o.Scopes {
		if s != "openid" {
			out = append(out, s)
		}
	}
	return out
}

// OIDCRedirectURL is auth.oidc.redirect_url, or the callback on
// public_addr when it is empty.
func (c *Config) OIDCRedirectURL() string {
	if c.Auth.OIDC.RedirectURL != "" {
		return c.Auth.OIDC.RedirectURL
	}
	return "https://" + c.PublicAddr + OIDCCallbackPath
}

// Metrics configures the Prometheus endpoint (spec 014). /metrics is
// always served on the admin socket; Listen adds a plain-HTTP listener.
type Metrics struct {
	// Listen is the host:port of a plain-HTTP listener that serves only
	// /metrics, without authentication; empty (the default) opens none.
	Listen string `yaml:"listen"`
}

// Audit tunes the audit log of control-plane mutations (spec 011).
type Audit struct {
	// RetentionDays is how long entries are kept; 0 keeps them forever.
	RetentionDays int `yaml:"retention_days"`
}

// Audit retention bounds: the default, and the largest day count whose
// duration still fits time.Duration.
const (
	DefaultAuditRetentionDays = 90
	MaxAuditRetentionDays     = 106751
)

// DNS configures the hub resolver: <name>.thawr for phones and any
// peer that asks the hub address (spec 010).
type DNS struct {
	// Enabled binds the resolver on the hub address, port 53.
	Enabled bool `yaml:"enabled"`
	// Upstream lists the resolvers queries outside the zone are
	// forwarded to (IP or IP:port). Empty means the nameservers of the
	// server host's /etc/resolv.conf, read at start.
	Upstream []string `yaml:"upstream"`
}

// Relay tunes the packet relay built into the server.
type Relay struct {
	// MaxBytesPerSecond limits what one peer may send through the
	// relay; 0 means unlimited.
	MaxBytesPerSecond int `yaml:"max_bytes_per_second"`
	// TicketTTL is how long a device's ticket for a relay node is
	// valid, as a Go duration between 5m and 24h (spec 016).
	TicketTTL string `yaml:"ticket_ttl"`
}

// Relay ticket lifetime: the default and its bounds.
const (
	DefaultRelayTicketTTL = time.Hour
	MinRelayTicketTTL     = 5 * time.Minute
	MaxRelayTicketTTL     = 24 * time.Hour
)

// RelayTicketTTL is relay.ticket_ttl as a duration. Validate has
// checked it; an unparsable value yields the default.
func (c *Config) RelayTicketTTL() time.Duration {
	d, err := time.ParseDuration(c.Relay.TicketTTL)
	if err != nil {
		return DefaultRelayTicketTTL
	}
	return d
}

// Listen holds the listener addresses.
type Listen struct {
	// HTTPS serves gRPC, REST, the admin UI and the relay.
	HTTPS string `yaml:"https"`
	// STUN lists one or two UDP addresses; two let clients detect
	// endpoint-dependent NAT.
	STUN []string `yaml:"stun"`
	// WireGuard is the UDP address of the server's own WireGuard hub.
	WireGuard string `yaml:"wireguard"`
}

// Overlay describes the private address space.
type Overlay struct {
	CIDR      string `yaml:"cidr"`
	Interface string `yaml:"interface"`
	// IPv6 is the unique local /64 the IPv6 overlay uses (spec 015).
	// Empty means the server generates one on first start and keeps it
	// in its database; the server fills this field with the prefix in
	// effect once it has started.
	IPv6 string `yaml:"ipv6"`
}

// TLS selects how the HTTPS certificate is obtained.
type TLS struct {
	// Mode is "self-signed" (generated into DataDir), "file", or "acme"
	// (self-signed for clients, plus an ACME certificate for browsers).
	Mode     string `yaml:"mode"`
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
	// Email is the ACME account contact; required in acme mode.
	Email string `yaml:"email"`
	// Domain is the name the ACME certificate is issued for; empty means
	// the host of PublicAddr, which must then be a DNS name.
	Domain string `yaml:"domain"`
	// ACMEDirectory is the CA's directory URL; empty is Let's Encrypt
	// production.
	ACMEDirectory string `yaml:"acme_directory"`
}

// Log configures slog output.
type Log struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"`
}

// TLS modes.
const (
	TLSModeSelfSigned = "self-signed"
	TLSModeFile       = "file"
	TLSModeACME       = "acme"
)

// ACMEMinClientVersion is the first client release that asks for the
// pinned certificate by name (spec 014); older clients that dial a host
// name would be handed the ACME certificate and fail their pin.
const ACMEMinClientVersion = "0.2"

// DefaultDataDir is used when data_dir is not set.
const DefaultDataDir = "/var/lib/thawr"

// DefaultInterface is the WireGuard interface name used when none is
// configured: thawr0, except on macOS, which only accepts utun names and
// assigns the number itself.
func DefaultInterface() string {
	if runtime.GOOS == "darwin" {
		return "utun"
	}
	return "thawr0"
}

// Default returns a Config with every default applied and PublicAddr
// empty. Validate fails on it until PublicAddr is set.
func Default() *Config {
	return &Config{
		DataDir: DefaultDataDir,
		Listen: Listen{
			HTTPS:     ":443",
			STUN:      []string{":3478", ":3479"},
			WireGuard: ":51820",
		},
		Overlay: Overlay{
			CIDR:      "100.64.0.0/10",
			Interface: DefaultInterface(),
		},
		TLS:         TLS{Mode: TLSModeSelfSigned},
		DNS:         DNS{Enabled: true},
		Audit:       Audit{RetentionDays: DefaultAuditRetentionDays},
		Relay:       Relay{TicketTTL: DefaultRelayTicketTTL.String()},
		PolicyFile:  "/etc/thawr/policy.yaml",
		AdminSocket: filepath.Join(DefaultDataDir, "admin.sock"),
		Log:         Log{Level: "info", Format: "text"},
		Auth: Auth{OIDC: OIDC{
			Name:          "SSO",
			Scopes:        []string{"openid", "profile", "email"},
			UsernameClaim: "preferred_username",
			GroupsClaim:   "groups",
			CreateUsers:   true,
		}},
	}
}

// PublicHost returns the host part of PublicAddr without a port.
func (c *Config) PublicHost() string {
	host, _, err := net.SplitHostPort(c.PublicAddr)
	if err != nil {
		return c.PublicAddr
	}
	return host
}

// ACMEDomain is the name the ACME certificate is issued for: TLS.Domain,
// or the host of PublicAddr.
func (c *Config) ACMEDomain() string {
	if c.TLS.Domain != "" {
		return c.TLS.Domain
	}
	return c.PublicHost()
}

// Warnings lists settings that are valid but probably not what the
// operator wants; the server logs them at start and on --check.
func (c *Config) Warnings() []string {
	var w []string
	if c.TLS.Mode == TLSModeACME && versionBelow(c.MinClientVersion, ACMEMinClientVersion) {
		w = append(w, fmt.Sprintf("tls.mode acme: clients older than %s that dial %s are handed the ACME certificate and fail their pin; "+
			"upgrade them and set min_client_version: %q", ACMEMinClientVersion, c.ACMEDomain(), ACMEMinClientVersion))
	}
	if _, port, err := net.SplitHostPort(c.Listen.HTTPS); c.TLS.Mode == TLSModeACME && err == nil && port != "443" {
		w = append(w, fmt.Sprintf("tls.mode acme: the CA validates %s on port 443, but listen.https is %s; "+
			"forward port 443 to it or the certificate is never issued", c.ACMEDomain(), c.Listen.HTTPS))
	}
	if c.Auth.OIDC.Enabled() {
		if u, err := url.Parse(c.Auth.OIDC.Issuer); err == nil && u.Scheme == "http" {
			w = append(w, fmt.Sprintf("auth.oidc.issuer: %s is plain http, accepted for tests on a loopback host only", c.Auth.OIDC.Issuer))
		}
	}
	return w
}

// OverlayPrefix returns the parsed overlay CIDR. It panics only if the
// config was not validated, which is a programmer error.
func (c *Config) OverlayPrefix() netip.Prefix {
	p, err := netip.ParsePrefix(c.Overlay.CIDR)
	if err != nil {
		panic(fmt.Sprintf("config: OverlayPrefix on unvalidated config: %v", err))
	}
	return p.Masked()
}

// OverlayPrefix6 returns the IPv6 overlay prefix and true, or false
// while overlay.ipv6 is empty (before the server has chosen one). It
// panics only if the config was not validated.
func (c *Config) OverlayPrefix6() (netip.Prefix, bool) {
	if c.Overlay.IPv6 == "" {
		return netip.Prefix{}, false
	}
	p, err := netip.ParsePrefix(c.Overlay.IPv6)
	if err != nil {
		panic(fmt.Sprintf("config: OverlayPrefix6 on unvalidated config: %v", err))
	}
	return p.Masked(), true
}

// HubAddr is the first usable address of the overlay, assigned to the
// server's own WireGuard interface, with the overlay's prefix length.
func (c *Config) HubAddr() netip.Prefix {
	p := c.OverlayPrefix()
	return netip.PrefixFrom(p.Addr().Next(), p.Bits())
}

// STUNEndpoints are the public host joined with each STUN listen port,
// as advertised to peers.
func (c *Config) STUNEndpoints() []string {
	out := make([]string, 0, len(c.Listen.STUN))
	for _, addr := range c.Listen.STUN {
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			continue
		}
		out = append(out, net.JoinHostPort(c.PublicHost(), port))
	}
	return out
}

// DNSUpstreams parses dns.upstream; entries without a port get 53. It
// panics only on an unvalidated config, a programmer error.
func (c *Config) DNSUpstreams() []netip.AddrPort {
	out := make([]netip.AddrPort, 0, len(c.DNS.Upstream))
	for _, u := range c.DNS.Upstream {
		ap, err := parseUpstream(u)
		if err != nil {
			panic("config: DNSUpstreams on unvalidated config: " + err.Error())
		}
		out = append(out, ap)
	}
	return out
}

// parseUpstream accepts an IP or an IP:port and defaults the port to 53.
func parseUpstream(s string) (netip.AddrPort, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.AddrPortFrom(a, 53), nil
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("%q is not an IP or IP:port", s)
	}
	if ap.Port() == 0 {
		return netip.AddrPort{}, fmt.Errorf("%q has port 0", s)
	}
	return ap, nil
}

// HubEndpoint is the public host joined with the WireGuard listen port,
// as advertised to peers.
func (c *Config) HubEndpoint() string {
	_, port, err := net.SplitHostPort(c.Listen.WireGuard)
	if err != nil {
		port = "51820"
	}
	return net.JoinHostPort(c.PublicHost(), port)
}
