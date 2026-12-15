package relaynode

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	"github.com/sira-labs/thawr/internal/api"
	thawrv1 "github.com/sira-labs/thawr/internal/api/proto/thawr/v1"
	"github.com/sira-labs/thawr/internal/client"
	"github.com/sira-labs/thawr/internal/control"
	"github.com/sira-labs/thawr/internal/relay"
	"github.com/sira-labs/thawr/internal/store"
	"github.com/sira-labs/thawr/internal/wg"
)

// controlPlane is a server's control plane behind a TLS listener, as a
// relay node meets it.
type controlPlane struct {
	t           *testing.T
	http        *httptest.Server
	addr        string
	fingerprint string
	relays      *control.Relays
	tokens      *control.Tokens
	admin       control.Principal
	control     thawrv1.ControlClient
}

func newControlPlane(t *testing.T) *controlPlane {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	now := time.Now
	users, err := control.NewUsers(st, now, quiet)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := users.Create(ctx, control.LocalAdmin, "markus", store.RoleAdmin, "adminpassword")
	if err != nil {
		t.Fatal(err)
	}
	hub, err := control.NewHub(ctx, st, now, quiet, control.HubOptions{Coalesce: 10 * time.Millisecond, KeepaliveInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	hubKey, err := wg.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	overlay := netip.MustParsePrefix("100.64.0.0/10")
	relays := control.NewRelays(st, now, quiet).WithNotifier(hub)
	registry := control.NewRegistry(st, quiet).WithNotifier(hub).WithTicketForgetter(relays)
	enroller := control.NewEnroller(st, now, quiet, overlay, "").WithNotifier(hub)
	endpoints := control.NewEndpointTable(now)
	hubInfo := control.HubConfig{PublicKey: hubKey.PublicKey().String(), Endpoint: "vpn:51820", Address: netip.MustParseAddr("100.64.0.1"), Overlay: overlay}
	// OwnerVisibility: peers of one owner see each other, nobody else.
	builder := control.NewNetMapBuilder(st, control.OwnerVisibility{}, endpoints, hub, hubInfo, hub.Generation).WithWants(hub).WithRelayTickets(relays)
	srv, err := api.NewGRPC(api.GRPCDeps{
		Enroller: enroller, Hub: api.HubInfo{PublicKey: hubKey.PublicKey().String(), Endpoint: "vpn:51820", Overlay: overlay}, Logger: quiet,
		NodeAuth: registry, NetMaps: builder, Sync: hub, Peers: registry, Endpoints: endpoints, Paths: control.NewPathTable(now),
		Relay: &api.RelayDeps{Relays: relays, NetMaps: builder, Sync: hub, Peers: control.NewKeyVisibility(st, control.OwnerVisibility{}, hub.Generation),
			MaxBytesPerSecond: 1 << 20, Version: "9.9.9"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(srv)
	ts.EnableHTTP2 = true
	ts.StartTLS()
	t.Cleanup(ts.Close)
	cp := &controlPlane{t: t, http: ts, addr: ts.Listener.Addr().String(), fingerprint: client.Fingerprint(ts.Certificate().Raw),
		relays: relays, tokens: control.NewTokens(st, now, quiet), admin: control.Principal{UserID: admin.ID, Name: admin.Name, Role: admin.Role}}
	tlsCfg, err := client.PinnedTLSConfig(cp.fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := grpc.NewClient(cp.addr, grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	cp.control = thawrv1.NewControlClient(conn)
	return cp
}

func (cp *controlPlane) relayToken(name string) string {
	cp.t.Helper()
	tok, err := cp.relays.CreateToken(context.Background(), cp.admin, name, 0)
	if err != nil {
		cp.t.Fatal(err)
	}
	return tok.Secret
}

// device enrols a device that can use relay nodes and returns its id
// and public key.
func (cp *controlPlane) device(hostname string) (string, relay.Key) {
	cp.t.Helper()
	ctx := context.Background()
	tok, err := cp.tokens.Create(ctx, cp.admin, control.TokenRequest{OwnerName: "markus", Kind: "human"})
	if err != nil {
		cp.t.Fatal(err)
	}
	key, err := wg.GenerateKey()
	if err != nil {
		cp.t.Fatal(err)
	}
	resp, err := cp.control.Enroll(ctx, &thawrv1.EnrollRequest{Token: tok.Secret, PublicKey: key.PublicKey().String(), Hostname: hostname, ClientVersion: "0.2.0", RelayNodes: true})
	if err != nil {
		cp.t.Fatalf("enroll %s: %v", hostname, err)
	}
	return resp.GetPeerId(), relay.Key(key.PublicKey())
}

func (cp *controlPlane) ticket(peerID string) []byte {
	cp.t.Helper()
	g, err := cp.relays.Tickets(context.Background(), peerID)
	if err != nil || len(g) != 1 {
		cp.t.Fatalf("tickets for %s: %d, %v", peerID, len(g), err)
	}
	return g[0].Ticket
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestValidatePublicURL(t *testing.T) {
	if host, err := ValidatePublicURL("https://relay-riyadh.example.com:443"); err != nil || host != "relay-riyadh.example.com" {
		t.Errorf("valid url: %q %v", host, err)
	}
	for _, raw := range []string{"", "relay.example.com:443", "http://relay.example.com:443", "https://relay.example.com", "https://relay.example.com:0",
		"https://relay.example.com:443/relay", "https://user@relay.example.com:443", "https://relay.example.com:443?x=1", "https://relay.example.com:443?",
		"https://:443", "https://relay.example.com:443#top", "https://relay.example.com:99999", "https://%zz:443"} {
		if _, err := ValidatePublicURL(raw); !errors.Is(err, ErrPublicURL) {
			t.Errorf("%q: %v", raw, err)
		}
	}
	// What was typed is not repeated: it may hold a password.
	generated := "generated-" + filepath.Base(t.TempDir())
	typed := "https://operator:" + generated + "@relay.example.com:443"
	if _, err := ValidatePublicURL(typed); err == nil || strings.Contains(err.Error(), "operator") || strings.Contains(err.Error(), generated) {
		t.Errorf("a url with credentials: %v", err)
	}
}

func TestStateDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if _, err := LoadState(dir); !errors.Is(err, ErrNotRegistered) {
		t.Fatalf("empty directory: %v", err)
	}
	if _, err := LoadSecret(dir); !errors.Is(err, ErrNotRegistered) {
		t.Fatalf("no secret: %v", err)
	}
	want := State{Server: "vpn.example.com:443", Fingerprint: "sha256:" + strings.Repeat("0f", 32), RelayID: "rl_1", Name: "riyadh-1",
		PublicURL: "https://relay.example.com:443", RegisteredAt: time.Unix(1_800_000_000, 0).UTC()}
	if err := SaveState(dir, want); err != nil {
		t.Fatal(err)
	}
	secret := "generated-" + filepath.Base(t.TempDir())
	if err := SaveSecret(dir, secret); err != nil {
		t.Fatal(err)
	}
	got, err := LoadState(dir)
	if err != nil || got != want {
		t.Fatalf("state: %+v %v", got, err)
	}
	if s, err := LoadSecret(dir); err != nil || s != secret {
		t.Fatalf("secret did not come back: %v", err)
	}
	cert, fp, err := LoadOrCreateCert(dir, "relay.example.com", time.Now())
	if err != nil || !client.ValidFingerprint(fp) || cert.Leaf == nil || len(cert.Leaf.DNSNames) != 1 || cert.Leaf.DNSNames[0] != "relay.example.com" {
		t.Fatalf("certificate: %q %v", fp, err)
	}
	if _, again, err := LoadOrCreateCert(dir, "relay.example.com", time.Now()); err != nil || again != fp {
		t.Errorf("the certificate changed between starts: %v", err)
	}
	// Past its lifetime it is replaced, and so is one that cannot be read.
	if _, renewed, err := LoadOrCreateCert(dir, "203.0.113.7", time.Now().Add(certValidity+time.Hour)); err != nil || renewed == fp {
		t.Errorf("an expired certificate was kept: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, CertFile), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadOrCreateCert(dir, "relay.example.com", time.Now()); err != nil {
		t.Errorf("an unreadable certificate was not replaced: %v", err)
	}

	if runtime.GOOS != "windows" {
		mode := func(path string) os.FileMode {
			t.Helper()
			fi, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			return fi.Mode().Perm()
		}
		if m := mode(dir); m != 0o700 {
			t.Errorf("state directory mode: %v", m)
		}
		for _, name := range []string{StateFile, SecretFile, KeyFile, CertFile} {
			if m := mode(filepath.Join(dir, name)); m != 0o600 {
				t.Errorf("%s mode: %v", name, m)
			}
		}
		// A directory that was there before, open to others, is closed
		// by the next write.
		if err := os.Chmod(dir, 0o777); err != nil {
			t.Fatal(err)
		}
		if err := SaveSecret(dir, secret); err != nil {
			t.Fatal(err)
		}
		if m := mode(dir); m != 0o700 {
			t.Errorf("a directory open to others stayed %v after a write", m)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 4 {
		t.Errorf("the state directory holds %d entries, want the four files and no temporary one: %v", len(entries), err)
	}

	if err := os.WriteFile(filepath.Join(dir, StateFile), []byte(`{"server":"vpn.example.com:443"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadState(dir); err == nil || errors.Is(err, ErrNotRegistered) {
		t.Errorf("incomplete state: %v", err)
	}
	if removed, err := Forget(dir); err != nil || !removed {
		t.Fatalf("forget: %v %v", removed, err)
	}
	if removed, err := Forget(dir); err != nil || removed {
		t.Errorf("forget twice: %v %v", removed, err)
	}
	if _, err := LoadState(dir); !errors.Is(err, ErrNotRegistered) {
		t.Errorf("after Forget: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, KeyFile)); err != nil {
		t.Errorf("Forget removed the TLS key: %v", err)
	}
}

func TestRegister(t *testing.T) {
	cp := newControlPlane(t)
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "relay")
	opts := RegisterOptions{Server: "https://" + cp.addr, Token: cp.relayToken("riyadh-1"), PublicURL: "https://127.0.0.1:8443", StateDir: dir, Version: "0.2.0"}

	// Without a fingerprint the server's is shown, and nothing is sent.
	var fpErr *FingerprintError
	if _, err := Register(ctx, opts); !errors.As(err, &fpErr) || fpErr.Observed != cp.fingerprint {
		t.Fatalf("no fingerprint: %v", err)
	}
	wrong := opts
	wrong.Fingerprint = "sha256:" + strings.Repeat("00", 32)
	if _, err := Register(ctx, wrong); !errors.Is(err, client.ErrFingerprintMismatch) {
		t.Fatalf("wrong fingerprint: %v", err)
	}
	bad := opts
	bad.PublicURL = "http://127.0.0.1:8443"
	if _, err := Register(ctx, bad); err == nil {
		t.Fatal("a public url without https was accepted")
	}
	if _, err := LoadState(dir); !errors.Is(err, ErrNotRegistered) {
		t.Fatalf("a refused registration left state behind: %v", err)
	}

	// A peer enrollment token registers no relay.
	peerTok, err := cp.tokens.Create(ctx, cp.admin, control.TokenRequest{OwnerName: "markus", Kind: "server"})
	if err != nil {
		t.Fatal(err)
	}
	other := opts
	other.Fingerprint, other.Token = cp.fingerprint, peerTok.Secret
	if _, err := Register(ctx, other); status.Code(errors.Unwrap(err)) != codes.PermissionDenied {
		t.Fatalf("peer token: %v", err)
	}

	// A fingerprint copied in capitals is the same fingerprint.
	opts.Fingerprint = client.FingerprintPrefix + strings.ToUpper(strings.TrimPrefix(cp.fingerprint, client.FingerprintPrefix))
	st, err := Register(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	if st.Name != "riyadh-1" || st.RelayID == "" || st.Server != cp.addr || st.Fingerprint != cp.fingerprint || st.PublicURL != opts.PublicURL {
		t.Errorf("state: %+v", st)
	}
	loaded, err := LoadState(dir)
	if err != nil || loaded.RelayID != st.RelayID {
		t.Fatalf("stored state: %+v %v", loaded, err)
	}
	secret, err := LoadSecret(dir)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, StateFile))
	if err != nil || strings.Contains(string(data), secret) {
		t.Errorf("relay.json holds the relay secret: %v", err)
	}
	_, ownFP, err := LoadOrCreateCert(dir, "127.0.0.1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	got, err := cp.relays.Get(ctx, cp.admin, "riyadh-1")
	if err != nil || got.Relay.TLSFingerprint != ownFP || got.Relay.URL != opts.PublicURL || got.Relay.Version != "0.2.0" {
		t.Errorf("registered relay: %+v %v", got.Relay, err)
	}

	again := opts
	again.Token = cp.relayToken("riyadh-2")
	if _, err := Register(ctx, again); !errors.Is(err, ErrAlreadyRegistered) {
		t.Errorf("second registration: %v", err)
	}
}

// relayDevice is a device's session on the relay node.
type relayDevice struct {
	t    *testing.T
	conn net.Conn
	in   chan relay.Frame
}

func dialNode(t *testing.T, n *Node, fingerprint string, ticket []byte) (*relayDevice, error) {
	t.Helper()
	tlsCfg, err := client.PinnedTLSConfig(fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := relay.Dial(ctx, "https://"+n.Addr(), tlsCfg, relay.EncodeTicket(ticket))
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { _ = conn.Close() })
	d := &relayDevice{t: t, conn: conn, in: make(chan relay.Frame, 64)}
	go func() {
		buf := make([]byte, relay.HeaderLen+relay.MaxPayload)
		for {
			f, err := relay.ReadFrame(conn, buf)
			if err != nil {
				close(d.in)
				return
			}
			if f.Type == relay.TypePing {
				continue
			}
			f.Payload = append([]byte(nil), f.Payload...)
			d.in <- f
		}
	}()
	return d, nil
}

func (d *relayDevice) send(dst relay.Key, payload []byte) {
	d.t.Helper()
	if err := relay.WriteFrame(d.conn, relay.Frame{Type: relay.TypeSend, Key: dst, Payload: payload}); err != nil {
		d.t.Fatalf("send: %v", err)
	}
}

func (d *relayDevice) recv() (relay.Frame, bool) {
	select {
	case f, ok := <-d.in:
		return f, ok
	case <-time.After(5 * time.Second):
		d.t.Fatal("no frame within 5s")
		return relay.Frame{}, false
	}
}

// handshake is a WireGuard handshake initiation as far as the relay
// looks: the message type and the length.
func handshake() []byte {
	p := make([]byte, 148)
	p[0] = 1
	return p
}

// TestNodeWithServer runs a registered relay node against a real
// control plane: it comes online, admits devices by the tickets in
// their netmaps, forwards between them, and when the server goes away
// keeps what it has and lets nobody new in.
func TestNodeWithServer(t *testing.T) {
	cp := newControlPlane(t)
	ctx, stop := context.WithCancel(context.Background())
	dir := filepath.Join(t.TempDir(), "relay")
	if _, err := Register(ctx, RegisterOptions{Server: cp.addr, Token: cp.relayToken("riyadh-1"), Fingerprint: cp.fingerprint,
		PublicURL: "https://127.0.0.1:8443", StateDir: dir}); err != nil {
		t.Fatal(err)
	}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	socket := filepath.Join(shortDir(t), "relay.sock")
	if err := CheckNotRunning(socket); err != nil {
		t.Fatalf("nobody runs yet: %v", err)
	}
	inst, err := AcquireInstance(socket, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = inst.Close() }()
	node, err := New(Options{StateDir: dir, Listen: "127.0.0.1:0", Grace: time.Minute, Instance: inst, Version: "0.2.0", Logger: quiet})
	if err != nil {
		t.Fatal(err)
	}
	if st := node.Status(); st.Name != "riyadh-1" || st.Link.Attached || st.Listen != "" || st.Link.Since != nil {
		t.Errorf("status before Run: %+v", st)
	}
	local := NewLocalClient(socket)
	if _, err := local.Status(ctx); err == nil {
		t.Error("the local socket answered before Run")
	}
	runErr := make(chan error, 1)
	go func() { runErr <- node.Run(ctx) }()
	t.Cleanup(func() {
		stop()
		select {
		case err := <-runErr:
			if err != nil {
				t.Errorf("Run: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("Run did not return")
		}
	})
	eventually(t, "the relay online at the server", func() bool {
		on, err := cp.relays.Online(context.Background())
		return err == nil && len(on) == 1 && node.Status().Link.Attached
	})
	_, nodeFP, err := LoadOrCreateCert(dir, "127.0.0.1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if st := node.Status(); st.Link.ServerVersion != "9.9.9" || st.Listen == "" {
		t.Errorf("status when attached: %+v", st)
	}
	// The same over the local socket, which only its owner may use, and
	// which makes this the one relay node on the host.
	if st, err := local.Status(ctx); err != nil || st.Name != "riyadh-1" || st.Version != "0.2.0" || !st.Link.Attached || st.Link.Since == nil || st.Listen != node.Addr() || st.StateDir != inst.StateDir() {
		t.Errorf("status over the socket: %+v %v", st, err)
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(socket); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("socket mode: %v %v", fi, err)
		}
	}
	if err := CheckNotRunning(socket); !errors.Is(err, ErrAlreadyRunning) {
		t.Errorf("CheckNotRunning next to a running node: %v", err)
	}
	if second, err := AcquireInstance(socket, filepath.Join(shortDir(t), "state")); !errors.Is(err, ErrAlreadyRunning) {
		_ = second.Close()
		t.Errorf("a second node on the same socket: %v", err)
	}
	if second, err := AcquireInstance(filepath.Join(shortDir(t), "other.sock"), dir); !errors.Is(err, ErrAlreadyRunning) {
		_ = second.Close()
		t.Errorf("a second node from the same state directory: %v", err)
	}
	// Another name for the directory is the same directory.
	if alias := filepath.Join(shortDir(t), "alias"); os.Symlink(dir, alias) == nil {
		if second, err := AcquireInstance(filepath.Join(shortDir(t), "other.sock"), alias); !errors.Is(err, ErrAlreadyRunning) {
			_ = second.Close()
			t.Errorf("a second node from a link to the state directory: %v", err)
		}
	}

	aliceID, aliceKey := cp.device("alice-laptop")
	bobID, bobKey := cp.device("bob-desktop")
	alice, err := dialNode(t, node, nodeFP, cp.ticket(aliceID))
	if err != nil {
		t.Fatal(err)
	}
	bob, err := dialNode(t, node, nodeFP, cp.ticket(bobID))
	if err != nil {
		t.Fatal(err)
	}
	// The upgrade is answered before the session is registered.
	eventually(t, "both sessions registered", func() bool { return node.srv.Connected(aliceKey) && node.srv.Connected(bobKey) })
	alice.send(bobKey, handshake())
	if f, ok := bob.recv(); !ok || f.Type != relay.TypeRecv || f.Key != aliceKey || len(f.Payload) != 148 {
		t.Fatalf("bob got %+v %v", f, ok)
	}
	eventually(t, "the relay counters", func() bool {
		st := node.Status()
		return st.Relay.Sessions == 2 && st.Relay.Frames > 0
	})

	// No ticket, no session: a node secret is none here, nor is a
	// ticket the server never issued.
	if _, err := dialNode(t, node, nodeFP, make([]byte, relay.TicketLen)); !errors.Is(err, relay.ErrUnauthorized) {
		t.Errorf("unknown ticket: %v", err)
	}

	// The server goes away. Sessions keep forwarding for the grace
	// period; a device that comes now is told to try again, not refused.
	late := cp.ticket(aliceID)
	cp.http.CloseClientConnections()
	cp.http.Close()
	eventually(t, "the link noticing the loss", func() bool { return !node.Status().Link.Attached })
	if st := node.Status(); st.Link.GraceLeft <= 0 || st.Link.GraceLeft > time.Minute {
		t.Errorf("grace left: %s", st.Link.GraceLeft)
	}
	bob.send(aliceKey, handshake())
	if f, ok := alice.recv(); !ok || f.Type != relay.TypeRecv || f.Key != bobKey {
		t.Fatalf("after the server left alice got %+v %v", f, ok)
	}
	if _, err := dialNode(t, node, nodeFP, late); err == nil || errors.Is(err, relay.ErrUnauthorized) || !strings.Contains(err.Error(), "503") {
		t.Errorf("admission without the server: %v", err)
	}

	// `relay down` over the socket stops the node, which ends its
	// sessions and gives the socket back.
	if err := local.Down(ctx); err != nil {
		t.Fatalf("down: %v", err)
	}
	if _, ok := alice.recv(); ok {
		t.Error("a session outlived the node")
	}
	eventually(t, "the socket free again", func() bool { return CheckNotRunning(socket) == nil })
	// The node stops listening a moment before it removes the socket.
	eventually(t, "the stopped node removing its socket", func() bool {
		_, err := os.Lstat(socket)
		return errors.Is(err, os.ErrNotExist)
	})
	if _, err := local.Status(ctx); !IsNotRunning(err) {
		t.Errorf("status of a stopped node is not \"not running\": %v", err)
	}
	if err := inst.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := AcquireInstance(socket, dir)
	if err != nil {
		t.Fatalf("the lock of a stopped node: %v", err)
	}
	_ = again.Close()
}

// TestLocalSocketPath: the node takes over a socket a dead node left
// behind and nothing else: a file at that path is somebody's, and it
// is neither removed nor served on. The socket is its owner's from the
// first moment, whatever the umask.
func TestLocalSocketPath(t *testing.T) {
	ctx := context.Background()
	dir := shortDir(t)
	status := func() Status { return Status{Name: "riyadh-1"} }

	file := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(file, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(shortDir(t), "state")
	inst, err := AcquireInstance(file, state)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openLocal(ctx, inst, status, func() {}); err == nil || !strings.Contains(err.Error(), "is not a socket") {
		t.Errorf("a regular file at the socket path: %v", err)
	}
	if data, err := os.ReadFile(file); err != nil || string(data) != "keep me" {
		t.Errorf("the file at the socket path was touched: %q %v", data, err)
	}
	_ = inst.Close()

	// A socket nobody listens on any more.
	socket := filepath.Join(dir, "relay.sock")
	var lc net.ListenConfig
	dead, err := lc.Listen(ctx, "unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	dead.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = dead.Close()
	if err := CheckNotRunning(socket); err != nil {
		t.Fatalf("a dead socket counts as running: %v", err)
	}
	inst, err = AcquireInstance(socket, state)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = inst.Close() }()
	stopped := make(chan struct{})
	api, err := openLocal(ctx, inst, status, func() { close(stopped) })
	if err != nil {
		t.Fatalf("over a stale socket: %v", err)
	}
	defer api.Close()
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(socket); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("socket mode: %v %v", fi, err)
		}
	}
	// Nothing but the socket and its lock is left next to it.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if strings.Join(names, " ") != "notes.txt notes.txt.lock relay.sock relay.sock.lock" {
		t.Errorf("socket directory holds %v", names)
	}
	client := NewLocalClient(socket)
	if st, err := client.Status(ctx); err != nil || st.Name != "riyadh-1" {
		t.Errorf("status over the socket: %+v %v", st, err)
	}
	// The stop is answered before it begins.
	if err := client.Down(ctx); err != nil {
		t.Errorf("down: %v", err)
	}
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Error("down did not reach the node")
	}

	// A socket in the state directory, whatever its name, does not
	// find the directory's lock where its own belongs.
	own := filepath.Join(shortDir(t), "state")
	for _, name := range []string{"relay", "relay.sock"} {
		inside, err := AcquireInstance(filepath.Join(own, name), own)
		if err != nil {
			t.Errorf("a socket named %s in the state directory: %v", name, err)
			continue
		}
		_ = inside.Close()
	}
	// The lock file's own name is refused before anything is created.
	fresh := filepath.Join(shortDir(t), "state")
	if taken, err := AcquireInstance(filepath.Join(fresh, LockFile), fresh); err == nil || !strings.Contains(err.Error(), "lock file") {
		_ = taken.Close()
		t.Errorf("a socket at the state directory's lock file: %v", err)
	}
	if _, err := os.Stat(fresh); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the refused socket path left a state directory: %v", err)
	}
	// Its name in other letters is the same file only where the file
	// system ignores case; there it is refused too, elsewhere it is a
	// name like any other.
	if other, err := AcquireInstance(filepath.Join(fresh, strings.ToUpper(LockFile)), fresh); err == nil {
		_ = other.Close()
	} else if !strings.Contains(err.Error(), "lock file") {
		t.Errorf("a socket named like the lock file in capitals: %v", err)
	}
	if dangling := filepath.Join(dir, "dangling"); os.Symlink(filepath.Join(dir, "nowhere"), dangling) == nil {
		if held, err := AcquireInstance(filepath.Join(dir, "spare.sock"), dangling); err == nil {
			_ = held.Close()
			t.Error("a link to a missing directory was locked under the link's name")
		}
	}
	if _, err := AcquireInstance("", state); err == nil {
		t.Error("an empty socket path was accepted")
	}
}

// shortDir is a temporary directory with a path short enough for a Unix
// socket; t.TempDir can exceed the limit on macOS.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "thawr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// TestNodeRunAgainAfterBindFailure: a node whose port was taken has
// lost nothing; once the port is free it runs and attaches.
func TestNodeRunAgainAfterBindFailure(t *testing.T) {
	cp := newControlPlane(t)
	dir := filepath.Join(t.TempDir(), "relay")
	if _, err := Register(context.Background(), RegisterOptions{Server: cp.addr, Token: cp.relayToken("riyadh-1"), Fingerprint: cp.fingerprint,
		PublicURL: "https://127.0.0.1:8443", StateDir: dir}); err != nil {
		t.Fatal(err)
	}
	taken, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // a test listener that only holds the port
	if err != nil {
		t.Fatal(err)
	}
	node, err := New(Options{StateDir: dir, Listen: taken.Addr().String(), Grace: time.Minute, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if err := node.Run(context.Background()); err == nil {
		t.Fatal("Run on a taken port returned no error")
	}
	_ = taken.Close()
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- node.Run(ctx) }()
	eventually(t, "the node attached on its second run", func() bool { return node.Status().Link.Attached })
	stop()
	if err := <-done; err != nil {
		t.Errorf("second Run: %v", err)
	}
	// It has served now; another Run would listen with a closed
	// connection to the server and admit nobody, so it is refused.
	if err := node.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "already served") {
		t.Errorf("Run on a node that has served: %v", err)
	}
}

func TestNewNeedsRegistration(t *testing.T) {
	if _, err := New(Options{StateDir: t.TempDir()}); !errors.Is(err, ErrNotRegistered) {
		t.Errorf("unregistered node: %v", err)
	}
}

// TestIsNotRunning: only a dial that found no listener says that no
// node runs.
func TestIsNotRunning(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := NewLocalClient(filepath.Join(shortDir(t), "missing.sock")).Status(ctx)
	if !IsNotRunning(err) {
		t.Errorf("a missing socket is not \"not running\": %v", err)
	}
	for name, err := range map[string]error{
		"no descriptors left": &net.OpError{Op: "dial", Net: "unix", Err: errors.New("too many open files")},
		"permission":          &net.OpError{Op: "dial", Net: "unix", Err: fs.ErrPermission},
		"read":                &net.OpError{Op: "read", Net: "unix", Err: fs.ErrNotExist},
		"none":                nil,
	} {
		if IsNotRunning(err) {
			t.Errorf("%s counts as \"not running\"", name)
		}
	}
}

// TestDownFromOtherStateDir: a stop that names a state directory stops
// only the node that runs from it. The node decides, so a node that
// took the socket a moment ago is not stopped for another's sake.
func TestDownFromOtherStateDir(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dir := shortDir(t)
	inst, err := AcquireInstance(filepath.Join(dir, "relay.sock"), filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = inst.Close() }()
	home := filepath.Join(dir, "state")
	stopped := make(chan struct{})
	local, err := openLocal(ctx, inst, func() Status { return Status{StateDir: home} }, func() { close(stopped) })
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	lc := NewLocalClient(inst.Socket())

	var other *OtherStateDirError
	if err := lc.DownFrom(ctx, filepath.Join(dir, "elsewhere")); !errors.As(err, &other) || other.StateDir != home {
		t.Fatalf("stop for another state directory: %v", err)
	}
	select {
	case <-stopped:
		t.Fatal("the node stopped for another state directory")
	case <-time.After(100 * time.Millisecond):
	}
	// Another name for the node's directory is its directory.
	name := home
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if alias := filepath.Join(dir, "alias"); os.Symlink(home, alias) == nil {
		name = alias
	}
	if err := lc.DownFrom(ctx, name); err != nil {
		t.Fatalf("stop for the node's own state directory: %v", err)
	}
	select {
	case <-stopped:
	case <-ctx.Done():
		t.Fatal("the node did not stop")
	}
}
