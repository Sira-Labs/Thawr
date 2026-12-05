package relay

import (
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
)

// TicketLen is the length of a relay ticket in bytes (spec 016).
const TicketLen = 32

// AdmitTimeout is how long a relay node waits for the server's answer
// to a ticket before it tells the device to come back later.
const AdmitTimeout = 5 * time.Second

// ErrTicketRefused is an Admitter's answer for a ticket that opens
// nothing here: unknown, expired, issued for another relay, or its
// device gone. The reasons are not told apart, to the device either.
var ErrTicketRefused = errors.New("relay: ticket refused")

// Admission is the server's answer to a ticket it accepts.
type Admission struct {
	// Key is the device's WireGuard public key, the name of its
	// session.
	Key Key
	// Visible are the keys the device may send to.
	Visible []Key
	// MaxBytesPerSecond is the server's relay.max_bytes_per_second; 0
	// is unlimited.
	MaxBytesPerSecond int
}

// Admitter asks the server whether a ticket opens a session on this
// relay. It returns ErrTicketRefused for a ticket the server refused
// and any other error when no answer could be had; the relay node then
// lets nobody in, since it cannot check a ticket by itself.
type Admitter interface {
	Admit(ctx context.Context, ticket []byte) (Admission, error)
}

// TicketHandlerOptions tune a TicketHandler; zero values select the
// spec defaults.
type TicketHandlerOptions struct {
	// Timeout bounds the wait for the server's answer (AdmitTimeout).
	Timeout time.Duration
	// Closed is told when an admitted device's last session here has
	// ended, so the server stops sending updates for it. Nil does
	// nothing.
	Closed func(Key)
	Logger *slog.Logger
}

// TicketHandler serves GET /relay on a standalone relay node. A device
// presents the ticket the server put in its netmap; the handler has the
// server check it and only then upgrades the connection to the frame
// stream of spec 005. Anything else is refused before a frame is read,
// and a node secret presented here is just a ticket that opens nothing.
type TicketHandler struct {
	srv  *Server
	vis  *RemoteVisibility
	adm  Admitter
	opts TicketHandlerOptions
	log  *slog.Logger

	// admitted counts, per device, the requests that hold an admission:
	// from the server's yes until their session has ended. A device
	// that reconnects overlaps with its old session, and what it may
	// reach is forgotten only when the last of them is gone.
	mu       sync.Mutex
	admitted map[Key]int
}

// NewTicketHandler builds the handler. srv must have been built with
// vis as its Visibility, since admissions are recorded there.
func NewTicketHandler(srv *Server, vis *RemoteVisibility, adm Admitter, opts TicketHandlerOptions) *TicketHandler {
	if opts.Timeout <= 0 {
		opts.Timeout = AdmitTimeout
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	return &TicketHandler{srv: srv, vis: vis, adm: adm, opts: opts, log: opts.Logger, admitted: map[Key]int{}}
}

// EncodeTicket is the form a ticket takes in the Authorization header:
// base64url without padding.
func EncodeTicket(ticket []byte) string {
	return base64.RawURLEncoding.EncodeToString(ticket)
}

// decodeTicket reads a bearer credential as a ticket. Anything that is
// not exactly a ticket's length is no ticket.
func decodeTicket(bearer string) ([]byte, bool) {
	if len(bearer) != base64.RawURLEncoding.EncodedLen(TicketLen) {
		return nil, false
	}
	ticket, err := base64.RawURLEncoding.DecodeString(bearer)
	if err != nil || len(ticket) != TicketLen {
		return nil, false
	}
	return ticket, true
}

func (h *TicketHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// The ticket comes first: a caller without one learns nothing about
	// the upgrade, whatever headers it sent, and the answer is the same
	// for every way a credential can be wrong.
	const refused = "ticket required"
	bearer, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		http.Error(w, refused, http.StatusUnauthorized)
		return
	}
	ticket, ok := decodeTicket(bearer)
	if !ok {
		http.Error(w, refused, http.StatusUnauthorized)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.opts.Timeout)
	adm, err := h.adm.Admit(ctx, ticket)
	cancel()
	if errors.Is(err, ErrTicketRefused) {
		http.Error(w, refused, http.StatusUnauthorized)
		return
	}
	if err != nil {
		// No answer is not a refusal: the device keeps its ticket and
		// uses the server's relay meanwhile.
		h.log.Warn("relay: ticket could not be checked", "err", err)
		w.Header().Set("Retry-After", "5")
		http.Error(w, "the server did not answer; try again", http.StatusServiceUnavailable)
		return
	}
	if !strings.EqualFold(r.Header.Get("Upgrade"), Protocol) || !headerHasToken(r.Header, "Connection", "upgrade") {
		w.Header().Set("Upgrade", Protocol)
		http.Error(w, "upgrade to "+Protocol+" required", http.StatusUpgradeRequired)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "connection cannot be upgraded", http.StatusInternalServerError)
		return
	}
	// Recorded before the session exists, so its first frame is already
	// judged by what the server said.
	h.hold(adm)
	conn, rw, err := hj.Hijack()
	if err != nil {
		h.release(adm.Key)
		http.Error(w, "hijack failed", http.StatusInternalServerError)
		return
	}
	defer func() { _ = conn.Close() }()
	if _, err := rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: " + Protocol + "\r\nConnection: Upgrade\r\n\r\n"); err != nil {
		h.release(adm.Key)
		return
	}
	if err := rw.Flush(); err != nil {
		h.release(adm.Key)
		return
	}
	// The request's context ends when the handler returns, not when the
	// hijacked connection does; the session lives until it is closed or
	// the relay stops.
	if err := h.srv.Serve(context.WithoutCancel(r.Context()), BufferedConn(conn, rw.Reader), adm.Key); err != nil {
		h.log.Debug("relay session ended with error", "peer", fingerprint(adm.Key), "err", err)
	}
	h.release(adm.Key)
}

// hold records an admission and what the device may reach.
func (h *TicketHandler) hold(adm Admission) {
	h.mu.Lock()
	h.admitted[adm.Key]++
	h.vis.Set(adm.Key, adm.Visible)
	h.mu.Unlock()
	h.srv.SetMaxBytesPerSecond(adm.MaxBytesPerSecond)
}

// release gives an admission back when its session has ended. What the
// device may reach is forgotten with its last admission; a newer one,
// from a device that reconnected, keeps the set it was admitted with.
func (h *TicketHandler) release(key Key) {
	h.mu.Lock()
	h.admitted[key]--
	last := h.admitted[key] <= 0
	if last {
		delete(h.admitted, key)
		h.vis.Drop(key)
	}
	h.mu.Unlock()
	if last && h.opts.Closed != nil {
		h.opts.Closed(key)
	}
}

// Update replaces what an admitted device may reach, when the server
// says it changed. An update for a device that holds no admission here
// (its session just ended, or it was revoked) is dropped, so a late
// message cannot bring a forgotten key back.
func (h *TicketHandler) Update(key Key, visible []Key) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.admitted[key] <= 0 {
		return false
	}
	h.vis.Set(key, visible)
	return true
}

// Revoke ends key's session and forgets what it could reach: the server
// said the device is gone, rotated its key or lost its ticket.
func (h *TicketHandler) Revoke(key Key) {
	h.mu.Lock()
	h.vis.Drop(key)
	h.mu.Unlock()
	h.srv.Prune(func(k Key) bool { return k != key })
}

// headerHasToken reports whether a comma-separated header lists token.
func headerHasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}
