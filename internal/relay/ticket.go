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
	// Seq numbers the server's answers in the order it gave them; the
	// request id of spec 016. The report that a device has left names
	// the last answer it covers, so the server can tell it from one
	// that was overtaken by a new admission.
	Seq uint64
}

// Grant is an Admission the TicketHandler has recorded: the right to
// open one session for its device. It stops being worth anything when
// the server revokes the device.
type Grant struct {
	key Key
	rev uint64
}

// Key is the device the grant is for.
func (g Grant) Key() Key { return g.key }

// Admitter asks the server whether a ticket opens a session on this
// relay. It returns ErrTicketRefused for a ticket the server refused
// and any other error when no answer could be had; the relay node then
// lets nobody in, since it cannot check a ticket by itself.
//
// The server's answers, its visibility updates and its revocations
// arrive on one stream and mean what they mean in that order. An
// Admitter therefore hands each accepted Admission to
// TicketHandler.Grant from the goroutine that reads the stream, in
// line with the calls to Update and Revoke it makes for the messages
// around it, and returns the Grant it got. A Grant it cannot deliver,
// because the request stopped waiting, goes back with
// TicketHandler.Release.
type Admitter interface {
	Admit(ctx context.Context, ticket []byte) (Grant, error)
}

// TicketHandlerOptions tune a TicketHandler; zero values select the
// spec defaults.
type TicketHandlerOptions struct {
	// Timeout bounds the wait for the server's answer (AdmitTimeout).
	Timeout time.Duration
	// Closed is told when an admitted device's last session here has
	// ended, so the server stops sending updates for it. last is the
	// highest Admission.Seq among the admissions that ended with it: an
	// admission the server answered after that one is a new stay of the
	// device, which this report does not end. Nil does nothing.
	Closed func(key Key, last uint64)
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

	// admitted holds, per device, the grants that stand: from the
	// server's yes until their session has ended. A device that
	// reconnects overlaps with its old session, and what it may reach is
	// forgotten only when the last of them is gone. rev names one
	// uninterrupted stretch of being admitted; a revocation ends it, and
	// grants from before it open nothing and release nothing.
	mu       sync.Mutex
	admitted map[Key]*admittedKey
	lastRev  uint64
}

type admittedKey struct {
	rev  uint64
	live int
	// seq is the highest Admission.Seq granted in this stretch.
	seq uint64
}

// SetAdmitter supplies the Admitter after construction, for one that
// is built around the handler. It must be called before the handler
// serves.
func (h *TicketHandler) SetAdmitter(adm Admitter) { h.adm = adm }

// NewTicketHandler builds the handler. srv must have been built with
// vis as its Visibility, since admissions are recorded there. adm may
// be nil when it needs the handler to exist first; SetAdmitter supplies
// it before the handler serves a request.
func NewTicketHandler(srv *Server, vis *RemoteVisibility, adm Admitter, opts TicketHandlerOptions) *TicketHandler {
	if opts.Timeout <= 0 {
		opts.Timeout = AdmitTimeout
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	return &TicketHandler{srv: srv, vis: vis, adm: adm, opts: opts, log: opts.Logger, admitted: map[Key]*admittedKey{}}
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
	grant, err := h.adm.Admit(ctx, ticket)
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
	// From here the grant is this request's to give back.
	defer h.Release(grant)
	if !h.stands(grant) {
		// Revoked between the server's yes and now.
		http.Error(w, refused, http.StatusUnauthorized)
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
	conn, rw, err := hj.Hijack()
	if err != nil {
		http.Error(w, "hijack failed", http.StatusInternalServerError)
		return
	}
	defer func() { _ = conn.Close() }()
	if _, err := rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: " + Protocol + "\r\nConnection: Upgrade\r\n\r\n"); err != nil {
		return
	}
	if err := rw.Flush(); err != nil {
		return
	}
	// The request's context ends when the handler returns, not when the
	// hijacked connection does; the session lives until it is closed or
	// the relay stops. The grant is checked once more as the session is
	// registered, so a revocation finds it either refused or there.
	err = h.srv.ServeIf(context.WithoutCancel(r.Context()), BufferedConn(conn, rw.Reader), grant.key, func() bool { return h.stands(grant) })
	if err != nil {
		h.log.Debug("relay session ended with error", "peer", fingerprint(grant.key), "err", err)
	}
}

// Grant records the server's yes to a ticket: what the device may reach
// from now on, and one more session it may open. It is called in the
// order the server's messages arrive (see Admitter), so an Update or a
// Revoke that the server sent after this answer is applied after it,
// however long the request that asked takes to come back for the grant.
func (h *TicketHandler) Grant(adm Admission) Grant {
	h.mu.Lock()
	e := h.admitted[adm.Key]
	if e == nil {
		h.lastRev++
		e = &admittedKey{rev: h.lastRev}
		h.admitted[adm.Key] = e
	}
	e.live++
	e.seq = max(e.seq, adm.Seq)
	h.vis.Set(adm.Key, adm.Visible)
	g := Grant{key: adm.Key, rev: e.rev}
	h.mu.Unlock()
	h.srv.SetMaxBytesPerSecond(adm.MaxBytesPerSecond)
	return g
}

// stands reports whether the device has not been revoked since g was
// granted.
func (h *TicketHandler) stands(g Grant) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	e := h.admitted[g.key]
	return e != nil && e.rev == g.rev
}

// Release gives a grant back: its session has ended, or nobody came for
// it. What the device may reach is forgotten with its last grant; a
// newer one, from a device that reconnected, keeps the set it has. A
// grant from before a revocation gives back nothing.
func (h *TicketHandler) Release(g Grant) {
	h.mu.Lock()
	e := h.admitted[g.key]
	if e == nil || e.rev != g.rev {
		h.mu.Unlock()
		return
	}
	e.live--
	last, seq := e.live <= 0, e.seq
	if last {
		delete(h.admitted, g.key)
		h.vis.Drop(g.key)
	}
	h.mu.Unlock()
	if last && h.opts.Closed != nil {
		h.opts.Closed(g.key, seq)
	}
}

// Update replaces what an admitted device may reach, when the server
// says it changed. An update for a device that is not admitted here
// (its last session ended, or it was revoked) is dropped, so a late
// message cannot bring a forgotten key back.
func (h *TicketHandler) Update(key Key, visible []Key) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.admitted[key] == nil {
		return false
	}
	h.vis.Set(key, visible)
	return true
}

// Revoke ends key's sessions and forgets what it could reach: the
// server said the device is gone, rotated its key or lost its ticket.
// Every grant made so far for the key is void from here, including
// those whose session is not registered yet; the device is back only
// with a new answer from the server.
func (h *TicketHandler) Revoke(key Key) {
	h.mu.Lock()
	delete(h.admitted, key)
	h.vis.Drop(key)
	h.mu.Unlock()
	h.srv.Prune(func(k Key) bool { return k != key })
}

// RevokeAll ends every session and forgets every grant: the relay node
// has been without the server for longer than it vouches for what it
// last heard, or the server is back and knows none of the sessions from
// before. Devices return with their tickets.
func (h *TicketHandler) RevokeAll() {
	h.mu.Lock()
	h.admitted = map[Key]*admittedKey{}
	h.vis.Clear()
	h.mu.Unlock()
	h.srv.Prune(func(Key) bool { return false })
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
