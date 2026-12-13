package relaynode

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"math"
	"sync"
	"sync/atomic"
	"time"

	thawrv1 "github.com/sira-labs/thawr/internal/api/proto/thawr/v1"
	"github.com/sira-labs/thawr/internal/relay"
)

// DefaultGrace is how long a relay node keeps the sessions it has after
// losing the server (--server-grace, spec 016).
const DefaultGrace = 5 * time.Minute

// ErrServerAway is the Admitter's answer while no control stream is
// attached, or when the stream cannot take another question: the ticket
// was not checked, so the device is told to come back, not refused.
var ErrServerAway = errors.New("relaynode: the server cannot be asked")

// outboxSize bounds the events waiting for the stream. Admissions that
// do not fit are answered ErrServerAway; closed and absent reports that
// do not fit are dropped, which the server survives: it keeps sending
// updates nobody applies, and a destination is asked to join later.
const outboxSize = 256

// Stream is the relay's side of RelayControl.Attach. Send and Recv are
// each called from one goroutine; both fail once the context the
// stream was opened with is cancelled.
type Stream interface {
	Send(*thawrv1.RelayEvent) error
	Recv() (*thawrv1.RelayDirective, error)
}

// Connector opens the control stream. Cancelling ctx ends it.
type Connector func(ctx context.Context) (Stream, error)

// Sessions is what the link does to the relay's sessions as the
// server's messages arrive; relay.TicketHandler implements it.
type Sessions interface {
	Grant(relay.Admission) relay.Grant
	Release(relay.Grant)
	Update(key relay.Key, visible []relay.Key) bool
	Revoke(key relay.Key)
	RevokeAll()
}

// Hello is what the relay says about itself when it attaches.
type Hello struct {
	Version     string
	PublicURL   string
	Fingerprint string
}

// LinkOptions configure a Link. Connect, Sessions and Stats are
// required; zero durations select the spec defaults, except Grace,
// where zero means what it means on the command line: sessions end as
// soon as the server is lost.
type LinkOptions struct {
	Connect  Connector
	Sessions Sessions
	// Stats supplies the counters of every heartbeat.
	Stats func() relay.Stats
	Hello Hello
	// Grace is how long sessions outlive the server.
	Grace time.Duration
	// HeartbeatInterval is 10 s.
	HeartbeatInterval time.Duration
	// MinBackoff and MaxBackoff bound the wait between attempts to
	// attach (1 s, 60 s, as the relay client of spec 005).
	MinBackoff time.Duration
	MaxBackoff time.Duration
	// GraceCheck is how often the grace period is looked at (1 s).
	GraceCheck time.Duration
	Now        func() time.Time
	Logger     *slog.Logger
}

// LinkStatus is the state of the control link for `relay status`.
type LinkStatus struct {
	// Attached reports whether the server took the current stream.
	Attached bool `json:"attached"`
	// Since is when the link attached or, when it is not, lost the
	// server; nil before the first attachment.
	Since *time.Time `json:"since,omitempty"`
	// GraceLeft is how long the sessions from before the loss are still
	// kept; zero when attached or when none are kept. On the wire it is
	// GraceLeftSeconds, rounded up.
	GraceLeft        time.Duration `json:"-"`
	GraceLeftSeconds int64         `json:"grace_left_seconds"`
	ServerVersion    string        `json:"server_version,omitempty"`
}

type admitResult struct {
	grant relay.Grant
	err   error
}

// Link is the relay node's one connection to the server. It keeps the
// Attach stream up, asks the server about every ticket, applies what
// the server says about admitted devices in the order it says it, and
// ends every session when the server has been away for longer than the
// grace period.
//
// It implements relay.Admitter. While the server is away nobody new is
// let in, since a ticket cannot be checked here. When the server is
// back it knows none of the sessions from before, so they are ended and
// their devices return with their tickets: a session the server does
// not know would never be updated or revoked.
type Link struct {
	opts LinkOptions
	log  *slog.Logger

	// out is the current stream's outbox, nil between streams. It is
	// read without mu because the relay reports absences from inside
	// its own locks.
	out atomic.Pointer[chan *thawrv1.RelayEvent]

	mu       sync.Mutex
	attached bool
	// holding is set while sessions admitted over a lost stream are
	// kept for the grace period.
	holding bool
	since   time.Time
	version string
	nextID  uint64
	pending map[uint64]chan admitResult
}

// NewLink builds a link; Run starts it.
func NewLink(opts LinkOptions) (*Link, error) {
	if opts.Connect == nil || opts.Sessions == nil || opts.Stats == nil {
		return nil, errors.New("relaynode: a link needs Connect, Sessions and Stats")
	}
	if opts.Grace < 0 {
		return nil, errors.New("relaynode: the grace period must not be negative")
	}
	if opts.HeartbeatInterval <= 0 {
		opts.HeartbeatInterval = 10 * time.Second
	}
	if opts.MinBackoff <= 0 {
		opts.MinBackoff = time.Second
	}
	if opts.MaxBackoff <= 0 {
		opts.MaxBackoff = 60 * time.Second
	}
	if opts.MinBackoff > opts.MaxBackoff {
		return nil, errors.New("relaynode: the shortest wait between attempts must not exceed the longest")
	}
	if opts.GraceCheck <= 0 {
		opts.GraceCheck = time.Second
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	return &Link{opts: opts, log: opts.Logger, pending: map[uint64]chan admitResult{}}, nil
}

// Run keeps the link attached until ctx is done, reconnecting with
// backoff. On return every session is ended.
func (l *Link) Run(ctx context.Context) {
	graceDone := make(chan struct{})
	go func() {
		defer close(graceDone)
		ticker := time.NewTicker(l.opts.GraceCheck)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				l.checkGrace()
			}
		}
	}()
	attempt := 0
	for ctx.Err() == nil {
		attached, err := l.session(ctx)
		if ctx.Err() != nil {
			break
		}
		if attached {
			attempt = 0
		}
		attempt++
		delay := backoff(attempt, l.opts.MinBackoff, l.opts.MaxBackoff)
		l.log.Warn("relay: control link down", "err", err, "retry_in", delay.Round(time.Millisecond).String())
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
		timer.Stop()
	}
	<-graceDone
	l.mu.Lock()
	l.holding = false
	l.opts.Sessions.RevokeAll()
	l.mu.Unlock()
}

// session runs one stream from hello to its end. It reports whether the
// server took it.
func (l *Link) session(parent context.Context) (bool, error) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	stream, err := l.opts.Connect(ctx)
	if err != nil {
		return false, err
	}
	hello := &thawrv1.RelayEvent{Event: &thawrv1.RelayEvent_Hello{Hello: &thawrv1.RelayHello{
		Version: l.opts.Hello.Version, PublicUrl: l.opts.Hello.PublicURL, TlsFingerprint: l.opts.Hello.Fingerprint}}}
	if err := stream.Send(hello); err != nil {
		return false, err
	}
	out := make(chan *thawrv1.RelayEvent, outboxSize)
	l.out.Store(&out)
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		// A stream that cannot be written to is over for the reader too.
		defer cancel()
		l.write(ctx, stream, out)
	}()
	attached := false
	for {
		d, rerr := stream.Recv()
		if rerr != nil {
			err = rerr
			break
		}
		if l.handle(d) {
			attached = true
		}
	}
	cancel()
	<-writerDone
	l.lost(parent.Err() != nil)
	return attached, err
}

// write sends queued events and a heartbeat every interval.
func (l *Link) write(ctx context.Context, stream Stream, out <-chan *thawrv1.RelayEvent) {
	ticker := time.NewTicker(l.opts.HeartbeatInterval)
	defer ticker.Stop()
	for {
		var ev *thawrv1.RelayEvent
		select {
		case <-ctx.Done():
			return
		case ev = <-out:
		case <-ticker.C:
			st := l.opts.Stats()
			ev = &thawrv1.RelayEvent{Event: &thawrv1.RelayEvent_Heartbeat{Heartbeat: &thawrv1.RelayHeartbeat{
				Sessions: uint32(min(max(st.Sessions, 0), math.MaxUint32)),
				Frames:   st.Frames, Bytes: st.Bytes, Drops: st.Drops}}}
		}
		if err := stream.Send(ev); err != nil {
			return
		}
	}
}

// enqueue hands ev to the current stream without waiting.
func (l *Link) enqueue(ev *thawrv1.RelayEvent) bool {
	out := l.out.Load()
	if out == nil {
		return false
	}
	select {
	case *out <- ev:
		return true
	default:
		return false
	}
}

// handle applies one directive, in the order the stream delivers them.
// It reports whether the directive was the server's answer to hello.
func (l *Link) handle(d *thawrv1.RelayDirective) bool {
	switch v := d.GetDirective().(type) {
	case *thawrv1.RelayDirective_Attached:
		l.mu.Lock()
		// The server starts this stream knowing no session. Whatever
		// was kept from the last one ends here, before the first new
		// admission can be answered.
		l.opts.Sessions.RevokeAll()
		first := !l.attached
		l.attached, l.holding = true, false
		l.since, l.version = l.opts.Now(), v.Attached.GetServerVersion()
		l.mu.Unlock()
		if first {
			l.log.Info("relay: attached to the server", "server_version", v.Attached.GetServerVersion())
		}
		return true
	case *thawrv1.RelayDirective_Admitted:
		l.admitted(v.Admitted)
	case *thawrv1.RelayDirective_Refused:
		l.mu.Lock()
		if ch, ok := l.pending[v.Refused.GetRequestId()]; ok {
			delete(l.pending, v.Refused.GetRequestId())
			ch <- admitResult{err: relay.ErrTicketRefused}
		}
		l.mu.Unlock()
	case *thawrv1.RelayDirective_Visibility:
		key, ok := toKey(v.Visibility.GetPeerKey())
		if !ok {
			l.log.Warn("relay: visibility update without a usable key dropped")
			break
		}
		visible, ok := toKeys(v.Visibility.GetVisibleKeys())
		if !ok {
			// What the device may reach now is unknown, and what it could
			// reach before no longer holds: its sessions end and it comes
			// back with its ticket.
			l.log.Warn("relay: visibility update with an unreadable key; the device's sessions are closed")
			l.opts.Sessions.Revoke(key)
			break
		}
		l.opts.Sessions.Update(key, visible)
	case *thawrv1.RelayDirective_Revoke:
		key, ok := toKey(v.Revoke.GetPeerKey())
		if !ok {
			l.log.Warn("relay: revocation without a usable key dropped")
			break
		}
		l.opts.Sessions.Revoke(key)
	}
	return false
}

// admitted records the server's yes and hands the grant to the request
// that asked, or gives it back when that request stopped waiting.
func (l *Link) admitted(a *thawrv1.RelayAdmitted) {
	id := a.GetRequestId()
	key, ok := toKey(a.GetPeerKey())
	visible, visOK := toKeys(a.GetVisibleKeys())
	l.mu.Lock()
	ch, waiting := l.pending[id]
	delete(l.pending, id)
	if !ok || !visOK {
		// A yes that cannot be read opens nothing, and it is no refusal
		// either: the device keeps its ticket and tries again.
		if ok {
			// The answer would have replaced what the device may reach.
			// Sessions it already has rest on a set that is no longer
			// known to hold, so they end, as for an unreadable update,
			// and before the request that asked hears of it.
			l.opts.Sessions.Revoke(key)
		}
		if waiting {
			ch <- admitResult{err: ErrServerAway}
		}
		l.mu.Unlock()
		l.log.Warn("relay: the server's answer to a ticket names a key that cannot be read")
		return
	}
	grant := l.opts.Sessions.Grant(relay.Admission{Key: key, Visible: visible, Seq: id,
		MaxBytesPerSecond: int(min(a.GetMaxBytesPerSecond(), uint64(math.MaxInt)))})
	if waiting {
		ch <- admitResult{grant: grant}
	}
	l.mu.Unlock()
	if !waiting {
		// The server counts this device as here; giving the grant back
		// tells it otherwise unless another session of the device stands.
		l.opts.Sessions.Release(grant)
	}
}

// Admit implements relay.Admitter: it asks the server about ticket and
// waits for the answer, which the stream's reader has already recorded
// when it arrives here.
func (l *Link) Admit(ctx context.Context, ticket []byte) (relay.Grant, error) {
	ch := make(chan admitResult, 1)
	l.mu.Lock()
	if !l.attached {
		l.mu.Unlock()
		return relay.Grant{}, ErrServerAway
	}
	// The id is taken and the question queued in one step, so questions
	// reach the server in the order of their ids: a closed report names
	// the last id it covers, and the server reads every earlier id as
	// covered. Queueing never waits.
	l.nextID++
	id := l.nextID
	if !l.enqueue(&thawrv1.RelayEvent{Event: &thawrv1.RelayEvent_Admit{Admit: &thawrv1.RelayAdmit{RequestId: id, Ticket: ticket}}}) {
		l.mu.Unlock()
		return relay.Grant{}, ErrServerAway
	}
	l.pending[id] = ch
	l.mu.Unlock()
	select {
	case res := <-ch:
		return res.grant, res.err
	case <-ctx.Done():
		if res, answered := l.giveUp(id, ch); answered {
			return res.grant, res.err
		}
		return relay.Grant{}, ctx.Err()
	}
}

// giveUp withdraws a question. If the answer got there first it is
// returned instead, so a grant is never left with nobody holding it.
func (l *Link) giveUp(id uint64, ch chan admitResult) (admitResult, bool) {
	l.mu.Lock()
	_, open := l.pending[id]
	delete(l.pending, id)
	l.mu.Unlock()
	if open {
		return admitResult{}, false
	}
	// Whoever removed the entry put the answer in ch under the lock.
	return <-ch, true
}

// lost runs when a stream has ended: nobody waits for an answer any
// more, and the sessions the server vouched for start their grace
// period, or end at once when there is none.
func (l *Link) lost(stopping bool) {
	l.out.Store(nil)
	l.mu.Lock()
	defer l.mu.Unlock()
	for id, ch := range l.pending {
		delete(l.pending, id)
		ch <- admitResult{err: ErrServerAway}
	}
	if !l.attached {
		return
	}
	l.attached = false
	l.since = l.opts.Now()
	if l.opts.Grace <= 0 {
		l.opts.Sessions.RevokeAll()
		return
	}
	l.holding = true
	if stopping {
		// The link itself is going down; Run ends the sessions next.
		return
	}
	l.log.Warn("relay: server lost; sessions are kept for the grace period", "grace", l.opts.Grace.String())
}

// checkGrace ends every kept session once the server has been away for
// the grace period.
func (l *Link) checkGrace() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.holding || l.opts.Now().Sub(l.since) < l.opts.Grace {
		return
	}
	l.holding = false
	l.opts.Sessions.RevokeAll()
	l.log.Warn("relay: the server stayed away past the grace period; every session is closed")
}

// Closed tells the server that a device's last session here has ended,
// and which of its answers was the last that session rested on; it is
// the Closed hook of the relay.TicketHandler.
func (l *Link) Closed(key relay.Key, last uint64) {
	l.enqueue(&thawrv1.RelayEvent{Event: &thawrv1.RelayEvent_Closed{Closed: &thawrv1.RelayClosed{PeerKey: key[:], RequestId: last}}})
}

// Absent tells the server that src sent to dst, a peer it may reach
// that has no session here; it is the Absent hook of the relay.Server.
func (l *Link) Absent(src, dst relay.Key) {
	l.enqueue(&thawrv1.RelayEvent{Event: &thawrv1.RelayEvent_Absent{Absent: &thawrv1.RelayAbsent{Src: src[:], Dst: dst[:]}}})
}

// Status reports the link's state.
func (l *Link) Status() LinkStatus {
	l.mu.Lock()
	defer l.mu.Unlock()
	st := LinkStatus{Attached: l.attached, ServerVersion: l.version}
	if !l.since.IsZero() {
		since := l.since
		st.Since = &since
	}
	if l.holding {
		st.GraceLeft = max(l.opts.Grace-l.opts.Now().Sub(l.since), 0)
		// Rounded up without adding to the duration, which may be as
		// large as a duration gets.
		st.GraceLeftSeconds = int64(st.GraceLeft / time.Second)
		if st.GraceLeft%time.Second != 0 {
			st.GraceLeftSeconds++
		}
	}
	return st
}

func toKey(b []byte) (relay.Key, bool) {
	var k relay.Key
	if len(b) != len(k) {
		return k, false
	}
	copy(k[:], b)
	return k, true
}

// toKeys reads a list of keys. One entry that is no key spoils the
// list: the server meant something this relay cannot apply.
func toKeys(list [][]byte) ([]relay.Key, bool) {
	keys := make([]relay.Key, 0, len(list))
	for _, b := range list {
		k, ok := toKey(b)
		if !ok {
			return nil, false
		}
		keys = append(keys, k)
	}
	return keys, true
}

// backoff is exponential from minDelay with ±20 % jitter, capped at
// maxDelay.
func backoff(attempt int, minDelay, maxDelay time.Duration) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	d := math.Min(float64(minDelay)*math.Pow(2, float64(attempt-1)), float64(maxDelay))
	var b [1]byte
	_, _ = rand.Read(b[:])
	d *= 1 + (float64(b[0])/255-0.5)*0.4
	return time.Duration(math.Max(float64(minDelay), math.Min(d, float64(maxDelay))))
}
