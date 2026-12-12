package relaynode

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	thawrv1 "github.com/sira-labs/thawr/internal/api/proto/thawr/v1"
	"github.com/sira-labs/thawr/internal/relay"
)

// fakeStream is one Attach stream whose server side the test plays.
type fakeStream struct {
	ctx        context.Context
	events     chan *thawrv1.RelayEvent
	directives chan *thawrv1.RelayDirective
	fail       chan error
}

func newFakeStream(ctx context.Context) *fakeStream {
	return &fakeStream{ctx: ctx, events: make(chan *thawrv1.RelayEvent, 64), directives: make(chan *thawrv1.RelayDirective, 64), fail: make(chan error, 1)}
}

func (f *fakeStream) Send(ev *thawrv1.RelayEvent) error {
	select {
	case f.events <- ev:
		return nil
	case <-f.ctx.Done():
		return f.ctx.Err()
	}
}

func (f *fakeStream) Recv() (*thawrv1.RelayDirective, error) {
	// Directives queued before the stream fails are still delivered.
	select {
	case d := <-f.directives:
		return d, nil
	default:
	}
	select {
	case d := <-f.directives:
		return d, nil
	case err := <-f.fail:
		return nil, err
	case <-f.ctx.Done():
		return nil, f.ctx.Err()
	}
}

// fakeSessions records what the link does to the relay's sessions.
type fakeSessions struct {
	mu    sync.Mutex
	calls []string
	real  *relay.TicketHandler
}

func (s *fakeSessions) record(format string, args ...any) {
	s.mu.Lock()
	s.calls = append(s.calls, fmt.Sprintf(format, args...))
	s.mu.Unlock()
}

func (s *fakeSessions) log() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.calls, " ")
}

func (s *fakeSessions) Grant(adm relay.Admission) relay.Grant {
	s.record("grant:%x:%d:%d", adm.Key[:2], len(adm.Visible), adm.MaxBytesPerSecond)
	return s.real.Grant(adm)
}

func (s *fakeSessions) Release(g relay.Grant) {
	key := g.Key()
	s.record("release:%x", key[:2])
	s.real.Release(g)
}

func (s *fakeSessions) Update(key relay.Key, visible []relay.Key) bool {
	s.record("update:%x:%d", key[:2], len(visible))
	return s.real.Update(key, visible)
}

func (s *fakeSessions) Revoke(key relay.Key) {
	s.record("revoke:%x", key[:2])
	s.real.Revoke(key)
}

func (s *fakeSessions) RevokeAll() {
	s.record("revoke-all")
	s.real.RevokeAll()
}

type linkEnv struct {
	t        *testing.T
	link     *Link
	sessions *fakeSessions
	vis      *relay.RemoteVisibility
	streams  chan *fakeStream
	mu       sync.Mutex
	now      time.Time
}

func (e *linkEnv) clock() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.now
}

func (e *linkEnv) advance(d time.Duration) {
	e.mu.Lock()
	e.now = e.now.Add(d)
	e.mu.Unlock()
}

func newLinkEnv(t *testing.T, grace time.Duration, tune func(*LinkOptions)) *linkEnv {
	t.Helper()
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	vis := relay.NewRemoteVisibility()
	srv := relay.NewServer(vis, relay.ServerOptions{Logger: quiet})
	t.Cleanup(srv.Close)
	e := &linkEnv{t: t, vis: vis, streams: make(chan *fakeStream, 8), now: time.Unix(1_800_000_000, 0)}
	opts := LinkOptions{
		Connect: func(ctx context.Context) (Stream, error) {
			s := newFakeStream(ctx)
			e.streams <- s
			return s, nil
		},
		Stats:             func() relay.Stats { return relay.Stats{Sessions: 3, Frames: 7, Bytes: 900, Drops: 1} },
		Hello:             Hello{Version: "0.2.0", PublicURL: "https://relay.example:443", Fingerprint: "sha256:" + strings.Repeat("ab", 32)},
		Grace:             grace,
		HeartbeatInterval: time.Hour,
		Now:               e.clock,
		Logger:            quiet,
	}
	if tune != nil {
		tune(&opts)
	}
	e.sessions = &fakeSessions{}
	opts.Sessions = e.sessions
	link, err := NewLink(opts)
	if err != nil {
		t.Fatal(err)
	}
	e.link = link
	e.sessions.real = relay.NewTicketHandler(srv, vis, link, relay.TicketHandlerOptions{Logger: quiet, Closed: link.Closed})
	return e
}

// open runs one stream of the link and returns it after hello; done
// yields the stream's end.
func (e *linkEnv) open(ctx context.Context) (*fakeStream, <-chan error) {
	e.t.Helper()
	done := make(chan error, 1)
	go func() {
		_, err := e.link.session(ctx)
		done <- err
	}()
	s := e.stream()
	hello := e.event(s).GetHello()
	if hello == nil || hello.GetVersion() != "0.2.0" || hello.GetPublicUrl() != "https://relay.example:443" || !strings.HasPrefix(hello.GetTlsFingerprint(), "sha256:") {
		e.t.Fatalf("the first event is %v, want hello", hello)
	}
	return s, done
}

// attach opens a stream and has the server take it.
func (e *linkEnv) attach(ctx context.Context) (*fakeStream, <-chan error) {
	e.t.Helper()
	s, done := e.open(ctx)
	s.directives <- &thawrv1.RelayDirective{Directive: &thawrv1.RelayDirective_Attached{Attached: &thawrv1.RelayAttached{ServerVersion: "9.9.9"}}}
	e.eventually("attached", func() bool { return e.link.Status().Attached })
	return s, done
}

// stream returns the next stream the link opened.
func (e *linkEnv) stream() *fakeStream {
	e.t.Helper()
	select {
	case s := <-e.streams:
		return s
	case <-time.After(3 * time.Second):
		e.t.Fatal("the link opened no stream")
		return nil
	}
}

func (e *linkEnv) event(s *fakeStream) *thawrv1.RelayEvent {
	e.t.Helper()
	select {
	case ev := <-s.events:
		return ev
	case <-time.After(3 * time.Second):
		e.t.Fatal("no event from the link")
		return nil
	}
}

func (e *linkEnv) eventually(what string, ok func() bool) {
	e.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			e.t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

type admitOutcome struct {
	grant relay.Grant
	err   error
}

// ask sends a ticket through Admit and returns the server's view of the
// question and the channel the answer arrives on.
func (e *linkEnv) ask(ctx context.Context, s *fakeStream) (*thawrv1.RelayAdmit, <-chan admitOutcome) {
	e.t.Helper()
	ticket := make([]byte, relay.TicketLen)
	if _, err := rand.Read(ticket); err != nil {
		e.t.Fatal(err)
	}
	out := make(chan admitOutcome, 1)
	go func() {
		g, err := e.link.Admit(ctx, ticket)
		out <- admitOutcome{g, err}
	}()
	admit := e.event(s).GetAdmit()
	if admit == nil || string(admit.GetTicket()) != string(ticket) {
		e.t.Fatal("the link did not pass the ticket to the server")
	}
	return admit, out
}

func (e *linkEnv) outcome(ch <-chan admitOutcome) admitOutcome {
	e.t.Helper()
	select {
	case o := <-ch:
		return o
	case <-time.After(3 * time.Second):
		e.t.Fatal("Admit did not return")
		return admitOutcome{}
	}
}

func testKey(t *testing.T) relay.Key {
	t.Helper()
	var k relay.Key
	if _, err := rand.Read(k[:]); err != nil {
		t.Fatal(err)
	}
	return k
}

func admittedDirective(id uint64, key relay.Key, visible ...relay.Key) *thawrv1.RelayDirective {
	keys := make([][]byte, 0, len(visible))
	for _, k := range visible {
		keys = append(keys, k[:])
	}
	return &thawrv1.RelayDirective{Directive: &thawrv1.RelayDirective_Admitted{Admitted: &thawrv1.RelayAdmitted{
		RequestId: id, PeerKey: key[:], VisibleKeys: keys, MaxBytesPerSecond: 4096}}}
}

func TestNewLinkValidates(t *testing.T) {
	if _, err := NewLink(LinkOptions{}); err == nil {
		t.Error("a link without collaborators was built")
	}
	e := newLinkEnv(t, time.Minute, nil)
	opts := e.link.opts
	opts.Grace = -time.Second
	if _, err := NewLink(opts); err == nil {
		t.Error("a negative grace period was accepted")
	}
	opts = e.link.opts
	opts.MinBackoff, opts.MaxBackoff = 2*time.Second, time.Second
	if _, err := NewLink(opts); err == nil {
		t.Error("a shortest wait above the longest was accepted")
	}
	opts.MaxBackoff = opts.MinBackoff
	if _, err := NewLink(opts); err != nil {
		t.Errorf("equal bounds: %v", err)
	}
}

// TestLinkAdmit: nobody is admitted before the server took the stream;
// after that the server's yes becomes a grant and its no a refusal.
func TestLinkAdmit(t *testing.T) {
	e := newLinkEnv(t, time.Minute, nil)
	ctx := t.Context()
	s, _ := e.open(ctx)
	if _, err := e.link.Admit(ctx, make([]byte, relay.TicketLen)); !errors.Is(err, ErrServerAway) {
		t.Fatalf("admission before the server answered hello: %v", err)
	}
	s.directives <- &thawrv1.RelayDirective{Directive: &thawrv1.RelayDirective_Attached{Attached: &thawrv1.RelayAttached{ServerVersion: "9.9.9"}}}
	e.eventually("attached", func() bool { return e.link.Status().Attached })
	if st := e.link.Status(); st.ServerVersion != "9.9.9" || st.Since == nil || !st.Since.Equal(e.clock()) || st.GraceLeft != 0 || st.GraceLeftSeconds != 0 {
		t.Errorf("status after attaching: %+v", st)
	}

	alice, bob := testKey(t), testKey(t)
	q, ans := e.ask(ctx, s)
	s.directives <- admittedDirective(q.GetRequestId(), alice, bob)
	first := e.outcome(ans)
	if first.err != nil || first.grant.Key() != alice {
		t.Fatalf("admitted: %+v", first)
	}
	if ok, _ := e.vis.Visible(ctx, alice, bob); !ok {
		t.Error("the admitted device cannot reach the key the server named")
	}

	q2, ans := e.ask(ctx, s)
	if q2.GetRequestId() == q.GetRequestId() {
		t.Error("two questions share a request id")
	}
	s.directives <- &thawrv1.RelayDirective{Directive: &thawrv1.RelayDirective_Refused{Refused: &thawrv1.RelayRefused{RequestId: q2.GetRequestId()}}}
	if o := e.outcome(ans); !errors.Is(o.err, relay.ErrTicketRefused) {
		t.Errorf("refused: %+v", o)
	}

	// A yes that cannot be read opens nothing, and is no refusal: the
	// device is told to come back. Nothing of it is applied.
	carol := testKey(t)
	for name, unreadable := range map[string]*thawrv1.RelayAdmitted{
		"no device key":           {PeerKey: []byte("short")},
		"a visible key too short": {PeerKey: carol[:], VisibleKeys: [][]byte{bob[:], []byte("short")}},
	} {
		q3, ans := e.ask(ctx, s)
		unreadable.RequestId = q3.GetRequestId()
		s.directives <- &thawrv1.RelayDirective{Directive: &thawrv1.RelayDirective_Admitted{Admitted: unreadable}}
		if o := e.outcome(ans); !errors.Is(o.err, ErrServerAway) {
			t.Errorf("%s: %+v", name, o)
		}
	}
	if e.vis.Known(carol) {
		t.Error("an answer with an unreadable key was applied in part")
	}
	// The same for a device that is already here: the answer would have
	// replaced what it may reach, so the session it has ends with it.
	dave := testKey(t)
	q4, ans := e.ask(ctx, s)
	s.directives <- admittedDirective(q4.GetRequestId(), dave, bob)
	if o := e.outcome(ans); o.err != nil || !e.vis.Known(dave) {
		t.Fatalf("dave admitted: %+v", o)
	}
	q5, ans := e.ask(ctx, s)
	s.directives <- &thawrv1.RelayDirective{Directive: &thawrv1.RelayDirective_Admitted{Admitted: &thawrv1.RelayAdmitted{
		RequestId: q5.GetRequestId(), PeerKey: dave[:], VisibleKeys: [][]byte{[]byte("short")}}}}
	if o := e.outcome(ans); !errors.Is(o.err, ErrServerAway) {
		t.Errorf("unreadable answer for a device that is here: %+v", o)
	}
	if e.vis.Known(dave) {
		t.Error("a session kept the set an unreadable answer was to replace")
	}
	if !e.vis.Known(alice) {
		t.Error("an unreadable answer for one device ended another's session")
	}

	// The last session of a device ending is reported, an absent
	// destination too.
	e.sessions.Release(first.grant)
	e.link.Absent(alice, bob)
	if c := e.event(s).GetClosed(); c == nil || string(c.GetPeerKey()) != string(alice[:]) || c.GetRequestId() != q.GetRequestId() {
		t.Errorf("closed event: %v, want alice's with the admission it ends", c)
	}
	if a := e.event(s).GetAbsent(); a == nil || string(a.GetSrc()) != string(alice[:]) || string(a.GetDst()) != string(bob[:]) {
		t.Errorf("absent event: %v", a)
	}
}

// TestLinkDirectivesInOrder: the server's answers, updates and
// revocations reach the sessions in the order of the stream, and an
// answer nobody waits for is given back.
func TestLinkDirectivesInOrder(t *testing.T) {
	e := newLinkEnv(t, time.Minute, nil)
	ctx := t.Context()
	s, _ := e.attach(ctx)
	alice, bob := testKey(t), testKey(t)

	// The request gives up before the server answers.
	askCtx, giveUp := context.WithCancel(ctx)
	q, ans := e.ask(askCtx, s)
	giveUp()
	if o := e.outcome(ans); !errors.Is(o.err, context.Canceled) {
		t.Fatalf("a question that gave up returned %+v", o)
	}
	visibility := func(key relay.Key, visible ...relay.Key) *thawrv1.RelayDirective {
		keys := [][]byte{}
		for _, k := range visible {
			keys = append(keys, k[:])
		}
		return &thawrv1.RelayDirective{Directive: &thawrv1.RelayDirective_Visibility{Visibility: &thawrv1.RelayVisibility{PeerKey: key[:], VisibleKeys: keys}}}
	}
	s.directives <- admittedDirective(q.GetRequestId(), alice, bob)
	// The server counted the abandoned admission; it is told otherwise.
	if c := e.event(s).GetClosed(); c == nil || string(c.GetPeerKey()) != string(alice[:]) {
		t.Errorf("an admission nobody came for was not reported closed: %v", c)
	}
	q2, ans := e.ask(ctx, s)
	s.directives <- admittedDirective(q2.GetRequestId(), bob, alice)
	s.directives <- visibility(bob)
	s.directives <- &thawrv1.RelayDirective{Directive: &thawrv1.RelayDirective_Revoke{Revoke: &thawrv1.RelayRevoke{PeerKey: bob[:]}}}
	s.directives <- visibility(bob, alice)
	s.directives <- &thawrv1.RelayDirective{Directive: &thawrv1.RelayDirective_Revoke{Revoke: &thawrv1.RelayRevoke{PeerKey: []byte("x")}}}
	s.directives <- &thawrv1.RelayDirective{Directive: &thawrv1.RelayDirective_Visibility{Visibility: &thawrv1.RelayVisibility{PeerKey: []byte("x")}}}
	e.outcome(ans)
	// An update the relay cannot read in full is not applied in part:
	// the device's sessions end.
	q3, ans := e.ask(ctx, s)
	s.directives <- admittedDirective(q3.GetRequestId(), alice, bob)
	e.outcome(ans)
	s.directives <- &thawrv1.RelayDirective{Directive: &thawrv1.RelayDirective_Visibility{Visibility: &thawrv1.RelayVisibility{
		PeerKey: alice[:], VisibleKeys: [][]byte{bob[:], []byte("not a key")}}}}

	want := fmt.Sprintf("revoke-all grant:%x:1:4096 release:%x grant:%x:1:4096 update:%x:0 revoke:%x update:%x:1 grant:%x:1:4096 revoke:%x",
		alice[:2], alice[:2], bob[:2], bob[:2], bob[:2], bob[:2], alice[:2], alice[:2])
	e.eventually("directives applied", func() bool { return e.sessions.log() == want })
	if e.vis.Known(alice) || e.vis.Known(bob) {
		t.Error("a released or revoked device kept its visibility set")
	}
}

func TestLinkHeartbeat(t *testing.T) {
	e := newLinkEnv(t, time.Minute, func(o *LinkOptions) { o.HeartbeatInterval = 5 * time.Millisecond })
	s, _ := e.attach(t.Context())
	hb := e.event(s).GetHeartbeat()
	if hb == nil || hb.GetSessions() != 3 || hb.GetFrames() != 7 || hb.GetBytes() != 900 || hb.GetDrops() != 1 {
		t.Errorf("heartbeat: %v", hb)
	}
}

// TestServerGrace: when the server is lost the relay admits nobody,
// keeps what it has for the grace period and then closes every session;
// a server that returns in time finds the old sessions ended too, since
// it does not know them.
func TestServerGrace(t *testing.T) {
	const grace = 5 * time.Minute
	e := newLinkEnv(t, grace, nil)
	ctx := t.Context()
	alice, bob := testKey(t), testKey(t)

	admit := func(s *fakeStream) {
		t.Helper()
		q, ans := e.ask(ctx, s)
		s.directives <- admittedDirective(q.GetRequestId(), alice, bob)
		if o := e.outcome(ans); o.err != nil {
			t.Fatal(o.err)
		}
	}
	lose := func(s *fakeStream, done <-chan error) {
		t.Helper()
		s.fail <- errors.New("connection reset")
		if err := <-done; err == nil || !strings.Contains(err.Error(), "connection reset") {
			t.Fatalf("stream ended with %v", err)
		}
	}

	s, done := e.attach(ctx)
	admit(s)
	// A question is open when the server goes away.
	_, open := e.ask(ctx, s)
	lose(s, done)
	if o := e.outcome(open); !errors.Is(o.err, ErrServerAway) {
		t.Errorf("a question open at the loss returned %+v", o)
	}
	if _, err := e.link.Admit(ctx, make([]byte, relay.TicketLen)); !errors.Is(err, ErrServerAway) {
		t.Errorf("admission without the server: %v", err)
	}
	if st := e.link.Status(); st.Attached || st.GraceLeft != grace || st.GraceLeftSeconds != 300 {
		t.Errorf("status right after the loss: %+v", st)
	}

	e.advance(grace - time.Second)
	e.link.checkGrace()
	if !e.vis.Known(alice) {
		t.Fatal("the session was closed inside the grace period")
	}
	if st := e.link.Status(); st.GraceLeft != time.Second || st.GraceLeftSeconds != 1 {
		t.Errorf("grace left: %s", st.GraceLeft)
	}
	e.advance(time.Second)
	e.link.checkGrace()
	if e.vis.Known(alice) {
		t.Fatal("the session outlived the grace period")
	}
	if st := e.link.Status(); st.GraceLeft != 0 {
		t.Errorf("grace left after it ran out: %s", st.GraceLeft)
	}
	e.link.checkGrace()
	if got := strings.Count(e.sessions.log(), "revoke-all"); got != 2 {
		t.Errorf("revoke-all ran %d times, want once on attaching and once when the grace period ended", got)
	}

	// The server returns inside the grace period: what was kept ends
	// with its answer to hello, and new admissions work.
	s, done = e.attach(ctx)
	admit(s)
	lose(s, done)
	e.advance(time.Minute)
	if !e.vis.Known(alice) {
		t.Fatal("the session did not survive the loss")
	}
	s, _ = e.attach(ctx)
	if e.vis.Known(alice) {
		t.Error("a session the returning server does not know was kept")
	}
	if st := e.link.Status(); !st.Attached || st.GraceLeft != 0 {
		t.Errorf("status after the server returned: %+v", st)
	}
	admit(s)
	e.advance(2 * grace)
	e.link.checkGrace()
	if !e.vis.Known(alice) {
		t.Error("the grace period of an earlier loss closed a session of the attached link")
	}
}

// TestGraceLeftSecondsRoundsUp: the seconds on the wire are the grace
// period rounded up, also for the longest period a duration holds.
func TestGraceLeftSecondsRoundsUp(t *testing.T) {
	for grace, want := range map[time.Duration]int64{
		time.Minute:                      60,
		1500 * time.Millisecond:          2,
		time.Duration(math.MaxInt64):     math.MaxInt64/int64(time.Second) + 1,
		90*time.Second + time.Nanosecond: 91,
	} {
		e := newLinkEnv(t, grace, nil)
		s, done := e.attach(t.Context())
		s.fail <- io.EOF
		<-done
		if st := e.link.Status(); st.GraceLeftSeconds != want || st.GraceLeft != grace {
			t.Errorf("grace %s: %d seconds left, want %d", grace, st.GraceLeftSeconds, want)
		}
	}
}

// TestServerGraceZero: with --server-grace 0 the sessions end with the
// stream. A stream the server never took changes nothing.
func TestServerGraceZero(t *testing.T) {
	e := newLinkEnv(t, 0, nil)
	ctx := t.Context()
	alice := testKey(t)
	s, done := e.attach(ctx)
	q, ans := e.ask(ctx, s)
	s.directives <- admittedDirective(q.GetRequestId(), alice)
	e.outcome(ans)
	s.fail <- io.EOF
	<-done
	if e.vis.Known(alice) {
		t.Error("the session outlived the server without a grace period")
	}
	if st := e.link.Status(); st.Attached || st.GraceLeft != 0 || st.Since == nil {
		t.Errorf("status: %+v", st)
	}
	before := e.sessions.log()
	s, done = e.open(ctx)
	s.fail <- io.EOF
	<-done
	if e.sessions.log() != before {
		t.Errorf("a stream the server never took touched the sessions: %s", e.sessions.log())
	}
}

// TestLinkRunReconnects: Run attaches again after a loss and ends every
// session when it stops.
func TestLinkRunReconnects(t *testing.T) {
	e := newLinkEnv(t, time.Minute, func(o *LinkOptions) {
		o.MinBackoff, o.MaxBackoff, o.GraceCheck = time.Millisecond, 2*time.Millisecond, time.Millisecond
	})
	ctx, stop := context.WithCancel(t.Context())
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		e.link.Run(ctx)
	}()
	attached := &thawrv1.RelayDirective{Directive: &thawrv1.RelayDirective_Attached{Attached: &thawrv1.RelayAttached{}}}
	first := e.stream()
	first.directives <- attached
	e.eventually("attached", func() bool { return e.link.Status().Attached })
	first.fail <- errors.New("gone")
	second := e.stream()
	second.directives <- attached
	e.eventually("attached again", func() bool { return e.link.Status().Attached })
	alice := testKey(t)
	e.sessions.real.Grant(relay.Admission{Key: alice})
	stop()
	select {
	case <-finished:
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not return")
	}
	if e.vis.Known(alice) {
		t.Error("a session outlived the link")
	}
}

func TestBackoffBounds(t *testing.T) {
	for attempt := -1; attempt < 20; attempt++ {
		d := backoff(attempt, time.Second, time.Minute)
		if d < time.Second || d > time.Minute {
			t.Fatalf("attempt %d: %s", attempt, d)
		}
	}
}

// TestLinkAdmitIDsInStreamOrder: questions asked at the same time reach
// the server in the order of their ids. The server takes a closed
// report to cover every earlier id, which holds only then.
func TestLinkAdmitIDsInStreamOrder(t *testing.T) {
	e := newLinkEnv(t, time.Minute, nil)
	s, _ := e.attach(t.Context())
	const questions = 48
	ctx, giveUp := context.WithCancel(t.Context())
	var asked sync.WaitGroup
	for range questions {
		asked.Go(func() {
			_, _ = e.link.Admit(ctx, make([]byte, relay.TicketLen))
		})
	}
	var last uint64
	for range questions {
		admit := e.event(s).GetAdmit()
		if admit == nil {
			t.Fatal("an event that is no question")
		}
		if admit.GetRequestId() <= last {
			t.Fatalf("request %d reached the stream after request %d", admit.GetRequestId(), last)
		}
		last = admit.GetRequestId()
	}
	giveUp()
	asked.Wait()
}
