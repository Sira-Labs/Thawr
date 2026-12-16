package relay

import (
	"testing"
	"time"
)

// TestPingsPairPongs: a measurement is over when the PONG for its own
// PING has come. The PONG of a heartbeat that went out before it, or of
// a measurement that was given up, does not end it.
func TestPingsPairPongs(t *testing.T) {
	var p pings
	measured := make(chan time.Duration, 1)
	p.sentPing(nil)      // a heartbeat, still unanswered
	p.sentPing(measured) // the measurement
	p.gotPong()          // the heartbeat's
	select {
	case d := <-measured:
		t.Fatalf("a heartbeat's PONG ended the measurement after %s", d)
	default:
	}
	p.gotPong()
	select {
	case <-measured:
	default:
		t.Fatal("the measurement's own PONG did not end it")
	}

	// Nobody waits for the first of these any more; its late PONG is
	// not taken for the second's.
	abandoned, second := make(chan time.Duration, 1), make(chan time.Duration, 1)
	p.sentPing(abandoned)
	p.sentPing(second)
	p.gotPong()
	select {
	case <-second:
		t.Fatal("the PONG of an earlier measurement ended a later one")
	default:
	}
	p.gotPong()
	select {
	case <-second:
	default:
		t.Fatal("the second measurement never ended")
	}
	if len(p.waiting) != 0 {
		t.Errorf("%d measurements still wait", len(p.waiting))
	}
}
