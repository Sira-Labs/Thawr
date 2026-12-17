package relay

import (
	"testing"
	"time"
)

// TestPingsPairPongs: a measurement is over when the PONG for its own
// PING has come. A heartbeat's PONG, the PONG of a measurement that
// was given up, or one that never came, does not end another.
func TestPingsPairPongs(t *testing.T) {
	var p pings
	ended := func(c chan time.Duration) bool {
		select {
		case <-c:
			return true
		default:
			return false
		}
	}
	first, second, third := make(chan time.Duration, 1), make(chan time.Duration, 1), make(chan time.Duration, 1)
	f1 := p.measurement(first)
	f2 := p.measurement(second)
	f3 := p.measurement(third)
	for _, f := range []Frame{f1, f2, f3} {
		if f.Type != TypePing || f.Key == (Key{}) {
			t.Fatalf("a measurement's PING is %+v", f)
		}
	}
	if f1.Key == f2.Key || f2.Key == f3.Key {
		t.Fatal("two measurements share a number")
	}

	p.gotPong(Key{}) // a heartbeat's
	if ended(first) || ended(second) || ended(third) {
		t.Fatal("a heartbeat's PONG ended a measurement")
	}
	// The relay dropped the first PONG; the third's comes before the
	// second's.
	p.gotPong(f3.Key)
	if ended(first) || ended(second) || !ended(third) {
		t.Fatal("the third PONG did not end exactly the third measurement")
	}
	p.gotPong(f2.Key)
	if ended(first) || !ended(second) {
		t.Fatal("the second PONG did not end exactly the second measurement")
	}
	p.gotPong(f2.Key) // repeated: nobody waits for it any more
	if ended(first) {
		t.Fatal("a repeated PONG ended the first measurement")
	}
	if len(p.waiting) != 1 {
		t.Errorf("%d measurements wait, want the first only", len(p.waiting))
	}
}
