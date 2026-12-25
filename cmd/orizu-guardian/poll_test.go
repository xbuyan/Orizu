package main

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/box"

	"github.com/xbuyan/orizu/alert"
	"github.com/xbuyan/orizu/checkin"
	"github.com/xbuyan/orizu/internal/relay"
)

const testGuardian = "g1"

var t0 = time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC)

func day(n int) time.Duration { return time.Duration(n) * 24 * time.Hour }

type env struct {
	t         *testing.T
	store     *relay.Store
	pub, priv *[32]byte
	state     string
	saved     int
}

func newEnv(t *testing.T, expiry time.Duration) *env {
	t.Helper()
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store, err := relay.NewStore(t.TempDir(), expiry)
	if err != nil {
		t.Fatal(err)
	}
	return &env{t: t, store: store, pub: pub, priv: priv, state: filepath.Join(t.TempDir(), "liveness.json")}
}

// put seals a and stores it at the relay at storedAt.
func (e *env) put(a alert.Alert, storedAt time.Time) {
	e.t.Helper()
	blob, err := alert.Seal(a, e.pub)
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.store.Put(testGuardian, blob, storedAt); err != nil {
		e.t.Fatal(err)
	}
}

// poll does what runPoll does, except that the clock is fixed and the
// relay is a real relay.Store rather than an HTTP server.
func (e *env) poll(now time.Time) string {
	e.t.Helper()
	blobs, err := e.store.List(testGuardian, now)
	if err != nil {
		e.t.Fatal(err)
	}
	var out bytes.Buffer
	save := func(alert.Alert) error { e.saved++; return nil }
	if err := pollReport(&out, blobs, e.pub, e.priv, e.state, now, save); err != nil {
		e.t.Fatal(err)
	}
	return out.String()
}

func mustContain(t *testing.T, out, want string) {
	t.Helper()
	if !strings.Contains(out, want) {
		t.Fatalf("output missing %q:\n%s", want, out)
	}
}

func mustNotContain(t *testing.T, out, bad string) {
	t.Helper()
	if strings.Contains(out, bad) {
		t.Fatalf("output must not contain %q:\n%s", bad, out)
	}
}

func TestRelayKeepsAlertsLongerThanTheOverdueDeadline(t *testing.T) {
	if relay.DefaultExpiry <= checkin.Interval+checkin.GracePeriod {
		t.Fatalf("relay.DefaultExpiry (%v) must exceed checkin.Interval+GracePeriod (%v)",
			relay.DefaultExpiry, checkin.Interval+checkin.GracePeriod)
	}
}

// The original bug: a relay that forgets alerts at 30 days, a deadline of
// 37 days, and a guardian who keeps nothing between polls never sees
// OVERDUE. With the liveness time remembered it does.
func TestPoll_RemembersLivenessAfterAShortExpiryRelayForgets(t *testing.T) {
	e := newEnv(t, day(30))
	e.put(alert.NewLivenessAlert(t0), t0)

	mustContain(t, e.poll(t0.Add(day(10))), "Status: OK")

	out := e.poll(t0.Add(day(38)))
	mustContain(t, out, "No alerts waiting at the relay.")
	mustContain(t, out, "OVERDUE")
}

func TestPoll_DefaultRelayShowsOverdueOnAFirstPollAfterTheDeadline(t *testing.T) {
	e := newEnv(t, relay.DefaultExpiry)
	e.put(alert.NewLivenessAlert(t0), t0)

	mustContain(t, e.poll(t0.Add(day(38))), "OVERDUE")
}

func TestPoll_RememberedLivenessSurvivesEvenTheDefaultRelayForgetting(t *testing.T) {
	e := newEnv(t, relay.DefaultExpiry)
	e.put(alert.NewLivenessAlert(t0), t0)

	mustContain(t, e.poll(t0.Add(day(20))), "Status: OK")
	out := e.poll(t0.Add(day(120)))
	mustContain(t, out, "OVERDUE")
	mustNotContain(t, out, "no liveness signal received yet")
}

// The limit that remains, pinned so the README stays honest: a guardian
// who has never polled cannot learn about a check-in the relay already
// forgot.
func TestPoll_FirstPollAfterTheRelayForgotCannotShowOverdue(t *testing.T) {
	e := newEnv(t, relay.DefaultExpiry)
	e.put(alert.NewLivenessAlert(t0), t0)

	out := e.poll(t0.Add(relay.DefaultExpiry + day(5)))
	mustContain(t, out, "no liveness signal received yet")
	mustContain(t, out, "90 days")
	mustNotContain(t, out, "OVERDUE")
}

func TestPoll_NewerCheckInReplacesTheRememberedOne(t *testing.T) {
	e := newEnv(t, relay.DefaultExpiry)
	e.put(alert.NewLivenessAlert(t0), t0)
	e.poll(t0.Add(day(1)))

	t1 := t0.Add(day(25))
	e.put(alert.NewLivenessAlert(t1), t1)
	e.poll(t1.Add(time.Hour))

	got, ok, err := readLiveness(e.state)
	if err != nil || !ok || !got.Equal(t1) {
		t.Fatalf("remembered = (%v, %v, %v), want %v", got, ok, err, t1)
	}
	mustContain(t, e.poll(t1.Add(day(30))), "Status: OK")
}

func TestPoll_FutureDatedLivenessIsNotTrustedOrRemembered(t *testing.T) {
	e := newEnv(t, relay.DefaultExpiry)
	e.put(alert.NewLivenessAlert(t0), t0)
	forgedAt := t0.Add(day(1))
	e.put(alert.NewLivenessAlert(t0.Add(day(300))), forgedAt)

	out := e.poll(forgedAt.Add(time.Hour))
	mustContain(t, out, "Status: OK")
	mustContain(t, out, "ignored")

	got, ok, err := readLiveness(e.state)
	if err != nil || !ok || !got.Equal(t0) {
		t.Fatalf("remembered = (%v, %v, %v), want the genuine %v", got, ok, err, t0)
	}
	mustContain(t, e.poll(t0.Add(day(38))), "OVERDUE")
}

func TestPoll_NoAlertsAndNothingRemembered(t *testing.T) {
	e := newEnv(t, relay.DefaultExpiry)
	out := e.poll(t0)
	mustContain(t, out, "No alerts waiting at the relay.")
	mustContain(t, out, "no liveness signal received yet")
	if _, err := os.Stat(e.state); !os.IsNotExist(err) {
		t.Fatalf("nothing should have been remembered, stat err = %v", err)
	}
}

func TestPoll_CorruptRememberedFileWarnsAndStillReports(t *testing.T) {
	e := newEnv(t, relay.DefaultExpiry)
	if err := os.WriteFile(e.state, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.put(alert.NewLivenessAlert(t0), t0)

	out := e.poll(t0.Add(day(2)))
	mustContain(t, out, "Warning:")
	mustContain(t, out, "Status: OK")

	got, ok, err := readLiveness(e.state)
	if err != nil || !ok || !got.Equal(t0) {
		t.Fatalf("the corrupt file should be replaced, got (%v, %v, %v)", got, ok, err)
	}
}

func TestPoll_DuressAndShareAreStillReported(t *testing.T) {
	e := newEnv(t, relay.DefaultExpiry)
	e.put(alert.NewDuressAlert(t0), t0)
	e.put(alert.NewShareAlert([]byte(`{}`), t0), t0)

	out := e.poll(t0.Add(time.Hour))
	mustContain(t, out, "DURESS ALERT")
	mustContain(t, out, "Shamir share received and saved")
	if e.saved != 1 {
		t.Fatalf("share saved %d times, want 1", e.saved)
	}
	// A duress check-in is still a check-in.
	mustContain(t, out, "Status: OK")
}

func TestLivenessFile_RoundTripAndMissing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "liveness.json")
	if _, ok, err := readLiveness(path); ok || err != nil {
		t.Fatalf("missing file = (ok %v, err %v), want (false, nil)", ok, err)
	}
	if err := writeLiveness(path, t0); err != nil {
		t.Fatal(err)
	}
	got, ok, err := readLiveness(path)
	if err != nil || !ok || !got.Equal(t0) {
		t.Fatalf("round trip = (%v, %v, %v), want %v", got, ok, err, t0)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("temporary file left behind, stat err = %v", err)
	}
}
