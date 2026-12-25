package release

import (
	"crypto/ed25519"
	"testing"
	"time"
)

var t0 = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

func day(n int) time.Time { return t0.Add(time.Duration(n) * 24 * time.Hour) }

type world struct {
	rules Rules
	keys  map[string]ed25519.PrivateKey
}

func newWorld(t *testing.T) world {
	w := world{keys: map[string]ed25519.PrivateKey{}, rules: Rules{SetID: []byte("set"), Threshold: 2,
		Guardians: map[string]ed25519.PublicKey{}, Alternates: map[string]ed25519.PublicKey{}}}
	for _, name := range []string{Owner, "a", "b", "c", "alt"} {
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		w.keys[name] = priv
		switch name {
		case Owner:
			w.rules.OwnerKey = pub
		case "alt":
			w.rules.Alternates[name] = pub
		default:
			w.rules.Guardians[name] = pub
		}
	}
	return w
}

func (w world) msg(kind Kind, from string, at time.Time, edit ...func(*Message)) Message {
	m := Message{Kind: kind, SetID: w.rules.SetID, From: from, SignedAt: at.Unix()}
	if kind == Request {
		m.LastSeen, m.Reason = t0.Unix(), Overdue
	}
	for _, f := range edit {
		f(&m)
	}
	return m.Sign(w.keys[from])
}

func until(at time.Time) func(*Message) { return func(m *Message) { m.Until = at.Unix() } }
func forced(m *Message)                 { m.UnderDuress = 1 }
func forDuress(m *Message)              { m.Reason = Duress }

func TestEvaluate(t *testing.T) {
	w := newWorld(t)
	two := []Message{w.msg(Request, "a", day(40)), w.msg(Request, "b", day(41))}
	with := func(more ...Message) []Message { return append(append([]Message{}, two...), more...) }
	alt := func(at time.Time) Message { return w.msg(Veto, "alt", at) }
	early := w.msg(Request, "a", day(20))
	stranger := newWorld(t).msg(Request, "b", day(41))

	cases := []struct {
		name     string
		ev       Evidence
		msgs     []Message
		now      time.Time
		phase    Phase
		matureAt time.Time
	}{
		{"nothing filed", Evidence{}, nil, day(40), Idle, time.Time{}},
		{"one of two", Evidence{}, two[:1], day(60), Idle, time.Time{}},
		{"same guardian twice", Evidence{}, []Message{two[0], w.msg(Request, "a", day(42))}, day(60), Idle, time.Time{}},
		{"waiting", Evidence{}, two, day(54), Pending, day(55)},
		{"matured", Evidence{}, two, day(55), Mature, day(55)},
		{"order does not matter", Evidence{}, []Message{two[1], two[0]}, day(55), Mature, day(55)},
		{"filed before overdue", Evidence{}, []Message{early, two[1]}, day(60), Idle, time.Time{}},
		{"evaluator saw a check-in", Evidence{CheckIns: []time.Time{day(30)}}, two, day(60), Idle, time.Time{}},
		{"later check-in does not cancel", Evidence{CheckIns: []time.Time{day(45)}}, two, day(55), Mature, day(55)},
		{"wrong key", Evidence{}, []Message{two[0], stranger}, day(60), Idle, time.Time{}},
		{"dated too far ahead", Evidence{}, two, day(39), Idle, time.Time{}},
		{"owner veto", Evidence{}, with(w.msg(Veto, Owner, day(50))), day(60), Idle, time.Time{}},
		{"veto by name beats a fast clock", Evidence{}, with(w.msg(Veto, Owner, day(39), func(m *Message) {
			m.Answers = [][]byte{two[0].ID()}
		})), day(60), Idle, time.Time{}},
		{"filed again after a veto", Evidence{}, with(w.msg(Veto, Owner, day(39)), w.msg(Request, "c", day(42))), day(56), Mature, day(55)},
		{"duress veto does not count", Evidence{}, with(w.msg(Veto, Owner, day(42), forced)), day(43), Mature, day(43)},
		{"alternate veto restarts", Evidence{}, with(alt(day(50))), day(56), Pending, day(64)},
		{"only two restarts", Evidence{}, with(alt(day(50)), alt(day(60)), alt(day(70))), day(74), Mature, day(74)},
		{"alternate too late", Evidence{}, with(alt(day(56))), day(57), Mature, day(55)},
		{"hold", Evidence{}, with(w.msg(Hold, Owner, day(45), until(day(80)))), day(60), Held, day(80)},
		{"hold ends", Evidence{}, with(w.msg(Hold, Owner, day(45), until(day(80)))), day(80), Mature, day(55)},
		{"newer hold lifts older", Evidence{}, with(w.msg(Hold, Owner, day(45), until(day(80))),
			w.msg(Hold, Owner, day(46), until(day(46)))), day(55), Mature, day(55)},
		{"hold over 90 days ignored", Evidence{}, with(w.msg(Hold, Owner, day(45), until(day(200)))), day(55), Mature, day(55)},
		{"duress hold ignored", Evidence{}, with(w.msg(Hold, Owner, day(45), until(day(80)), forced)), day(55), Mature, day(43)},
		{"duress request", Evidence{Duress: []time.Time{day(5)}}, []Message{w.msg(Request, "a", day(5), forDuress),
			w.msg(Request, "b", day(6), forDuress)}, day(8), Mature, day(8)},
		{"duress claimed without evidence", Evidence{}, []Message{w.msg(Request, "a", day(5), forDuress),
			w.msg(Request, "b", day(6), forDuress)}, day(60), Idle, time.Time{}},
	}
	for _, c := range cases {
		st, err := Evaluate(w.rules, c.ev, c.msgs, c.now)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if st.Phase != c.phase || !st.MatureAt.Equal(c.matureAt) {
			t.Errorf("%s: got %s at %v, want %s at %v", c.name, st.Phase, st.MatureAt, c.phase, c.matureAt)
		}
	}
}

func TestEvaluate_RejectsBadRulesAndEditedMessages(t *testing.T) {
	w := newWorld(t)
	bad := w.rules
	bad.Delay = time.Hour
	if _, err := Evaluate(bad, Evidence{}, nil, t0); err == nil {
		t.Error("one-hour delay accepted")
	}
	hold := w.msg(Hold, Owner, day(45), until(day(46)))
	hold.Until = day(80).Unix()
	msgs := []Message{w.msg(Request, "a", day(40)), w.msg(Request, "b", day(41)), hold}
	if st, _ := Evaluate(w.rules, Evidence{}, msgs, day(60)); st.Phase != Mature {
		t.Errorf("an edited hold counted: %+v", st)
	}
	if a, b := len(w.msg(Veto, Owner, day(1)).signedBytes()), len(w.msg(Veto, Owner, day(1), forced).signedBytes()); a != b {
		t.Errorf("duress changes the message length: %d, %d", a, b)
	}
}
