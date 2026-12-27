package main

import (
	"crypto/ed25519"
	"io"
	"testing"

	"github.com/xbuyan/orizu/alert"
	"github.com/xbuyan/orizu/recovery"
	"github.com/xbuyan/orizu/release"
)

func TestRequestAndGate(t *testing.T) {
	ownerPub, _, _ := ed25519.GenerateKey(nil)
	pin := pinFile{PublicKey: ownerPub, Threshold: 2}
	keys := map[string]ed25519.PrivateKey{}
	for _, id := range []string{"a", "b"} {
		pub, priv, _ := ed25519.GenerateKey(nil)
		keys[id] = priv
		pin.Members = append(pin.Members, recovery.Member{ID: id, SignKey: pub})
	}
	set := []byte("set")
	later := t0.Add(day(40))

	var l ledger
	if _, err := l.newRequest("a", set, later); err == nil {
		t.Error("request without ever seeing a check-in")
	}
	l.add(pin, []alert.Alert{alert.NewLivenessAlert(t0)}, nil, t0)
	if _, err := l.newRequest("a", set, t0.Add(day(10))); err == nil {
		t.Error("request while the owner is on time")
	}

	var msgs []release.Message
	for id, key := range keys {
		m, err := l.newRequest(id, set, later)
		if err != nil {
			t.Fatal(err)
		}
		msgs = append(msgs, m.Sign(key))
	}
	_, stranger, _ := ed25519.GenerateKey(nil)
	l.add(pin, nil, append(msgs, msgs[0], msgs[1].Sign(stranger)), later)
	if len(l.Messages) != 2 {
		t.Fatalf("kept %d messages, want the two genuine ones", len(l.Messages))
	}

	c := &guardianContext{pin: pin, ledger: l, setID: set}
	if releaseGate(io.Discard, c, later.Add(day(13))) == nil {
		t.Error("recovery allowed during the waiting period")
	}
	if err := releaseGate(io.Discard, c, later.Add(day(14))); err != nil {
		t.Errorf("matured request refused: %v", err)
	}
	c.pin.Members = nil
	if err := releaseGate(io.Discard, c, later); err != nil {
		t.Errorf("a set without delayed release must still recover: %v", err)
	}
}
