package main

import (
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"

	"github.com/xbuyan/orizu/alert"
	"github.com/xbuyan/orizu/recovery"
)

func TestPoll_PinsOwnerAndRejectsOthers(t *testing.T) {
	e := newEnv(t, day(90))
	pub, priv, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	data, err := json.Marshal(recovery.SharePayload{OwnerKey: pub})
	if err != nil {
		t.Fatal(err)
	}

	// A share signed by a different key than it names is not pinned.
	e.put(alert.NewShareAlert(data, t0).Sign(other, e.pub), t0)
	mustContain(t, e.poll(t0), "no owner key pinned")

	e.put(alert.NewShareAlert(data, t0).Sign(priv, e.pub), t0)
	e.put(alert.NewLivenessAlert(t0).Sign(priv, e.pub), t0)
	out := e.poll(t0)
	mustContain(t, out, "Owner key pinned")
	mustContain(t, out, "Status: OK")

	// Once pinned: unsigned, wrongly signed and forwarded alerts are ignored.
	later := t0.Add(day(40))
	someoneElse := &[32]byte{9}
	e.put(alert.NewLivenessAlert(later), later)
	e.put(alert.NewLivenessAlert(later.Add(time.Second)).Sign(other, e.pub), later)
	e.put(alert.NewDuressAlert(later).Sign(priv, someoneElse), later)
	out = e.poll(later)
	mustContain(t, out, "REJECTED")
	mustContain(t, out, "OVERDUE")
	mustNotContain(t, out, "DURESS ALERT")
}
