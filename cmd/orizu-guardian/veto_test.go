package main

import (
	"bytes"
	"crypto/ed25519"
	"strings"
	"testing"

	"github.com/xbuyan/orizu/alert"
	"github.com/xbuyan/orizu/recovery"
	"github.com/xbuyan/orizu/release"
)

func TestAlternateVeto(t *testing.T) {
	ownerPub, owner, _ := ed25519.GenerateKey(nil)
	pin := pinFile{PublicKey: ownerPub, Threshold: 2}
	keys := map[string]ed25519.PrivateKey{}
	for _, id := range []string{"a", "b", "c"} {
		pub, priv, _ := ed25519.GenerateKey(nil)
		keys[id] = priv
		pin.Members = append(pin.Members, recovery.Member{ID: id, SignKey: pub, Alternate: id == "c"})
	}
	set := []byte("set")
	later := t0.Add(day(40))
	c := &guardianContext{kf: &keyFile{ID: "c"}, pin: pin, setID: set}
	c.ledger.add(pin, []alert.Alert{alert.NewLivenessAlert(t0)}, nil, t0)

	if _, err := c.newVeto(keys["c"], later); err == nil {
		t.Error("vetoed with nothing filed")
	}
	for _, id := range []string{"a", "b"} {
		m, err := c.ledger.newRequest(id, set, later)
		if err != nil {
			t.Fatal(err)
		}
		c.ledger.add(pin, nil, []release.Message{m.Sign(keys[id])}, later)
	}
	at := later
	for i := 1; i <= release.MaxAlternateVetos; i++ {
		at = at.Add(day(1))
		m, err := c.newVeto(keys["c"], at)
		if err != nil {
			t.Fatalf("veto %d: %v", i, err)
		}
		if len(m.Answers) != 2 {
			t.Errorf("veto %d answers %d requests", i, len(m.Answers))
		}
		c.ledger.add(pin, nil, []release.Message{m}, at)
	}
	if _, err := c.newVeto(keys["c"], at.Add(day(1))); err == nil {
		t.Error("a third alternate veto was accepted")
	}
	if _, err := c.newVeto(keys["c"], at.Add(day(20))); err == nil {
		t.Error("vetoed after the wait was over")
	}

	// Only a genuine duress message from the owner is called out.
	duress := release.Message{Kind: release.Veto, From: release.Owner, SetID: set, SignedAt: at.Unix(), UnderDuress: 1}
	_, stranger, _ := ed25519.GenerateKey(nil)
	var out bytes.Buffer
	reportOwnerDuress(&out, pin, []release.Message{duress.Sign(stranger)})
	if out.Len() != 0 {
		t.Errorf("forged duress reported: %s", out.String())
	}
	reportOwnerDuress(&out, pin, []release.Message{duress.Sign(owner)})
	if !strings.Contains(out.String(), "DURESS") {
		t.Error("genuine duress veto not reported")
	}
}
