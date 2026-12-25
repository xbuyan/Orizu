package alert

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/box"
)

func TestSignVerify(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	other, _, _ := ed25519.GenerateKey(nil)
	alice, bob := &[32]byte{1}, &[32]byte{2}
	a := NewShareAlert([]byte("share"), time.Now()).Sign(priv, alice)

	sealPub, sealPriv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := Seal(a, sealPub)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open(sealed, sealPub, sealPriv)
	if err != nil || !got.Verify(pub, alice) {
		t.Fatalf("signature lost in transit: %v", err)
	}
	if got.Verify(other, alice) || got.Verify(pub, bob) || got.Verify(nil, alice) {
		t.Error("verified for the wrong owner or recipient")
	}
	for name, change := range map[string]func(*Alert){
		"type": func(a *Alert) { a.Type = Duress },
		"time": func(a *Alert) { a.Timestamp = a.Timestamp.Add(time.Second) },
		"data": func(a *Alert) { a.Data = []byte("other") },
		"none": func(a *Alert) { a.Signature = nil },
	} {
		changed := got
		change(&changed)
		if changed.Verify(pub, alice) {
			t.Errorf("%s change accepted", name)
		}
	}
}
