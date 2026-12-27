package alert

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/box"
)

func TestDuressAndLivenessLookAlikeOnTheWire(t *testing.T) {
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ownerPub, owner, _ := ed25519.GenerateKey(nil)
	now := time.Date(2026, 12, 27, 9, 0, 0, 123456700, time.UTC)
	var sizes []int
	for _, a := range []Alert{NewLivenessAlert(now), NewDuressAlert(now)} {
		sealed, err := Seal(a.Sign(owner, pub), pub)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Open(sealed, pub, priv)
		if err != nil || got.Type != a.Type || !got.Verify(ownerPub, pub) {
			t.Fatalf("padded alert does not open: %v", err)
		}
		sizes = append(sizes, len(sealed))
	}
	if sizes[0] != sizes[1] {
		t.Errorf("liveness is %d bytes and duress %d", sizes[0], sizes[1])
	}
}
