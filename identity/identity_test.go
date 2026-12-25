package identity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"testing"
)

func TestOpen_NormalAndDuress(t *testing.T) {
	id, err := newWithCost("normal", "forced", 1, 64, 1)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(id)
	if err != nil {
		t.Fatal(err)
	}
	var stored Identity
	if err := json.Unmarshal(data, &stored); err != nil {
		t.Fatal(err)
	}
	normal, duress, err := stored.Open("normal")
	if err != nil || duress {
		t.Fatalf("normal: duress=%v err=%v", duress, err)
	}
	forced, duress, err := stored.Open("forced")
	if err != nil || !duress {
		t.Fatalf("forced: duress=%v err=%v", duress, err)
	}
	if !bytes.Equal(normal, forced) || !stored.Public.Equal(normal.Public().(ed25519.PublicKey)) {
		t.Error("both passphrases must open the same key")
	}
	if _, _, err := stored.Open("guess"); !errors.Is(err, ErrWrongPassphrase) {
		t.Errorf("wrong passphrase: %v", err)
	}
	if len(stored.Slots[0].Box) != len(stored.Slots[1].Box) {
		t.Error("slots differ in length")
	}
	stored.Public = make(ed25519.PublicKey, ed25519.PublicKeySize)
	if _, _, err := stored.Open("normal"); !errors.Is(err, ErrCorrupt) {
		t.Errorf("swapped public key: %v", err)
	}
}

func TestNew_RejectsBadPassphrases(t *testing.T) {
	if _, err := New("", "x"); !errors.Is(err, ErrEmptyPassphrase) {
		t.Errorf("empty: %v", err)
	}
	if _, err := New("x", "x"); !errors.Is(err, ErrSamePassphrase) {
		t.Errorf("same: %v", err)
	}
}
