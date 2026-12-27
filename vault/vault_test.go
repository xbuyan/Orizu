package vault

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/xbuyan/sharekit/shamir"
)

var key = bytes.Repeat([]byte{7}, keySize)

func TestLockSplitOpen(t *testing.T) {
	locked, token, err := Lock(key)
	if err != nil {
		t.Fatal(err)
	}
	if len(locked) != LockedSize || bytes.Contains(locked, key) {
		t.Fatal("the locked key is the wrong size or shows the key")
	}
	shares, err := Split(token, DefaultThreshold, DefaultRelays)
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][]int{{0, 1}, {0, 2}, {1, 2}, {0, 1, 2}} {
		var got []shamir.Share
		for _, i := range pair {
			got = append(got, shares[i])
		}
		opened, back, err := Open(locked, 2, got)
		if err != nil || !bytes.Equal(opened, key) || back != token {
			t.Errorf("relays %v: %v", pair, err)
		}
	}
	if _, _, err := Open(locked, 2, shares[:1]); !errors.Is(err, ErrTooFew) {
		t.Errorf("one relay: %v", err)
	}

	// One relay lies; the two honest ones still open it.
	lie := shamir.Share{X: shares[0].X, YVal: bytes.Repeat([]byte{1}, keySize)}
	if opened, _, err := Open(locked, 2, []shamir.Share{lie, shares[1], shares[2]}); err != nil || !bytes.Equal(opened, key) {
		t.Errorf("with one wrong share: %v", err)
	}
	if _, _, err := Open(locked, 2, []shamir.Share{lie, shares[1]}); !errors.Is(err, ErrCannot) {
		t.Errorf("a wrong share and one good one: %v", err)
	}
}

func TestGuardianSharesGiveOnlyTheLockedKey(t *testing.T) {
	locked, token, err := Lock(key)
	if err != nil {
		t.Fatal(err)
	}
	shares, err := shamir.SplitKN(locked, 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	got, err := shamir.CombineK(shares[1:], 2)
	if err != nil || !bytes.Equal(got, locked) {
		t.Fatalf("combining: %v", err)
	}
	wrong := token
	wrong[0] ^= 1
	if _, err := Unlock(got, wrong); !errors.Is(err, ErrCannot) {
		t.Errorf("wrong token: %v", err)
	}
	got[len(got)-1] ^= 1
	if _, err := Unlock(got, token); !errors.Is(err, ErrCannot) {
		t.Errorf("altered locked key: %v", err)
	}
}

func TestLimits(t *testing.T) {
	if _, _, err := Lock(key[:31]); !errors.Is(err, ErrBadKey) {
		t.Errorf("short key: %v", err)
	}
	for _, c := range [][2]int{{1, 3}, {4, 3}, {2, 11}} {
		if _, err := Split(Token{}, c[0], c[1]); !errors.Is(err, ErrBadRelays) {
			t.Errorf("%d of %d: %v", c[0], c[1], err)
		}
	}
}

// The printed format is on paper for years, so it must not change.
func TestBackupFormat(t *testing.T) {
	var token Token
	for i := range token {
		token[i] = byte(i)
	}
	const want = "ORIZU-R1-AAAQ-EAYE-AUDA-OCAJ-BIFQ-YDIO-B4IB-CEQT-CQKR-MFYY-DENB-WHA5-DYPV-ANQD-XU"
	text := Backup(token)
	if text != want {
		t.Errorf("Backup = %q", text)
	}
	for _, typed := range []string{text, strings.ToLower(text), "  " + strings.ReplaceAll(text, "-", " ") + "\n",
		"ORIZU-R1" + strings.ReplaceAll(text[8:], "O", "0")} {
		got, err := ParseBackup(typed)
		if err != nil || got != token {
			t.Errorf("ParseBackup(%q): %v", typed, err)
		}
	}
	typo := []byte(text)
	if typo[10] == 'A' {
		typo[10] = 'C'
	} else {
		typo[10] = 'A'
	}
	for _, bad := range []string{string(typo), text[:len(text)-2], text[9:], ""} {
		if _, err := ParseBackup(bad); !errors.Is(err, ErrBadBackup) {
			t.Errorf("ParseBackup(%q) = %v", bad, err)
		}
	}
}
