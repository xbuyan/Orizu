package recovery

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/xbuyan/sharekit/shamir"
)

func buildValidPayloads(t *testing.T, secret []byte) []SharePayload {
	t.Helper()
	shares, err := shamir.SplitKN(secret, 3, 3)
	if err != nil {
		t.Fatalf("shamir.SplitKN failed: %v", err)
	}
	fp := Fingerprint(secret)

	payloads := make([]SharePayload, len(shares))
	for i, s := range shares {
		payloads[i] = SharePayload{Share: s, Fingerprint: fp}
	}
	return payloads
}

func TestRecover_SuccessfulRoundTrip(t *testing.T) {
	secret := []byte("0123456789ABCDEF0123456789ABCDE") // 32 bytes
	payloads := buildValidPayloads(t, secret)

	got, err := Recover(payloads)
	if err != nil {
		t.Fatalf("Recover failed: %v", err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatalf("Recover() = %x, want %x", got, secret)
	}
}

func TestRecover_RejectsWrongPayloadCount(t *testing.T) {
	secret := []byte("0123456789ABCDEF0123456789ABCDE")
	payloads := buildValidPayloads(t, secret)

	cases := [][]SharePayload{
		nil,
		{},
		payloads[:1],
		payloads[:2],
	}
	for _, c := range cases {
		if _, err := Recover(c); err != ErrWrongPayloadCount {
			t.Errorf("Recover(%d payloads): expected ErrWrongPayloadCount, got %v", len(c), err)
		}
	}
}

func TestRecover_RejectsFingerprintDisagreement(t *testing.T) {
	secret := []byte("0123456789ABCDEF0123456789ABCDE")
	payloads := buildValidPayloads(t, secret)

	// Tamper with one payload's fingerprint, as if it came from a
	// different distribution or was corrupted independently of its share.
	tampered := append([]byte(nil), payloads[1].Fingerprint...)
	tampered[0] ^= 0xFF
	payloads[1].Fingerprint = tampered

	if _, err := Recover(payloads); err != ErrFingerprintDisagreement {
		t.Fatalf("expected ErrFingerprintDisagreement, got %v", err)
	}
}

func TestRecover_RejectsCorruptedShare(t *testing.T) {
	secret := []byte("0123456789ABCDEF0123456789ABCDE")
	payloads := buildValidPayloads(t, secret)

	// Corrupt one share's y-values directly. All three fingerprints still
	// agree with each other (they were computed from the real secret
	// before corruption), so this must be caught by the second check —
	// the reconstructed secret not matching the agreed fingerprint —
	// not the first.
	corruptedYVal := append([]byte(nil), payloads[0].Share.YVal...)
	corruptedYVal[0] ^= 0xFF
	payloads[0].Share.YVal = corruptedYVal

	if _, err := Recover(payloads); err != ErrFingerprintMismatch {
		t.Fatalf("expected ErrFingerprintMismatch, got %v", err)
	}
}

func TestRecover_PropagatesShamirCombineErrors(t *testing.T) {
	secret := []byte("0123456789ABCDEF0123456789ABCDE")
	payloads := buildValidPayloads(t, secret)

	// Duplicate x-coordinates: shamir.Combine itself rejects this before
	// any fingerprint check runs.
	payloads[1].Share.X = payloads[0].Share.X

	_, err := Recover(payloads)
	if err == nil {
		t.Fatal("expected an error for duplicate share x-coordinates")
	}
	if err == ErrFingerprintDisagreement || err == ErrFingerprintMismatch {
		t.Fatalf("expected the underlying shamir.Combine error to propagate, got %v", err)
	}
}

func TestFingerprint_DeterministicForSameSecret(t *testing.T) {
	secret := []byte("some-secret-bytes")
	fp1 := Fingerprint(secret)
	fp2 := Fingerprint(secret)
	if !bytes.Equal(fp1, fp2) {
		t.Fatal("expected Fingerprint to be deterministic for the same input")
	}
}

func TestFingerprint_DiffersForDifferentSecrets(t *testing.T) {
	fp1 := Fingerprint([]byte("secret-one"))
	fp2 := Fingerprint([]byte("secret-two"))
	if bytes.Equal(fp1, fp2) {
		t.Fatal("expected different secrets to produce different fingerprints")
	}
}

// buildKN builds payloads for a k-of-n set whose payloads declare k.
func buildKN(t *testing.T, secret []byte, k, n int) []SharePayload {
	t.Helper()
	shares, err := shamir.SplitKN(secret, k, n)
	if err != nil {
		t.Fatalf("SplitKN(%d,%d): %v", k, n, err)
	}
	fp := Fingerprint(secret)
	out := make([]SharePayload, n)
	for i, s := range shares {
		out[i] = SharePayload{Share: s, Fingerprint: fp, Threshold: k}
	}
	return out
}

func TestRecover_KofN_AnyKSubsetRecovers(t *testing.T) {
	secret := []byte("0123456789ABCDEF0123456789ABCDEF")
	all := buildKN(t, secret, 3, 5)
	for a := 0; a < 5; a++ {
		for b := a + 1; b < 5; b++ {
			for c := b + 1; c < 5; c++ {
				got, err := Recover([]SharePayload{all[a], all[b], all[c]})
				if err != nil || !bytes.Equal(got, secret) {
					t.Fatalf("subset %d,%d,%d: err=%v", a, b, c, err)
				}
			}
		}
	}
}

func TestRecover_KofN_RejectsWrongCount(t *testing.T) {
	secret := []byte("0123456789ABCDEF0123456789ABCDEF")
	all := buildKN(t, secret, 3, 5)
	if _, err := Recover(all[:2]); !errors.Is(err, ErrWrongPayloadCount) {
		t.Errorf("2 of a 3-of-5 set: err = %v, want ErrWrongPayloadCount", err)
	}
	if _, err := Recover(all[:4]); !errors.Is(err, ErrWrongPayloadCount) {
		t.Errorf("4 of a 3-of-5 set: err = %v, want ErrWrongPayloadCount", err)
	}
}

func TestRecover_RejectsThresholdDisagreement(t *testing.T) {
	secret := []byte("0123456789ABCDEF0123456789ABCDEF")
	all := buildKN(t, secret, 3, 5)
	all[1].Threshold = 2
	if _, err := Recover(all[:3]); !errors.Is(err, ErrThresholdDisagreement) {
		t.Errorf("err = %v, want ErrThresholdDisagreement", err)
	}
}

// legacyPayloads were written by Orizu v0.x (fixed 3-of-3, no threshold
// field) for the secret "0123456789ABCDEF0123456789ABCDEF". They prove
// that sharekit-backed recovery still reads every existing guardian share.
var legacyPayloads = []string{
	`{"share":{"X":1,"YVal":"fK3E37qSbz9aRKgcNET5hceyKyoX0xFkNxgwVyv+l+M="},"fingerprint":"zWwffR3GcX1jcdJkeRDKcbo78LYRCD0yJGa4hDtChbY="}`,
	`{"share":{"X":2,"YVal":"XEgt8105i5ln91whmHDFrgYat8Uc/0LbZjLkhq8n1Bo="},"fingerprint":"zWwffR3GcX1jcdJkeRDKcbo78LYRCD0yJGa4hDtChbY="}`,
	`{"share":{"X":3,"YVal":"ENTbH9Oe0pEFirV/73B5bfGZrtw/GWWIaROVk8edBr8="},"fingerprint":"zWwffR3GcX1jcdJkeRDKcbo78LYRCD0yJGa4hDtChbY="}`,
}

func TestRecover_LegacyThreeOfThreePayloadsStillRecover(t *testing.T) {
	payloads := make([]SharePayload, len(legacyPayloads))
	for i, raw := range legacyPayloads {
		if err := json.Unmarshal([]byte(raw), &payloads[i]); err != nil {
			t.Fatalf("parsing legacy payload %d: %v", i, err)
		}
		if payloads[i].K() != LegacyThreshold {
			t.Fatalf("legacy payload %d: K() = %d, want %d", i, payloads[i].K(), LegacyThreshold)
		}
	}
	got, err := Recover(payloads)
	if err != nil {
		t.Fatalf("Recover legacy: %v", err)
	}
	if string(got) != "0123456789ABCDEF0123456789ABCDEF" {
		t.Fatalf("Recover legacy = %q", got)
	}
	if _, err := Recover(payloads[:2]); !errors.Is(err, ErrWrongPayloadCount) {
		t.Errorf("two legacy payloads: err = %v, want ErrWrongPayloadCount", err)
	}
}
