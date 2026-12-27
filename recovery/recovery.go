// Package recovery implements the guardian-side ceremony that combines
// k Shamir shares back into the original release secret.
//
// Shamir's math alone provides no integrity check: combining a corrupted
// or mismatched share still produces output, just silently wrong output
// (see internal/shamir's TestCombine_DetectsCorruptedShare, which
// documents this explicitly). Kinga hit exactly this problem with BIP39
// checksums — a checksum recomputed from bad input always "validates"
// against itself, so it can't catch corruption on its own. The fix there
// was an independent fingerprint of the original entropy, checked before
// trusting a reconstruction. This package applies the same fix here: a
// SHA-256 fingerprint of the secret, generated once at distribution time
// and carried alongside every guardian's share, checked at recovery time
// before the reconstructed secret is ever trusted or used.
package recovery

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/xbuyan/sharekit/shamir"
)

// SharePayload is what each guardian actually receives (via a Share
// alert) and stores: their own Shamir share, plus the secret's public
// fingerprint. The fingerprint is safe to distribute in the open — SHA-256
// is preimage-resistant, so it reveals nothing about the secret itself —
// but lets Recover detect a bad reconstruction instead of silently
// returning wrong bytes.
// Member is one guardian or alternate, as the owner lists them.
type Member struct {
	ID        string `json:"id"`
	BoxKey    []byte `json:"box_key"`
	SignKey   []byte `json:"sign_key,omitempty"`
	Alternate bool   `json:"alternate,omitempty"`
}

type SharePayload struct {
	// Members and DelayDays let guardians check each other's release
	// requests. They travel with the owner's keys.
	Members   []Member `json:"members,omitempty"`
	DelayDays int      `json:"delay_days,omitempty"`
	// VaultRelays hold shares of a token, VaultThreshold of which are
	// needed. With them, what the guardians rebuild is a locked key.
	VaultRelays    []string `json:"vault_relays,omitempty"`
	VaultThreshold int      `json:"vault_threshold,omitempty"`
	// OwnerKey is the owner's Ed25519 public key, which guardians pin.
	OwnerKey []byte `json:"owner_key,omitempty"`
	// OwnerBoxKey is where messages to the owner are sealed.
	OwnerBoxKey []byte       `json:"owner_box_key,omitempty"`
	Share       shamir.Share `json:"share"`
	Fingerprint []byte       `json:"fingerprint"`
	// Threshold is k, the number of payloads needed to recover. Payloads
	// written by earlier Orizu versions have no threshold and are
	// 3-of-3; see K.
	Threshold int `json:"threshold,omitempty"`
}

// LegacyThreshold is the threshold of every payload written before
// k-of-n support existed.
const LegacyThreshold = 3

// K returns how many payloads are needed to recover this payload's set.
func (p SharePayload) K() int {
	if p.Threshold == 0 {
		return LegacyThreshold
	}
	return p.Threshold
}

// Fingerprint returns the SHA-256 fingerprint of secret, computed once at
// distribution time (see cmd/orizu's distribute step) and embedded in
// every guardian's SharePayload.
func Fingerprint(secret []byte) []byte {
	sum := sha256.Sum256(secret)
	return sum[:]
}

// Sentinel errors returned by this package.
var (
	// ErrWrongPayloadCount is returned when Recover is given a number of
	// payloads other than the exact threshold k the payloads declare.
	ErrWrongPayloadCount = errors.New("recovery: the number of share payloads must equal the set's threshold")

	// ErrThresholdDisagreement is returned when the payloads do not all
	// declare the same threshold — shares from different distributions.
	ErrThresholdDisagreement = errors.New("recovery: guardians' thresholds do not all match — mismatched setup")

	// ErrFingerprintDisagreement is returned when the supplied payloads
	// don't all carry the same fingerprint — a sign of tampering, a
	// mismatched setup (shares from two different distributions), or a
	// guardian's payload being corrupted independently of their share.
	ErrFingerprintDisagreement = errors.New("recovery: guardians' fingerprints do not all match — possible tampering or mismatched setup")

	// ErrFingerprintMismatch is returned when the reconstructed secret's
	// own fingerprint doesn't match the one the guardians agreed on —
	// meaning at least one share was corrupted or the wrong shares were
	// combined, even though they all had matching fingerprints going in.
	ErrFingerprintMismatch = errors.New("recovery: reconstructed secret does not match the expected fingerprint — a share may be corrupted or wrong")
)

// Recover reconstructs the original secret from exactly k guardians'
// SharePayloads, where k is the threshold the payloads declare (3 for
// payloads from earlier versions). Before returning a secret, it verifies:
//  1. All payloads carry an identical threshold and fingerprint — the guardians
//     are recovering the same secret, not silently combining shares from
//     different setups.
//  2. The reconstructed secret's own fingerprint matches that agreed
//     value — the combination actually produced the right secret, not
//     wrong bytes from a corrupted share.
//
// Either check failing returns an error rather than a secret nobody
// should trust.
func Recover(payloads []SharePayload) ([]byte, error) {
	if len(payloads) == 0 {
		return nil, ErrWrongPayloadCount
	}
	k := payloads[0].K()
	for _, p := range payloads[1:] {
		if p.K() != k {
			return nil, ErrThresholdDisagreement
		}
	}
	if len(payloads) != k {
		return nil, ErrWrongPayloadCount
	}

	expected := payloads[0].Fingerprint
	for _, p := range payloads[1:] {
		if !bytes.Equal(p.Fingerprint, expected) {
			return nil, ErrFingerprintDisagreement
		}
	}

	shares := make([]shamir.Share, len(payloads))
	for i, p := range payloads {
		shares[i] = p.Share
	}

	secret, err := shamir.CombineK(shares, k)
	if err != nil {
		return nil, fmt.Errorf("recovery: combining shares: %w", err)
	}

	if !bytes.Equal(Fingerprint(secret), expected) {
		return nil, ErrFingerprintMismatch
	}

	return secret, nil
}
