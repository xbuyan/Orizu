package alert

import (
	"crypto/ed25519"
	"encoding/binary"
)

// signedBytes is what the owner signs. It names the recipient, so a guardian
// cannot reseal another's alert and pass it on as if the owner sent it.
func (a Alert) signedBytes(recipient *[32]byte) []byte {
	msg := []byte("orizu-alert-v1\x00")
	msg = append(msg, recipient[:]...)
	msg = binary.BigEndian.AppendUint64(msg, uint64(len(a.Type)))
	msg = append(msg, a.Type...)
	msg = binary.BigEndian.AppendUint64(msg, uint64(a.Timestamp.UnixNano()))
	return append(msg, a.Data...)
}

// Sign returns a copy of a signed by the owner for one guardian.
func (a Alert) Sign(owner ed25519.PrivateKey, recipient *[32]byte) Alert {
	a.Signature = ed25519.Sign(owner, a.signedBytes(recipient))
	return a
}

// Verify reports whether the owner signed a for this guardian.
func (a Alert) Verify(owner ed25519.PublicKey, recipient *[32]byte) bool {
	return len(owner) == ed25519.PublicKeySize && ed25519.Verify(owner, a.signedBytes(recipient), a.Signature)
}
