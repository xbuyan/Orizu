package identity

import (
	"crypto/ed25519"
	"crypto/sha256"

	"golang.org/x/crypto/curve25519"
)

// BoxKey derives the owner's inbox key pair from the signing key, so there
// is nothing extra to store: whoever can unlock the signing key can read the
// owner's sealed messages.
func BoxKey(signing ed25519.PrivateKey) (public, private [32]byte, err error) {
	private = sha256.Sum256(append([]byte("orizu-owner-box-v1\x00"), signing.Seed()...))
	p, err := curve25519.X25519(private[:], curve25519.Basepoint)
	if err != nil {
		return public, private, err
	}
	copy(public[:], p)
	return public, private, nil
}
