// Package identity holds the owner's signing key, wrapped twice: once under
// the everyday passphrase and once under the duress passphrase. The two
// wrapped copies look alike on disk; which one a passphrase opens tells the
// caller whether the owner is under duress. It does no file access.
//
// See docs/DELAYED_RELEASE.md, section 5.1.
package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/nacl/secretbox"
)

// Argon2id cost (RFC 9106, second recommended option).
const (
	defaultTime    = 3
	defaultMemory  = 64 * 1024 // KiB
	defaultThreads = 4

	maxTime   = 16
	maxMemory = 1024 * 1024
)

var (
	ErrEmptyPassphrase = errors.New("identity: passphrase must not be empty")
	ErrSamePassphrase  = errors.New("identity: duress passphrase must differ from normal passphrase")
	ErrWrongPassphrase = errors.New("identity: passphrase does not match")
	ErrCorrupt         = errors.New("identity: stored identity is not valid")
)

// Slot is one wrapped copy of the key.
type Slot struct {
	Salt  []byte `json:"salt"`
	Nonce []byte `json:"nonce"`
	Box   []byte `json:"box"`
}

// Identity is safe to store: it holds no passphrase and no plaintext key.
// Someone who copies it can still guess passphrases offline, at the Argon2id
// cost per guess, so passphrases should be long.
type Identity struct {
	Public  ed25519.PublicKey `json:"public_key"`
	Time    uint32            `json:"argon2_time"`
	Memory  uint32            `json:"argon2_memory_kib"`
	Threads uint8             `json:"argon2_threads"`
	Slots   [2]Slot           `json:"slots"`
}

// New generates a signing key and wraps it under both passphrases.
func New(passphrase, duress string) (*Identity, error) {
	return newWithCost(passphrase, duress, defaultTime, defaultMemory, defaultThreads)
}

func newWithCost(passphrase, duress string, time, memory uint32, threads uint8) (*Identity, error) {
	if passphrase == "" || duress == "" {
		return nil, ErrEmptyPassphrase
	}
	if passphrase == duress {
		return nil, ErrSamePassphrase
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	defer clear(priv)
	id := &Identity{Public: pub, Time: time, Memory: memory, Threads: threads}

	// A random order, so a slot's position does not show which is duress.
	var coin [1]byte
	if _, err := rand.Read(coin[:]); err != nil {
		return nil, err
	}
	first := int(coin[0] & 1)
	for flag, phrase := range []string{passphrase, duress} {
		slot := Slot{Salt: make([]byte, 16), Nonce: make([]byte, 24)}
		if _, err := rand.Read(slot.Salt); err != nil {
			return nil, err
		}
		if _, err := rand.Read(slot.Nonce); err != nil {
			return nil, err
		}
		plain := append([]byte{byte(flag)}, priv.Seed()...)
		slot.Box = secretbox.Seal(nil, plain, (*[24]byte)(slot.Nonce), id.key(phrase, slot.Salt))
		clear(plain)
		id.Slots[first^flag] = slot
	}
	return id, nil
}

func (id *Identity) key(passphrase string, salt []byte) *[32]byte {
	return (*[32]byte)(argon2.IDKey([]byte(passphrase), salt, id.Time, id.Memory, id.Threads, 32))
}

// Open unwraps the signing key. duress reports that the duress passphrase
// was used; the caller must then warn the guardians. Both slots are always
// tried, so timing does not show which one matched.
func (id *Identity) Open(passphrase string) (priv ed25519.PrivateKey, duress bool, err error) {
	if len(id.Public) != ed25519.PublicKeySize || id.Time < 1 || id.Time > maxTime ||
		id.Memory > maxMemory || id.Threads < 1 {
		return nil, false, ErrCorrupt
	}
	for _, slot := range id.Slots {
		if len(slot.Nonce) != 24 {
			return nil, false, ErrCorrupt
		}
		plain, ok := secretbox.Open(nil, slot.Box, (*[24]byte)(slot.Nonce), id.key(passphrase, slot.Salt))
		if !ok {
			continue
		}
		if len(plain) != 1+ed25519.SeedSize {
			return nil, false, ErrCorrupt
		}
		priv, duress = ed25519.NewKeyFromSeed(plain[1:]), plain[0] == 1
		clear(plain)
	}
	if priv == nil {
		return nil, false, ErrWrongPassphrase
	}
	if !id.Public.Equal(priv.Public()) {
		return nil, false, ErrCorrupt
	}
	return priv, duress, nil
}
