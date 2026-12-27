// Package vault is the cryptography of Orizu's Level 2 delayed release. The
// evidence key is locked under a random token, guardians hold shares of the
// locked key, and relays hold shares of the token. Neither group can open
// the evidence alone. It does no file or network access, and no command uses
// it yet. See docs/DELAYED_RELEASE.md, section 6.
package vault

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"strings"

	"github.com/xbuyan/sharekit/shamir"
	"golang.org/x/crypto/nacl/secretbox"
)

const (
	// DefaultThreshold of DefaultRelays relays are needed for the token.
	DefaultThreshold = 2
	DefaultRelays    = 3
	// MaxRelays bounds the combinations Open may have to try.
	MaxRelays = 10

	keySize   = 32
	nonceSize = 24

	// LockedSize is the length of a locked key, which guardians split.
	LockedSize = nonceSize + keySize + secretbox.Overhead
)

var (
	ErrBadKey    = errors.New("vault: the key must be 32 bytes")
	ErrBadRelays = errors.New("vault: need 2 <= threshold <= relays <= 10")
	ErrCannot    = errors.New("vault: the token does not open this key")
	ErrTooFew    = errors.New("vault: not enough token shares")
	ErrBadBackup = errors.New("vault: that is not a token backup, or it was mistyped")
)

// Token unlocks a locked key. It must never be stored beside one.
type Token [keySize]byte

// Lock encrypts key under a new random token.
func Lock(key []byte) (locked []byte, token Token, err error) {
	if len(key) != keySize {
		return nil, token, ErrBadKey
	}
	var nonce [nonceSize]byte
	if _, err := rand.Read(token[:]); err != nil {
		return nil, token, err
	}
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, token, err
	}
	return secretbox.Seal(nonce[:], key, &nonce, (*[keySize]byte)(&token)), token, nil
}

// Unlock returns the key inside locked.
func Unlock(locked []byte, token Token) ([]byte, error) {
	if len(locked) != LockedSize {
		return nil, ErrCannot
	}
	key, ok := secretbox.Open(nil, locked[nonceSize:], (*[nonceSize]byte)(locked[:nonceSize]), (*[keySize]byte)(&token))
	if !ok {
		return nil, ErrCannot
	}
	return key, nil
}

// Split gives one share of token to each relay; any threshold rebuild it.
func Split(token Token, threshold, relays int) ([]shamir.Share, error) {
	if threshold < 2 || threshold > relays || relays > MaxRelays {
		return nil, ErrBadRelays
	}
	return shamir.SplitKN(token[:], threshold, relays)
}

// Open unlocks locked with the shares the relays returned, and also returns
// the token. It tries each set of threshold shares, so a relay that returns a
// wrong share cannot stop the others.
func Open(locked []byte, threshold int, shares []shamir.Share) ([]byte, Token, error) {
	var token Token
	if threshold < 2 || threshold > MaxRelays || len(shares) > MaxRelays {
		return nil, token, ErrBadRelays
	}
	if len(shares) < threshold {
		return nil, token, ErrTooFew
	}
	for set := uint(0); set < 1<<len(shares); set++ {
		var chosen []shamir.Share
		for i, share := range shares {
			if set&(1<<i) != 0 {
				chosen = append(chosen, share)
			}
		}
		if len(chosen) != threshold {
			continue
		}
		secret, err := shamir.CombineK(chosen, threshold)
		if err != nil || len(secret) != keySize {
			continue
		}
		token = Token(secret)
		if key, err := Unlock(locked, token); err == nil {
			return key, token, nil
		}
	}
	return nil, Token{}, ErrCannot
}

// The printed backup: a prefix, then the token and a checksum in base32, in
// groups of four.
const backupPrefix = "ORIZU-R1"

var backupEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

func checksum(token Token) []byte {
	sum := sha256.Sum256(append([]byte("orizu-token-backup-v1\x00"), token[:]...))
	return sum[:4]
}

// Backup writes token for the owner to print and keep.
func Backup(token Token) string {
	text := backupEncoding.EncodeToString(append(token[:], checksum(token)...))
	out := backupPrefix
	for len(text) > 0 {
		n := min(4, len(text))
		out, text = out+"-"+text[:n], text[n:]
	}
	return out
}

// ParseBackup reads a typed backup. Case, spaces and hyphens do not matter,
// and 0, 1 and 8 are read as O, I and B, which the alphabet uses instead.
func ParseBackup(typed string) (Token, error) {
	var token Token
	clean := strings.ToUpper(strings.Join(strings.Fields(typed), ""))
	clean = strings.ReplaceAll(clean, "-", "")
	body, ok := strings.CutPrefix(clean, strings.ReplaceAll(backupPrefix, "-", ""))
	if !ok {
		return token, ErrBadBackup
	}
	body = strings.NewReplacer("0", "O", "1", "I", "8", "B").Replace(body)
	raw, err := backupEncoding.DecodeString(body)
	if err != nil || len(raw) != keySize+4 {
		return token, ErrBadBackup
	}
	copy(token[:], raw)
	if string(raw[keySize:]) != string(checksum(token)) {
		return Token{}, fmt.Errorf("%w (checksum)", ErrBadBackup)
	}
	return token, nil
}
