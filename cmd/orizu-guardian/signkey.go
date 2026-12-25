package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"

	"github.com/xbuyan/orizu/internal/config"
)

// addSignKey gives kf a signing key if it has none, and returns the public
// half. The guardian will sign what they post to the relay with it.
func addSignKey(kf *keyFile) (ed25519.PublicKey, error) {
	if kf.SignSeed == "" {
		seed := make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			return nil, err
		}
		kf.SignSeed = base64.StdEncoding.EncodeToString(seed)
	}
	seed, err := decode32(kf.SignSeed)
	if err != nil {
		return nil, fmt.Errorf("signing key: %w", err)
	}
	return ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey), nil
}

func printSignKey(pub ed25519.PublicKey) {
	fmt.Fprintln(os.Stderr, "  Signing key:", base64.StdEncoding.EncodeToString(pub))
	fmt.Fprintln(os.Stderr, "  Its fingerprint:", config.Fingerprint([32]byte(pub)))
}

// runSignKey adds a signing key to a guardian set up before there was one.
func runSignKey() error {
	kf, err := loadKeyFile()
	if err != nil {
		return err
	}
	pub, err := addSignKey(kf)
	if err != nil {
		return err
	}
	if err := saveKeyFile(kf); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "Give the owner this, to add to your entry as \"sign_key\":")
	printSignKey(pub)
	return nil
}
