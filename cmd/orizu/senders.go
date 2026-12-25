package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/xbuyan/orizu/internal/config"
	"github.com/xbuyan/orizu/internal/relay"
)

// sendersFor lists the owner and every guardian with a signing key.
func sendersFor(owner []byte, guardians []config.Guardian) (senders []relay.Sender, missing []string) {
	senders = []relay.Sender{{Name: "owner", PublicKey: owner}}
	for _, g := range guardians {
		if g.SignKey == nil {
			missing = append(missing, g.ID)
			continue
		}
		senders = append(senders, relay.Sender{Name: g.ID, PublicKey: g.SignKey})
	}
	return senders, missing
}

// runSenders prints the file to give the relay with -senders.
func runSenders() error {
	s, err := loadState()
	if err != nil {
		return err
	}
	path, err := configPath()
	if err != nil {
		return err
	}
	cfg, err := config.Load(path)
	if err != nil {
		return fmt.Errorf("loading guardian config: %w", err)
	}
	senders, missing := sendersFor(s.Identity.Public, cfg.Everyone())
	for _, id := range missing {
		fmt.Fprintf(os.Stderr, "Note: %s has no sign_key in config.json and is left out.\n", id)
	}
	for _, g := range cfg.Everyone() {
		if g.SignKey != nil {
			fmt.Fprintf(os.Stderr, "Check with %s that their signing key fingerprint is %s\n", g.ID, config.Fingerprint([32]byte(g.SignKey)))
		}
	}
	out := json.NewEncoder(os.Stdout)
	out.SetIndent("", "  ")
	return out.Encode(senders)
}
