package main

// Level 2: the evidence key is locked under a token that the vault relays
// hold in shares. See docs/DELAYED_RELEASE.md, section 6.

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/xbuyan/orizu/internal/config"
	"github.com/xbuyan/orizu/internal/relay"
	"github.com/xbuyan/orizu/release"
	"github.com/xbuyan/orizu/vault"
)

// vaultRef is where one key set's token is held.
type vaultRef struct {
	SetID  []byte   `json:"set_id"`
	Relays []string `json:"relays"`
}

// lockForVaults locks key and registers a vault with every relay. It returns
// what the guardians split, and the token for the printed backup.
func lockForVaults(cfg *config.Config, owner ed25519.PrivateKey, key []byte, fingerprint func([]byte) []byte) (locked []byte, token vault.Token, err error) {
	locked, token, err = vault.Lock(key)
	if err != nil {
		return nil, token, err
	}
	shares, err := vault.Split(token, cfg.VaultThreshold, len(cfg.VaultRelays))
	if err != nil {
		return nil, token, err
	}
	reg := vault.Registration{OwnerKey: owner.Public().(ed25519.PublicKey), SetID: fingerprint(locked),
		Threshold: cfg.Threshold, DelayDays: cfg.DelayDays}
	for i, g := range cfg.Everyone() {
		alternate := i >= len(cfg.Guardians)
		if len(g.SignKey) == 0 {
			if !alternate {
				return nil, token, fmt.Errorf("vault relays need a sign_key for every guardian, and %s has none", g.ID)
			}
			continue
		}
		reg.Members = append(reg.Members, vault.Member{ID: g.ID, SignKey: g.SignKey, BoxKey: g.PubKey[:], Alternate: alternate})
	}
	for i, url := range cfg.VaultRelays {
		reg.Share = shares[i]
		signed, err := reg.Sign(owner)
		if err != nil {
			return nil, token, err
		}
		if err := relay.NewClient(url, "").Register(signed); err != nil {
			return nil, token, fmt.Errorf("registering with %s: %w (it must run with -senders and list you; nothing was sent to guardians)", url, err)
		}
	}
	return locked, token, nil
}

// postToVaults sends each message to every relay of the key set it names,
// and returns the relays that did not take it.
func postToVaults(vaults []vaultRef, owner ed25519.PublicKey, messages []release.Message) (failed []string) {
	for _, v := range vaults {
		for _, m := range messages {
			if string(m.SetID) != string(v.SetID) {
				continue
			}
			for _, url := range v.Relays {
				if err := relay.NewClient(url, "").PostVault(vault.ID(owner, v.SetID), m); err != nil {
					failed = append(failed, url+" ("+err.Error()+")")
				}
			}
		}
	}
	return failed
}

// reportVaults asks every relay where it stands. Guardians can file with a
// relay without telling the owner, so this is how the owner finds out. The
// relays never give a reason.
func reportVaults(w io.Writer, vaults []vaultRef, owner ed25519.PublicKey) {
	for _, v := range vaults {
		for _, url := range v.Relays {
			st, err := relay.NewClient(url, "").Vault(vault.ID(owner, v.SetID))
			switch {
			case err != nil:
				fmt.Fprintf(w, "Warning: could not ask relay %s: %v\n", url, err)
			case st.Phase != release.Idle:
				fmt.Fprintf(w, "*** Relay %s: release %s, asked by %s, ready from %s. Run `orizu veto` to stop it. ***\n",
					url, st.Phase, strings.Join(st.Filed, ", "), when(st.MatureAt.Unix()))
			case len(st.Filed) > 0:
				fmt.Fprintf(w, "Relay %s: %s has asked; not enough yet.\n", url, strings.Join(st.Filed, ", "))
			}
		}
	}
}

var errNotOnRelays = errors.New("NOT delivered to every vault relay. Until it is, they may still release. Run this command again")
