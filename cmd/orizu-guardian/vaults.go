package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"

	"github.com/xbuyan/orizu/internal/relay"
	"github.com/xbuyan/orizu/recovery"
	"github.com/xbuyan/orizu/release"
	"github.com/xbuyan/orizu/vault"
	"github.com/xbuyan/sharekit/shamir"
	"golang.org/x/crypto/nacl/box"
)

// sendToVaults gives a request or veto to every vault relay. All are tried.
func sendToVaults(c *guardianContext, m release.Message) error {
	var failed []error
	for _, url := range c.pin.VaultRelays {
		if err := relay.NewClient(url, "").PostVault(vault.ID(c.pin.PublicKey, m.SetID), m); err != nil {
			failed = append(failed, fmt.Errorf("vault relay %s did not take your %s: %w", url, m.Kind, err))
		}
	}
	return errors.Join(failed...)
}

func reportVaults(w io.Writer, c *guardianContext) {
	for _, url := range c.pin.VaultRelays {
		st, err := relay.NewClient(url, "").Vault(vault.ID(c.pin.PublicKey, c.setID))
		switch {
		case err != nil:
			fmt.Fprintf(w, "Vault relay %s: could not ask: %v\n", url, err)
		case st.MatureAt.IsZero():
			fmt.Fprintf(w, "Vault relay %s: %s, %d asked.\n", url, st.Phase, len(st.Filed))
		default:
			fmt.Fprintf(w, "Vault relay %s: %s, ready from %s.\n", url, st.Phase, st.MatureAt.Format("2006-01-02 15:04 MST"))
		}
	}
}

func vaultsWaiting(c *guardianContext) bool {
	return slices.ContainsFunc(c.pin.VaultRelays, func(url string) bool {
		st, err := relay.NewClient(url, "").Vault(vault.ID(c.pin.PublicKey, c.setID))
		return err == nil && (st.Phase == release.Pending || st.Phase == release.Held)
	})
}

// releasedShares collects the token shares the relays have released to this
// guardian, and says why any relay gave none.
func releasedShares(w io.Writer, p recovery.SharePayload, id string, pub, priv *[32]byte) []shamir.Share {
	var shares []shamir.Share
	for _, url := range p.VaultRelays {
		st, err := relay.NewClient(url, "").Vault(vault.ID(p.OwnerKey, p.Fingerprint))
		if err != nil {
			fmt.Fprintf(w, "Vault relay %s: %v\n", url, err)
			continue
		}
		plain, ok := box.OpenAnonymous(nil, st.Shares[id], pub, priv)
		var share shamir.Share
		if !ok || json.Unmarshal(plain, &share) != nil {
			fmt.Fprintf(w, "Vault relay %s: has not released (%s).\n", url, st.Phase)
			continue
		}
		shares = append(shares, share)
	}
	return shares
}

// unlockSecret opens the locked key the guardians rebuilt, with the relays'
// shares or with the owner's printed token.
func unlockSecret(locked []byte, p recovery.SharePayload, backup bool) ([]byte, error) {
	if backup {
		typed, err := promptVisible("Token backup (starts ORIZU-R1): ")
		if err != nil {
			return nil, err
		}
		token, err := vault.ParseBackup(typed)
		if err != nil {
			return nil, err
		}
		return vault.Unlock(locked, token)
	}
	kf, err := loadKeyFile()
	if err != nil {
		return nil, fmt.Errorf("the relays release to a guardian's own key: %w", err)
	}
	pub, err := decode32(kf.PubKey)
	if err != nil {
		return nil, err
	}
	priv, err := decode32(kf.PrivKey)
	if err != nil {
		return nil, err
	}
	shares := releasedShares(os.Stderr, p, kf.ID, pub, priv)
	key, _, err := vault.Open(locked, p.VaultThreshold, shares)
	if err != nil {
		return nil, fmt.Errorf("cannot unlock yet: %d of the %d relays needed have released: %w", len(shares), p.VaultThreshold, err)
	}
	return key, nil
}
