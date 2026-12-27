package main

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"time"

	"github.com/xbuyan/orizu/alert"
	"github.com/xbuyan/orizu/identity"
	"github.com/xbuyan/orizu/internal/config"
	"github.com/xbuyan/orizu/internal/relay"
	"github.com/xbuyan/orizu/recovery"
)

// ownerKeys is what others need to check the owner's signatures and to seal
// messages to the owner's inbox.
func ownerKeys(cfg *config.Config, owner ed25519.PrivateKey) (recovery.SharePayload, error) {
	boxPub, _, err := identity.BoxKey(owner)
	if err != nil {
		return recovery.SharePayload{}, fmt.Errorf("deriving inbox key: %w", err)
	}
	keys := recovery.SharePayload{OwnerKey: owner.Public().(ed25519.PublicKey), OwnerBoxKey: boxPub[:],
		Threshold: cfg.Threshold, DelayDays: cfg.DelayDays}
	for i, g := range cfg.Everyone() {
		keys.Members = append(keys.Members, recovery.Member{ID: g.ID, BoxKey: g.PubKey[:], SignKey: g.SignKey, Alternate: i >= len(cfg.Guardians)})
	}
	return keys, nil
}

// appoint sends the owner's public keys, signed, to each of people, and
// reports who could not be reached.
func appoint(cfg *config.Config, owner ed25519.PrivateKey, setID []byte, vaults []string, people []config.Guardian) (failed []string, err error) {
	keys, err := ownerKeys(cfg, owner)
	if err != nil {
		return nil, err
	}
	// Alternates hold no share, so this is how they learn the key set.
	keys.Fingerprint, keys.VaultRelays = setID, vaults
	if len(vaults) > 0 {
		keys.VaultThreshold = cfg.VaultThreshold
	}
	data, err := json.Marshal(keys)
	if err != nil {
		return nil, err
	}
	client := relay.NewClient(cfg.RelayURL, cfg.PostToken).WithSigner(owner)
	for _, p := range people {
		a := alert.Alert{Type: alert.Appointment, Timestamp: time.Now(), Data: data}
		sealed, err := alert.Seal(a.Sign(owner, &p.PubKey), &p.PubKey)
		if err == nil {
			err = client.Post(p.ID, sealed)
		}
		if err != nil {
			fmt.Println("Could not send your keys to", p.ID, "-", err)
			failed = append(failed, p.ID)
		}
	}
	return failed, nil
}

// runAppoint sends the owner's keys to every guardian and alternate. It
// leaves the evidence key and existing shares alone.
func runAppoint() error {
	path, err := configPath()
	if err != nil {
		return err
	}
	cfg, err := config.Load(path)
	if err != nil {
		return fmt.Errorf("loading guardian config: %w", err)
	}
	st, err := loadState()
	if err != nil {
		return err
	}
	owner, duress, err := unlock(st)
	if err != nil {
		return err
	}
	if duress {
		notifyGuardians(owner, true, time.Now())
	}
	fmt.Println("Your owner fingerprint, for each person to check:", ownerFingerprint(st.Identity.Public))
	if err := confirmGuardianFingerprints(cfg); err != nil {
		return err
	}
	// Only the relays this key set is registered with, not what config.json
	// says now.
	var vaults []string
	for _, v := range st.Vaults {
		if string(v.SetID) == string(st.SetID) {
			vaults = v.Relays
		}
	}
	failed, err := appoint(cfg, owner, st.SetID, vaults, cfg.Everyone())
	if err != nil {
		return err
	}
	if len(failed) > 0 {
		return fmt.Errorf("not sent to %v; run `orizu appoint` again", failed)
	}
	fmt.Println("Sent. Each person pins your keys at their next poll.")
	return nil
}
