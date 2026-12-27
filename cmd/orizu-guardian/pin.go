package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/xbuyan/orizu/alert"
	"github.com/xbuyan/orizu/internal/config"
	"github.com/xbuyan/orizu/recovery"
)

type pinFile struct {
	PublicKey []byte `json:"owner_public_key"`
	BoxKey    []byte `json:"owner_box_key,omitempty"`

	// The owner's member list, and when they sent it.
	Members   []recovery.Member `json:"members,omitempty"`
	Threshold int               `json:"threshold,omitempty"`
	DelayDays int               `json:"delay_days,omitempty"`
	ListedAt  time.Time         `json:"listed_at,omitempty"`

	// The key set and, at Level 2, the relays holding its token.
	SetID          []byte   `json:"set_id,omitempty"`
	VaultRelays    []string `json:"vault_relays,omitempty"`
	VaultThreshold int      `json:"vault_threshold,omitempty"`
}

// checkSignatures returns the alerts that may be acted on. The owner's key
// is pinned from the first correctly signed share; after that, anything it
// did not sign is rejected. Before that, unsigned alerts are accepted with a
// warning. It fails closed if the pinned key cannot be read.
func checkSignatures(w io.Writer, alerts []alert.Alert, pubKey *[32]byte, pinPath string) ([]alert.Alert, error) {
	var pin pinFile
	data, err := os.ReadFile(pinPath)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("reading the pinned owner key: %w", err)
	default:
		if err := json.Unmarshal(data, &pin); err != nil || len(pin.PublicKey) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%s is damaged; confirm the owner's fingerprint with them before deleting it", pinPath)
		}
	}

	// A share or an appointment carries the owner's keys. The first one
	// pins them; a later one may only add a missing inbox key, and only if
	// the pinned owner signed it.
	for _, a := range alerts {
		if a.Type != alert.Share && a.Type != alert.Appointment {
			continue
		}
		var keys recovery.SharePayload
		if json.Unmarshal(a.Data, &keys) != nil {
			continue
		}
		first := pin.PublicKey == nil
		signer := pin.PublicKey
		if first {
			signer = keys.OwnerKey
		}
		if !a.Verify(signer, pubKey) {
			continue
		}
		// A newer signed list replaces the old one; an older one, resent
		// by someone else, does not.
		newKey := pin.BoxKey == nil && len(keys.OwnerBoxKey) == 32
		newList := len(keys.Members) > 0 && a.Timestamp.After(pin.ListedAt)
		if !first && !newKey && !newList {
			continue
		}
		pin.PublicKey = signer
		if newKey {
			pin.BoxKey = keys.OwnerBoxKey
		}
		if newList {
			pin.Members, pin.Threshold, pin.DelayDays, pin.ListedAt = keys.Members, keys.Threshold, keys.DelayDays, a.Timestamp
			pin.SetID, pin.VaultRelays, pin.VaultThreshold = keys.Fingerprint, keys.VaultRelays, keys.VaultThreshold
		}
		if err := savePin(pinPath, pin); err != nil {
			return nil, err
		}
		if first {
			g := config.Guardian{PubKey: [32]byte(signer)}
			fmt.Fprintf(w, "Owner key pinned. Fingerprint: %s\nCheck it with the owner. If it differs, delete %s (and share.json if this poll saved one) and tell them.\n", g.Fingerprint(), pinPath)
		}
	}

	if pin.PublicKey == nil {
		if len(alerts) > 0 {
			fmt.Fprintln(w, "Warning: no owner key pinned yet, so these alerts cannot be authenticated.")
		}
		return alerts, nil
	}
	var good []alert.Alert
	for _, a := range alerts {
		if a.Verify(pin.PublicKey, pubKey) {
			good = append(good, a)
		}
	}
	if n := len(alerts) - len(good); n > 0 {
		fmt.Fprintf(w, "Warning: REJECTED %d alert(s) not signed by the owner. They are ignored below.\n", n)
	}
	return good, nil
}

func savePin(path string, pin pinFile) error {
	data, err := json.Marshal(pin)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("saving the owner key: %w", err)
	}
	return nil
}
