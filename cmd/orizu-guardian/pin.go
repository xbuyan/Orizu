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

	"github.com/xbuyan/orizu/alert"
	"github.com/xbuyan/orizu/internal/config"
	"github.com/xbuyan/orizu/recovery"
)

type pinFile struct {
	PublicKey []byte `json:"owner_public_key"`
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

	for _, a := range alerts {
		if pin.PublicKey != nil || a.Type != alert.Share {
			continue
		}
		var share recovery.SharePayload
		if json.Unmarshal(a.Data, &share) != nil || !a.Verify(share.OwnerKey, pubKey) {
			continue
		}
		pin.PublicKey = share.OwnerKey
		data, err := json.Marshal(pin)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(pinPath), 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(pinPath, data, 0o600); err != nil {
			return nil, fmt.Errorf("saving the owner key: %w", err)
		}
		g := config.Guardian{PubKey: [32]byte(share.OwnerKey)}
		fmt.Fprintf(w, "Owner key pinned. Fingerprint: %s\nCheck it with the owner. If it differs, delete %s and share.json and tell them.\n", g.Fingerprint(), pinPath)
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
