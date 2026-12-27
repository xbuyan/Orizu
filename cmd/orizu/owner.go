package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/xbuyan/orizu/checkin"
	"github.com/xbuyan/orizu/identity"
	"github.com/xbuyan/orizu/internal/config"
)

// ownerState is state.json: the wrapped signing key and the last check-in.
type ownerState struct {
	Identity    *identity.Identity `json:"identity"`
	LastCheckIn time.Time          `json:"last_check_in"`
	// SetID names the distributed key set, for vetoes and holds.
	SetID []byte `json:"set_id,omitempty"`
	// Vaults lists every key set held by relays, old ones included: their
	// shares still exist, so a veto must reach them too.
	Vaults []vaultRef `json:"vaults,omitempty"`
}

var errOldState = errors.New("state.json was written by an older Orizu; run `orizu upgrade` once")

func loadState() (*ownerState, error) {
	path, err := statePath()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("no state found at %s — run `orizu init` first", path)
		}
		return nil, fmt.Errorf("reading state: %w", err)
	}
	var s ownerState
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("parsing state: %w", err)
	}
	if s.Identity == nil {
		return nil, errOldState
	}
	return &s, nil
}

// saveState writes through a temporary file, so an interrupted write cannot
// lose the only copy of the signing key.
func saveState(s *ownerState) error {
	path, err := statePath()
	if err != nil {
		return err
	}
	data, err := json.Marshal(s)
	if err != nil {
		return fmt.Errorf("encoding state: %w", err)
	}
	if err := os.WriteFile(path+".tmp", data, 0o600); err != nil {
		return fmt.Errorf("writing state: %w", err)
	}
	return os.Rename(path+".tmp", path)
}

// unlock asks for a passphrase and opens the signing key.
func unlock(s *ownerState) (ed25519.PrivateKey, bool, error) {
	passphrase, err := promptHidden("Passphrase: ")
	if err != nil {
		return nil, false, err
	}
	return s.Identity.Open(passphrase)
}

func ownerFingerprint(pub ed25519.PublicKey) string {
	g := config.Guardian{PubKey: [32]byte(pub)}
	return g.Fingerprint()
}

// upgradeState turns an older bcrypt state into a signing identity. Both
// passphrases must match the old ones, in their old roles.
func upgradeState(old *checkin.CheckIn, passphrase, duress string) (*ownerState, error) {
	last := old.LastCheckIn()
	for _, p := range []struct {
		phrase string
		duress bool
	}{{passphrase, false}, {duress, true}} {
		// Record changes its receiver, so check a copy.
		probe := *old
		res, err := probe.Record(p.phrase, last)
		if err != nil || res.DuressDetected != p.duress {
			return nil, errors.New("those are not your existing normal and duress passphrases, in that order")
		}
	}
	id, err := identity.New(passphrase, duress)
	if err != nil {
		return nil, err
	}
	return &ownerState{Identity: id, LastCheckIn: last}, nil
}

func runUpgrade() error {
	if _, err := loadState(); !errors.Is(err, errOldState) {
		if err == nil {
			return errors.New("this setup is already upgraded")
		}
		return err
	}
	path, err := statePath()
	if err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var old checkin.CheckIn
	if err := json.Unmarshal(data, &old); err != nil {
		return fmt.Errorf("parsing old state: %w", err)
	}
	passphrase, err := promptHidden("Your normal passphrase: ")
	if err != nil {
		return err
	}
	duress, err := promptHidden("Your duress passphrase: ")
	if err != nil {
		return err
	}
	s, err := upgradeState(&old, passphrase, duress)
	if err != nil {
		return err
	}
	if err := saveState(s); err != nil {
		return err
	}
	fmt.Println("Upgraded. Your owner fingerprint is", ownerFingerprint(s.Identity.Public))
	fmt.Println("Guardians pin this key when they receive a signed share (`orizu rotate`).")
	return nil
}
