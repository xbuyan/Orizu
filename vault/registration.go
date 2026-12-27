package vault

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/xbuyan/orizu/release"
	"github.com/xbuyan/sharekit/shamir"
)

// Member is one guardian or alternate as a relay knows them.
type Member struct {
	ID      string `json:"id"`
	SignKey []byte `json:"sign_key"`
	// BoxKey is where the relay seals a released share; guardians only.
	BoxKey    []byte `json:"box_key,omitempty"`
	Alternate bool   `json:"alternate,omitempty"`
}

// Registration is what an owner gives one relay: who may ask for a release,
// and that relay's share of the token. It is secret, because of the share.
type Registration struct {
	OwnerKey  []byte       `json:"owner_key"`
	SetID     []byte       `json:"set_id"`
	Threshold int          `json:"threshold"`
	DelayDays int          `json:"delay_days,omitempty"`
	Members   []Member     `json:"members"`
	Share     shamir.Share `json:"share"`
	Signature []byte       `json:"sig"`
}

var ErrBadRegistration = errors.New("vault: the registration is not valid")

func (r Registration) signedBytes() ([]byte, error) {
	r.Signature = nil
	data, err := json.Marshal(r)
	return append([]byte("orizu-vault-v1\x00"), data...), err
}

// Sign returns r signed by the owner.
func (r Registration) Sign(owner ed25519.PrivateKey) (Registration, error) {
	data, err := r.signedBytes()
	if err != nil {
		return r, err
	}
	r.Signature = ed25519.Sign(owner, data)
	return r, nil
}

// ID names the vault for one owner and key set, so that nobody else can take
// the name.
func ID(owner ed25519.PublicKey, setID []byte) string {
	h := sha256.New()
	h.Write([]byte("orizu-vault-id-v1\x00"))
	h.Write(owner)
	h.Write(setID)
	return hex.EncodeToString(h.Sum(nil))
}

// Rules gives the release rules of the registered set, as a relay applies
// them: it cannot check what a guardian says about the owner.
func (r Registration) Rules() release.Rules {
	rules := release.Rules{SetID: r.SetID, Threshold: r.Threshold, Delay: time.Duration(r.DelayDays) * 24 * time.Hour,
		OwnerKey: r.OwnerKey, Guardians: map[string]ed25519.PublicKey{}, Alternates: map[string]ed25519.PublicKey{},
		Unverified: true}
	for _, m := range r.Members {
		if m.Alternate {
			rules.Alternates[m.ID] = m.SignKey
		} else {
			rules.Guardians[m.ID] = m.SignKey
		}
	}
	return rules
}

// Check reports whether r is well formed and signed by its owner.
func (r Registration) Check() error {
	data, err := r.signedBytes()
	if err != nil || len(r.OwnerKey) != ed25519.PublicKeySize || !ed25519.Verify(r.OwnerKey, data, r.Signature) {
		return ErrBadRegistration
	}
	if len(r.SetID) != sha256.Size || r.Share.X == 0 || len(r.Share.YVal) != keySize {
		return ErrBadRegistration
	}
	seen := map[string]bool{"": true, release.Owner: true}
	for _, m := range r.Members {
		if seen[m.ID] || len(m.SignKey) != ed25519.PublicKeySize || (!m.Alternate && len(m.BoxKey) != 32) {
			return ErrBadRegistration
		}
		seen[m.ID] = true
	}
	if _, err := release.Evaluate(r.Rules(), release.Evidence{}, nil, time.Now()); err != nil {
		return ErrBadRegistration
	}
	return nil
}
