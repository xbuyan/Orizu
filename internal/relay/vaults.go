package relay

// Level 2: the relay holds a share of each vault's token and gives it out,
// sealed to the guardians, only after a release has waited out its delay by
// this relay's clock. See docs/DELAYED_RELEASE.md, section 6.

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/xbuyan/orizu/release"
	"github.com/xbuyan/orizu/vault"
	"golang.org/x/crypto/nacl/box"
)

const (
	// How many messages a vault keeps from each member and from the owner.
	// Separate limits, so no member can stop the owner's veto.
	maxMemberMessages = 100
	maxOwnerMessages  = 1000
)

var vaultIDPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

type storedMessage struct {
	Message  release.Message `json:"message"`
	Received int64           `json:"received"`
}

type storedVault struct {
	Registration vault.Registration `json:"registration"`
	Messages     []storedMessage    `json:"messages"`
}

// vaultPath is inside a directory whose name is not a valid guardian ID, so
// the alert sweep never touches it. Vaults do not expire.
func (s *Store) vaultPath(id string) string {
	return filepath.Join(s.baseDir, ".vaults", id+".json")
}

func (s *Store) loadVault(id string) (*storedVault, error) {
	if !vaultIDPattern.MatchString(id) {
		return nil, fs.ErrNotExist
	}
	data, err := os.ReadFile(s.vaultPath(id))
	if err != nil {
		return nil, err
	}
	var v storedVault
	return &v, json.Unmarshal(data, &v)
}

func (s *Store) saveVault(id string, v *storedVault) error {
	path := s.vaultPath(id)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path+".tmp", data, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

func readBody(w http.ResponseWriter, r *http.Request, into any) bool {
	data, err := io.ReadAll(io.LimitReader(r.Body, maxAlertBodySize+1))
	if err != nil || len(data) > maxAlertBodySize || json.Unmarshal(data, into) != nil {
		http.Error(w, "bad request body", http.StatusBadRequest)
		return false
	}
	return true
}

func internalError(w http.ResponseWriter, err error) {
	log.Printf("relay: vault: %v", err)
	http.Error(w, "internal error", http.StatusInternalServerError)
}

// vaultFor loads the vault named in the request, or answers with an error.
func (s *Server) vaultFor(w http.ResponseWriter, r *http.Request) (*storedVault, bool) {
	v, err := s.store.loadVault(r.PathValue("id"))
	if errors.Is(err, fs.ErrNotExist) {
		http.Error(w, "no such vault", http.StatusNotFound)
		return nil, false
	}
	if err != nil {
		internalError(w, err)
		return nil, false
	}
	return v, true
}

// handleRegister accepts a vault from an owner on the senders list. A vault
// cannot be changed afterwards; rotating the keys makes a new one.
func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var reg vault.Registration
	if !readBody(w, r, &reg) {
		return
	}
	if reg.Check() != nil {
		http.Error(w, "bad registration", http.StatusBadRequest)
		return
	}
	if s.signed == nil || !s.signed.allowed[string(reg.OwnerKey)] {
		http.Error(w, "this owner is not on the relay's senders list", http.StatusForbidden)
		return
	}
	s.vaultMu.Lock()
	defer s.vaultMu.Unlock()
	id := vault.ID(reg.OwnerKey, reg.SetID)
	old, err := s.store.loadVault(id)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if err := s.store.saveVault(id, &storedVault{Registration: reg}); err != nil {
			internalError(w, err)
			return
		}
	case err != nil:
		internalError(w, err)
		return
	case !bytes.Equal(old.Registration.Signature, reg.Signature):
		http.Error(w, "a different vault is already registered for this key set", http.StatusConflict)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

// handleVaultMessage keeps a request, veto or hold signed by someone in the
// vault, and notes when it first arrived.
func (s *Server) handleVaultMessage(w http.ResponseWriter, r *http.Request) {
	var m release.Message
	if !readBody(w, r, &m) {
		return
	}
	s.vaultMu.Lock()
	defer s.vaultMu.Unlock()
	v, ok := s.vaultFor(w, r)
	if !ok {
		return
	}
	rules := v.Registration.Rules()
	var signed bool
	limit := maxMemberMessages
	switch {
	case m.From == release.Owner:
		signed, limit = m.Verify(rules.OwnerKey), maxOwnerMessages
	case m.Kind == release.Request:
		signed = m.Verify(rules.Guardians[m.From])
	case m.Kind == release.Veto:
		signed = m.Verify(rules.Alternates[m.From])
	}
	if !signed || !bytes.Equal(m.SetID, rules.SetID) {
		http.Error(w, "not signed by a member of this vault", http.StatusForbidden)
		return
	}
	now := s.now()
	if m.SignedAt > now.Add(release.MaxClockSkew).Unix() {
		http.Error(w, "dated in the future", http.StatusBadRequest)
		return
	}
	count := 0
	for _, old := range v.Messages {
		if bytes.Equal(old.Message.ID(), m.ID()) {
			w.WriteHeader(http.StatusCreated) // the first arrival stands
			return
		}
		if old.Message.From == m.From {
			count++
		}
	}
	if count >= limit {
		http.Error(w, "too many messages from this member", http.StatusTooManyRequests)
		return
	}
	v.Messages = append(v.Messages, storedMessage{Message: m, Received: now.Unix()})
	if err := s.store.saveVault(r.PathValue("id"), v); err != nil {
		internalError(w, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

// VaultStatus is what a relay says about a vault. Shares are empty until the
// release is mature.
type VaultStatus struct {
	Phase    release.Phase     `json:"phase"`
	Filed    []string          `json:"filed"`
	MatureAt time.Time         `json:"mature_at"`
	Shares   map[string][]byte `json:"shares,omitempty"` // guardian ID to sealed share
}

func (v *storedVault) status(now time.Time) (VaultStatus, error) {
	msgs := make([]release.Message, len(v.Messages))
	for i, stored := range v.Messages {
		msgs[i] = stored.Message
		msgs[i].Received = stored.Received // unused for the owner's
	}
	st, err := release.Evaluate(v.Registration.Rules(), release.Evidence{}, msgs, now)
	if err != nil {
		return VaultStatus{}, err
	}
	out := VaultStatus{Phase: st.Phase, Filed: st.Filed, MatureAt: st.MatureAt}
	if st.Phase != release.Mature {
		return out, nil
	}
	share, err := json.Marshal(v.Registration.Share)
	if err != nil {
		return out, err
	}
	out.Shares = map[string][]byte{}
	for _, m := range v.Registration.Members {
		if m.Alternate {
			continue
		}
		sealed, err := box.SealAnonymous(nil, share, (*[32]byte)(m.BoxKey), rand.Reader)
		if err != nil {
			return out, err
		}
		out.Shares[m.ID] = sealed
	}
	return out, nil
}

// handleVault needs no authentication: the name is known only to members,
// and a share can be opened only by the guardian it is sealed to.
func (s *Server) handleVault(w http.ResponseWriter, r *http.Request) {
	s.vaultMu.Lock()
	v, ok := s.vaultFor(w, r)
	s.vaultMu.Unlock()
	if !ok {
		return
	}
	status, err := v.status(s.now())
	if err != nil {
		internalError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(status)
}
