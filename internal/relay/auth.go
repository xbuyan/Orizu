package relay

// Signed posts: each sender has its own Ed25519 key, registered with the
// relay, so one can be removed without changing everyone else's access.
// The relay therefore learns which registered key posted each alert.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"
)

const (
	headerKey       = "Orizu-Key"
	headerTime      = "Orizu-Time"
	headerSignature = "Orizu-Signature"

	// maxSignatureAge allows for clocks that disagree, in either direction.
	maxSignatureAge = 5 * time.Minute
)

// Sender is one party allowed to post.
type Sender struct {
	Name      string `json:"name"`
	PublicKey []byte `json:"public_key"` // base64 in JSON
}

// ParseSenders reads a JSON list of senders.
func ParseSenders(data []byte) ([]Sender, error) {
	var senders []Sender
	if err := json.Unmarshal(data, &senders); err != nil {
		return nil, fmt.Errorf("relay: parsing senders: %w", err)
	}
	if len(senders) == 0 {
		return nil, errors.New("relay: the senders list is empty")
	}
	seen := map[string]bool{}
	for _, s := range senders {
		if len(s.PublicKey) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("relay: sender %q: public key must be %d bytes", s.Name, ed25519.PublicKeySize)
		}
		if seen[string(s.PublicKey)] {
			return nil, fmt.Errorf("relay: sender %q: key listed twice", s.Name)
		}
		seen[string(s.PublicKey)] = true
	}
	return senders, nil
}

// signedMessage binds a signature to one inbox, time and body.
func signedMessage(inbox string, unix int64, body []byte) []byte {
	msg := []byte("orizu-post-v1\x00")
	msg = binary.BigEndian.AppendUint64(msg, uint64(len(inbox)))
	msg = append(msg, inbox...)
	msg = binary.BigEndian.AppendUint64(msg, uint64(unix))
	sum := sha256.Sum256(body)
	return append(msg, sum[:]...)
}

func signRequest(req *http.Request, key ed25519.PrivateKey, inbox string, body []byte, now time.Time) {
	enc := base64.StdEncoding.EncodeToString
	req.Header.Set(headerKey, enc(key.Public().(ed25519.PublicKey)))
	req.Header.Set(headerTime, strconv.FormatInt(now.Unix(), 10))
	req.Header.Set(headerSignature, enc(ed25519.Sign(key, signedMessage(inbox, now.Unix(), body))))
}

type signedAuth struct {
	allowed map[string]bool

	mu   sync.Mutex
	used map[string]time.Time // signature -> when it stops being acceptable
}

// AllowSenders lets these senders post with a signature. Call it before
// serving.
func (s *Server) AllowSenders(senders []Sender) {
	a := &signedAuth{allowed: map[string]bool{}, used: map[string]time.Time{}}
	for _, sender := range senders {
		a.allowed[string(sender.PublicKey)] = true
	}
	s.signed = a
}

// check accepts a signature once, from a registered key, while it is fresh.
func (a *signedAuth) check(h http.Header, inbox string, body []byte, now time.Time) bool {
	key, errKey := base64.StdEncoding.DecodeString(h.Get(headerKey))
	sig, errSig := base64.StdEncoding.DecodeString(h.Get(headerSignature))
	unix, errTime := strconv.ParseInt(h.Get(headerTime), 10, 64)
	if errKey != nil || errSig != nil || errTime != nil || !a.allowed[string(key)] {
		return false
	}
	at := time.Unix(unix, 0)
	if now.Sub(at) > maxSignatureAge || at.Sub(now) > maxSignatureAge {
		return false
	}
	if !ed25519.Verify(key, signedMessage(inbox, unix, body), sig) {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for old, until := range a.used {
		if now.After(until) {
			delete(a.used, old)
		}
	}
	if _, replay := a.used[string(sig)]; replay {
		return false
	}
	a.used[string(sig)] = at.Add(maxSignatureAge)
	return true
}
