// Package release is Level 1 of Orizu's delayed release: the signed
// request, veto and hold messages, and the rules that turn them into a
// state. It is pure: no files, no network, no clock of its own. See
// docs/DELAYED_RELEASE.md.
package release

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
)

// Kind is what a message asks for.
type Kind string

const (
	Request Kind = "request"
	Veto    Kind = "veto"
	Hold    Kind = "hold"
)

// Reason is why a guardian filed a request.
type Reason string

const (
	Overdue Reason = "overdue"
	Duress  Reason = "duress"
)

// Owner is the From value of the owner's own messages.
const Owner = "owner"

// Message is one signed request, veto or hold. Times are Unix seconds.
type Message struct {
	Kind     Kind   `json:"kind"`
	SetID    []byte `json:"set_id"` // which key set this is about
	From     string `json:"from"`
	SignedAt int64  `json:"signed_at"`

	// Request only: the newest owner check-in the guardian has seen.
	LastSeen int64  `json:"last_seen"`
	Reason   Reason `json:"reason"`

	// Veto only: the IDs of the requests the signer saw.
	Answers [][]byte `json:"answers"`

	// Hold only: no release before this time.
	Until int64 `json:"until"`

	// UnderDuress is 1 if the owner used the duress passphrase. It is
	// always encoded, so both cases produce a message of the same length.
	UnderDuress uint8 `json:"under_duress"`

	Signature []byte `json:"sig"`

	// Received is when the reader got a guardian's or alternate's message
	// (the owner's messages always count from SignedAt),
	// for a reader that must not trust SignedAt. It is never sent or signed.
	Received int64 `json:"-"`
}

// at is when the message counts as made.
func (m Message) at() int64 {
	if m.Received != 0 {
		return m.Received
	}
	return m.SignedAt
}

func (m Message) signedBytes() []byte {
	m.Signature = nil
	data, err := json.Marshal(m)
	if err != nil { // only fixed types above, so this cannot happen
		panic(err)
	}
	return append([]byte("orizu-release-v1\x00"), data...)
}

// ID identifies a message's content.
func (m Message) ID() []byte {
	sum := sha256.Sum256(m.signedBytes())
	return sum[:]
}

// Sign returns m signed with key.
func (m Message) Sign(key ed25519.PrivateKey) Message {
	m.Signature = ed25519.Sign(key, m.signedBytes())
	return m
}

// Verify reports whether key signed m.
func (m Message) Verify(key ed25519.PublicKey) bool { return m.signedBy(key) }

func (m Message) signedBy(key ed25519.PublicKey) bool {
	return len(key) == ed25519.PublicKeySize && ed25519.Verify(key, m.signedBytes(), m.Signature)
}
