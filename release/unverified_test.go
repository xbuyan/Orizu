package release

import (
	"crypto/ed25519"
	"testing"
	"time"
)

// A reader that times requests by arrival: a guardian who dates a request
// ahead cannot carry it past the owner's veto.
func TestPostDatedRequestDoesNotOutliveVeto(t *testing.T) {
	owner, ownerKey, _ := ed25519.GenerateKey(nil)
	now := time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC)
	r := Rules{SetID: []byte("set"), Threshold: 2, OwnerKey: owner, Unverified: true, Guardians: map[string]ed25519.PublicKey{}}
	var msgs []Message
	for _, id := range []string{"a", "b"} {
		pub, key, _ := ed25519.GenerateKey(nil)
		r.Guardians[id] = pub
		m := Message{Kind: Request, SetID: r.SetID, From: id, SignedAt: now.Add(20 * time.Hour).Unix()}.Sign(key)
		m.Received = now.Unix()
		msgs = append(msgs, m)
	}
	veto := Message{Kind: Veto, SetID: r.SetID, From: Owner, SignedAt: now.Add(time.Hour).Unix()}.Sign(ownerKey)
	st, err := Evaluate(r, Evidence{}, append(msgs, veto), now.Add(2*time.Hour))
	if err != nil || st.Phase != Idle {
		t.Errorf("after the veto: %s %v", st.Phase, err)
	}
}
