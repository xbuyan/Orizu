package relay

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/xbuyan/orizu/release"
	"github.com/xbuyan/orizu/vault"
	"github.com/xbuyan/sharekit/shamir"
	"golang.org/x/crypto/nacl/box"
)

type vaultEnv struct {
	t     *testing.T
	store *Store
	url   string
	now   time.Time
	owner ed25519.PrivateKey
	keys  map[string]ed25519.PrivateKey
	boxes map[string][2]*[32]byte
	reg   vault.Registration
	id    string
}

// newVaultEnv registers a 2 of 2 vault with alternate c on a real server
// whose clock the test controls.
func newVaultEnv(t *testing.T) *vaultEnv {
	t.Helper()
	store, err := NewStore(t.TempDir(), DefaultExpiry)
	if err != nil {
		t.Fatal(err)
	}
	e := &vaultEnv{t: t, store: store, now: time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC),
		keys: map[string]ed25519.PrivateKey{}, boxes: map[string][2]*[32]byte{}}
	ownerPub, owner, _ := ed25519.GenerateKey(nil)
	e.owner = owner
	s := NewServerWithRateLimit(store, "token", 1000, 1000)
	s.now = func() time.Time { return e.now }
	s.AllowSenders([]Sender{{Name: "owner", PublicKey: ownerPub}})
	server := httptest.NewServer(s.Handler())
	t.Cleanup(server.Close)
	e.url = server.URL

	setID := bytes.Repeat([]byte{5}, 32)
	reg := vault.Registration{OwnerKey: ownerPub, SetID: setID, Threshold: 2,
		Share: shamir.Share{X: 1, YVal: bytes.Repeat([]byte{9}, 32)}}
	for _, id := range []string{"a", "b", "c"} {
		pub, priv, _ := ed25519.GenerateKey(nil)
		boxPub, boxPriv, err := box.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		e.keys[id], e.boxes[id] = priv, [2]*[32]byte{boxPub, boxPriv}
		reg.Members = append(reg.Members, vault.Member{ID: id, SignKey: pub, BoxKey: boxPub[:], Alternate: id == "c"})
	}
	e.reg, err = reg.Sign(owner)
	if err != nil {
		t.Fatal(err)
	}
	e.id = vault.ID(ownerPub, setID)
	if code := e.post("/vaults", e.reg); code != http.StatusCreated {
		t.Fatalf("registering: %d", code)
	}
	return e
}

func (e *vaultEnv) post(path string, v any) int {
	e.t.Helper()
	data, _ := json.Marshal(v)
	resp, err := http.Post(e.url+path, "application/json", bytes.NewReader(data))
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// message builds a signed message dated offset from the relay's clock.
func (e *vaultEnv) message(from string, kind release.Kind, offset time.Duration) release.Message {
	m := release.Message{Kind: kind, From: from, SetID: e.reg.SetID, SignedAt: e.now.Add(offset).Unix(), Reason: release.Duress}
	if from == release.Owner {
		return m.Sign(e.owner)
	}
	return m.Sign(e.keys[from])
}

func (e *vaultEnv) send(m release.Message) int { return e.post("/vaults/"+e.id+"/messages", m) }

func (e *vaultEnv) status() VaultStatus {
	e.t.Helper()
	resp, err := http.Get(e.url + "/vaults/" + e.id)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var st VaultStatus
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		e.t.Fatal(err)
	}
	return st
}

func TestVaultReleasesOnlyAfterItsOwnDelay(t *testing.T) {
	e := newVaultEnv(t)
	// Backdated by a year, and claiming duress: neither shortens the wait.
	for _, id := range []string{"a", "b"} {
		if code := e.send(e.message(id, release.Request, -365*24*time.Hour)); code != http.StatusCreated {
			t.Fatalf("request from %s: %d", id, code)
		}
	}
	filed := e.now
	for _, wait := range []time.Duration{0, release.DuressDelay, release.DefaultDelay - time.Second} {
		e.now = filed.Add(wait)
		if st := e.status(); st.Phase != release.Pending || len(st.Shares) != 0 {
			t.Fatalf("after %v: %s with %d share(s)", wait, st.Phase, len(st.Shares))
		}
	}
	e.now = filed.Add(release.DefaultDelay)
	st := e.status()
	if st.Phase != release.Mature || len(st.Shares) != 2 {
		t.Fatalf("after the delay: %s with %d share(s)", st.Phase, len(st.Shares))
	}
	plain, ok := box.OpenAnonymous(nil, st.Shares["a"], e.boxes["a"][0], e.boxes["a"][1])
	var share shamir.Share
	if !ok || json.Unmarshal(plain, &share) != nil || !bytes.Equal(share.YVal, e.reg.Share.YVal) {
		t.Fatal("guardian a cannot read the released share")
	}
	if _, ok := box.OpenAnonymous(nil, st.Shares["b"], e.boxes["a"][0], e.boxes["a"][1]); ok {
		t.Error("guardian a opened b's copy")
	}
}

func TestVaultVeto(t *testing.T) {
	e := newVaultEnv(t)
	a := e.message("a", release.Request, 0)
	e.send(a)
	e.send(e.message("b", release.Request, 0))
	e.now = e.now.Add(24 * time.Hour)
	veto := e.message(release.Owner, release.Veto, 0)
	if code := e.send(veto); code != http.StatusCreated {
		t.Fatalf("veto: %d", code)
	}
	if st := e.status(); st.Phase != release.Idle {
		t.Fatalf("after the veto: %s", st.Phase)
	}
	// Sending a vetoed request again does not give it a new arrival time.
	e.now = e.now.Add(24 * time.Hour)
	e.send(a)
	if st := e.status(); len(st.Filed) != 0 {
		t.Errorf("a replayed request counts: %v", st.Filed)
	}
	// Nor does a replayed veto remove what was asked after it.
	e.send(e.message("a", release.Request, 0))
	e.send(e.message("b", release.Request, 0))
	e.send(veto)
	if st := e.status(); st.Phase != release.Pending {
		t.Errorf("after new requests and an old veto: %s", st.Phase)
	}
}

func TestVaultRefuses(t *testing.T) {
	e := newVaultEnv(t)
	_, stranger, _ := ed25519.GenerateKey(nil)
	for name, m := range map[string]release.Message{
		"a stranger":             e.message("a", release.Request, 0).Sign(stranger),
		"an alternate's request": e.message("c", release.Request, 0),
		"a guardian's veto":      e.message("a", release.Veto, 0),
	} {
		if code := e.send(m); code != http.StatusForbidden {
			t.Errorf("%s: %d", name, code)
		}
	}
	if code := e.send(e.message("a", release.Request, 48*time.Hour)); code != http.StatusBadRequest {
		t.Errorf("future request: %d", code)
	}

	changed := e.reg
	changed.DelayDays = 3
	if code := e.post("/vaults", changed); code != http.StatusBadRequest {
		t.Errorf("altered registration: %d", code)
	}
	changed, _ = changed.Sign(e.owner)
	if code := e.post("/vaults", changed); code != http.StatusConflict {
		t.Errorf("replacing a vault: %d", code)
	}
	if code := e.post("/vaults", e.reg); code != http.StatusCreated {
		t.Errorf("registering the same again: %d", code)
	}
	pub, other, _ := ed25519.GenerateKey(nil)
	foreign := e.reg
	foreign.OwnerKey = pub
	foreign, _ = foreign.Sign(other)
	if code := e.post("/vaults", foreign); code != http.StatusForbidden {
		t.Errorf("an owner not on the senders list: %d", code)
	}

	// One member's limit does not block the owner.
	for i := range maxMemberMessages {
		m := e.message("a", release.Request, -time.Duration(i)*time.Second)
		if code := e.send(m); code != http.StatusCreated {
			t.Fatalf("message %d: %d", i, code)
		}
	}
	if code := e.send(e.message("a", release.Request, -time.Hour)); code != http.StatusTooManyRequests {
		t.Errorf("past the limit: %d", code)
	}
	if code := e.send(e.message("b", release.Request, 0)); code != http.StatusCreated {
		t.Errorf("another member: %d", code)
	}
	// A message already held is not counted again.
	if code := e.send(e.message("a", release.Request, 0)); code != http.StatusCreated {
		t.Errorf("a repeat at the limit: %d", code)
	}
	if code := e.send(e.message(release.Owner, release.Veto, 0)); code != http.StatusCreated {
		t.Errorf("the owner's veto: %d", code)
	}

	if _, err := e.store.RemoveExpired(time.Now().Add(10 * DefaultExpiry)); err != nil {
		t.Fatal(err)
	}
	if st := e.status(); st.Phase != release.Idle {
		t.Errorf("after the sweep: %s", st.Phase)
	}
}

func TestVaultOwnerDuressVetoKeepsTheFullDelay(t *testing.T) {
	e := newVaultEnv(t)
	e.send(e.message("a", release.Request, 0))
	e.send(e.message("b", release.Request, 0))
	veto := e.message(release.Owner, release.Veto, 0)
	veto.UnderDuress = 1
	if code := e.send(veto.Sign(e.owner)); code != http.StatusCreated {
		t.Fatalf("veto: %d", code)
	}
	e.now = e.now.Add(release.DuressDelay + time.Hour)
	if st := e.status(); st.Phase != release.Pending || len(st.Shares) != 0 {
		t.Errorf("after a duress veto: %s with %d share(s)", st.Phase, len(st.Shares))
	}
}

// A veto the relay never got, sent by someone later, must not remove requests
// made after it was signed.
func TestVaultLateOldVeto(t *testing.T) {
	e := newVaultEnv(t)
	old := e.message(release.Owner, release.Veto, 0)
	e.now = e.now.Add(30 * 24 * time.Hour)
	e.send(e.message("a", release.Request, 0))
	e.send(e.message("b", release.Request, 0))
	e.send(old)
	if st := e.status(); st.Phase != release.Pending {
		t.Errorf("after an old veto arrived late: %s", st.Phase)
	}
}
