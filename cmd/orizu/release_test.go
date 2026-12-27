package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/xbuyan/orizu/alert"
	"github.com/xbuyan/orizu/identity"
	"github.com/xbuyan/orizu/internal/relay"
	"github.com/xbuyan/orizu/release"
	"golang.org/x/crypto/nacl/box"
)

type member struct {
	boxPub, boxPriv *[32]byte
	signPub         ed25519.PublicKey
	sign            ed25519.PrivateKey
}

type world struct {
	members map[string]member
	owner   ed25519.PrivateKey
	state   *ownerState
	client  *relay.Client
	server  *httptest.Server
	now     time.Time
}

// newWorld sets up an owner with guardians a and b and alternate c, a real
// relay, and a home directory of its own.
func newWorld(t *testing.T) *world {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	store, err := relay.NewStore(t.TempDir(), relay.DefaultExpiry)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(relay.NewServerWithRateLimit(store, "token", 1000, 1000).Handler())
	t.Cleanup(server.Close)

	w := &world{members: map[string]member{}, server: server, client: relay.NewClient(server.URL, "token"), now: time.Now()}
	entry := map[string]map[string]any{}
	for _, id := range []string{"a", "b", "c"} {
		var m member
		m.boxPub, m.boxPriv, err = box.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		m.signPub, m.sign, _ = ed25519.GenerateKey(nil)
		w.members[id] = m
		entry[id] = map[string]any{"id": id, "pub_key": base64.StdEncoding.EncodeToString(m.boxPub[:]), "sign_key": []byte(m.signPub)}
	}
	data, _ := json.Marshal(map[string]any{"relay_url": server.URL, "post_token": "token", "threshold": 2,
		"guardians": []any{entry["a"], entry["b"]}, "alternates": []any{entry["c"]}})
	path, err := configPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	var pub ed25519.PublicKey
	pub, w.owner, _ = ed25519.GenerateKey(nil)
	w.state = &ownerState{Identity: &identity.Identity{Public: pub}, SetID: []byte("set")}
	return w
}

// post seals a release message from a member to the owner inbox.
func (w *world) post(t *testing.T, m release.Message) {
	t.Helper()
	boxPub, _, err := identity.BoxKey(w.owner)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(m)
	sealed, err := alert.Seal(alert.Alert{Type: alert.Release, Timestamp: w.now, Data: data}, &boxPub)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.client.Post(release.Owner, sealed); err != nil {
		t.Fatal(err)
	}
}

func (w *world) request(t *testing.T, id string, reason release.Reason) release.Message {
	m := release.Message{Kind: release.Request, SetID: []byte("set"), From: id, SignedAt: w.now.Add(-time.Hour).Unix(), Reason: reason}
	m = m.Sign(w.members[id].sign)
	w.post(t, m)
	return m
}

// received returns the release messages waiting for a member.
func (w *world) received(t *testing.T, id string) []release.Message {
	t.Helper()
	blobs, err := w.client.Fetch(id)
	if err != nil {
		t.Fatal(err)
	}
	var out []release.Message
	for _, blob := range blobs {
		a, err := alert.Open(blob, w.members[id].boxPub, w.members[id].boxPriv)
		if err != nil {
			t.Fatal(err)
		}
		if a.Type != alert.Release {
			continue
		}
		var m release.Message
		if err := json.Unmarshal(a.Data, &m); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

func (w *world) phase(t *testing.T, msgs []release.Message) release.Phase {
	t.Helper()
	rules := release.Rules{SetID: []byte("set"), Threshold: 2, OwnerKey: w.state.Identity.Public,
		Guardians: map[string]ed25519.PublicKey{"a": w.members["a"].signPub, "b": w.members["b"].signPub}}
	// The guardians saw a duress signal before the requests were filed.
	seen := release.Evidence{Duress: []time.Time{w.now.Add(-2 * time.Hour)}}
	st, err := release.Evaluate(rules, seen, msgs, w.now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	return st.Phase
}

func TestVeto(t *testing.T) {
	var outputs []string
	for _, under := range []bool{false, true} {
		w := newWorld(t)
		requests := []release.Message{w.request(t, "a", release.Overdue), w.request(t, "b", release.Duress)}
		if got := w.phase(t, requests); got != release.Pending {
			t.Fatalf("before the veto: %s", got)
		}
		cfg, err := loadConfig()
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := veto(&out, cfg, w.state, w.owner, under, w.now); err != nil {
			t.Fatal(err)
		}
		outputs = append(outputs, out.String())
		if strings.Contains(strings.ToLower(out.String()), "duress") {
			t.Errorf("the screen mentions duress:\n%s", out.String())
		}

		for _, id := range []string{"a", "b", "c"} {
			got := w.received(t, id)
			if len(got) != 1 || got[0].Kind != release.Veto || len(got[0].Answers) != 2 || !got[0].Verify(w.state.Identity.Public) {
				t.Fatalf("%s did not get one genuine veto of both requests: %+v", id, got)
			}
		}
		want := release.Idle
		if under {
			want = release.Pending
		}
		if got := w.phase(t, append(requests, w.received(t, "a")...)); got != want {
			t.Errorf("under duress %v: phase %s, want %s", under, got, want)
		}

		in, err := loadInbox()
		if err != nil {
			t.Fatal(err)
		}
		if len(in.pending()) != 0 {
			t.Errorf("under duress %v: the owner still sees requests after vetoing", under)
		}
		path, _ := inboxPath()
		data, _ := os.ReadFile(path)
		if bytes.Contains(data, []byte("duress")) {
			t.Errorf("release.json records a reason: %s", data)
		}
	}
	// Timestamps come from one clock reading per run; compare the words.
	words := func(s string) int { return len(strings.Fields(s)) }
	if words(outputs[0]) != words(outputs[1]) {
		t.Errorf("normal and duress output differ:\n%s\n---\n%s", outputs[0], outputs[1])
	}
}

func TestUndeliveredVetoIsNotRecorded(t *testing.T) {
	w := newWorld(t)
	w.request(t, "a", release.Overdue)
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	showRequests(io.Discard, cfg, w.owner, w.now)
	w.server.Close()
	if err := veto(io.Discard, cfg, w.state, w.owner, false, w.now); err == nil {
		t.Fatal("a veto that reached nobody was reported as sent")
	}
	in, err := loadInbox()
	if err != nil {
		t.Fatal(err)
	}
	if in.VetoedAt != 0 || len(in.pending()) != 1 {
		t.Errorf("recorded as vetoed: %+v", in)
	}
}

func TestHoldAndRejected(t *testing.T) {
	w := newWorld(t)
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	w.state.SetID = nil
	if err := hold(io.Discard, cfg, w.state, w.owner, false, 21, w.now); err != errNoKeySet {
		t.Fatalf("hold without a key set: %v", err)
	}
	w.state.SetID = []byte("set")
	if err := hold(io.Discard, cfg, w.state, w.owner, false, 21, w.now); err != nil {
		t.Fatal(err)
	}
	got := w.received(t, "a")
	if len(got) != 1 || got[0].Kind != release.Hold || got[0].Until != w.now.Add(21*24*time.Hour).Unix() || !got[0].Verify(w.state.Identity.Public) {
		t.Fatalf("hold received: %+v", got)
	}

	// A stranger's request, and a guardian posing as an alternate.
	_, stranger, _ := ed25519.GenerateKey(nil)
	w.post(t, release.Message{Kind: release.Request, From: "a", SetID: []byte("set")}.Sign(stranger))
	w.post(t, release.Message{Kind: release.Veto, From: "a", SetID: []byte("set")}.Sign(w.members["a"].sign))
	var out bytes.Buffer
	showRequests(&out, cfg, w.owner, w.now)
	if !strings.Contains(out.String(), "2 release message(s)") || !strings.Contains(out.String(), "No release requests waiting") {
		t.Errorf("forged messages:\n%s", out.String())
	}
}

func TestArguments(t *testing.T) {
	for _, bad := range [][]string{nil, {"-1"}, {"91"}, {"x"}, {"1", "2"}} {
		if _, err := holdDays(bad); err == nil {
			t.Errorf("hold %v accepted", bad)
		}
	}
	for _, bad := range [][]string{{"1s"}, {"x"}, {"1h", "2h"}} {
		if _, err := watchEvery(bad); err == nil {
			t.Errorf("watch %v accepted", bad)
		}
	}
}
