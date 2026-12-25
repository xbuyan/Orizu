package relay

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSignedPost(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(nil)
	_, stranger, _ := ed25519.GenerateKey(nil)
	store, err := NewStore(t.TempDir(), DefaultExpiry)
	if err != nil {
		t.Fatal(err)
	}
	server := NewServerWithRateLimit(store, "", 1000, 1000) // no shared token
	server.AllowSenders([]Sender{{Name: "owner", PublicKey: pub}})
	ts := httptest.NewServer(server.Handler())
	defer ts.Close()

	now := time.Now()
	send := func(signer ed25519.PrivateKey, signedInbox, inbox string, signedBody, body []byte, at time.Time) int {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/alerts/"+inbox, bytes.NewReader(body))
		signRequest(req, signer, signedInbox, signedBody, at)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	x, y := []byte("x"), []byte("y")
	if got := send(key, "g1", "g1", x, x, now); got != http.StatusCreated {
		t.Fatalf("valid post: %d", got)
	}
	for name, got := range map[string]int{
		"replay":       send(key, "g1", "g1", x, x, now),
		"stranger":     send(stranger, "g1", "g1", y, y, now),
		"other inbox":  send(key, "g1", "g2", y, y, now),
		"changed body": send(key, "g1", "g1", x, y, now),
		"too old":      send(key, "g1", "g1", y, y, now.Add(-2*maxSignatureAge)),
		"too new":      send(key, "g1", "g1", y, y, now.Add(2*maxSignatureAge)),
	} {
		if got != http.StatusUnauthorized {
			t.Errorf("%s: status %d", name, got)
		}
	}
	if err := NewClient(ts.URL, "").Post("g1", y); err == nil {
		t.Error("unsigned post with no token accepted")
	}
	if err := NewClient(ts.URL, "").WithSigner(key).Post("g1", y); err != nil {
		t.Errorf("signing client: %v", err)
	}

	// While the token still exists, either proof is enough.
	server.postToken = "tok"
	for name, c := range map[string]*Client{
		"good token, unlisted key": NewClient(ts.URL, "tok").WithSigner(stranger),
		"bad token, listed key":    NewClient(ts.URL, "bad").WithSigner(key),
	} {
		if err := c.Post("g1", []byte(name)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := NewClient(ts.URL, "bad").WithSigner(stranger).Post("g1", y); err == nil {
		t.Error("bad token and unlisted key accepted")
	}
}

func TestParseSenders(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(nil)
	good := Sender{Name: "a", PublicKey: pub}
	for name, list := range map[string][]Sender{"empty": {}, "short": {{PublicKey: []byte{1}}}, "twice": {good, good}} {
		data, _ := json.Marshal(list)
		if _, err := ParseSenders(data); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	data, _ := json.Marshal([]Sender{good})
	if got, err := ParseSenders(data); err != nil || len(got) != 1 {
		t.Errorf("good list: %v %v", got, err)
	}
}
