package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/xbuyan/orizu/alert"
	"github.com/xbuyan/orizu/internal/relay"
	"github.com/xbuyan/orizu/recovery"
	"github.com/xbuyan/orizu/release"
	"github.com/xbuyan/orizu/vault"
)

// vaultRelays starts n relays that accept vaults from owner.
func vaultRelays(t *testing.T, owner ed25519.PublicKey, n int) (urls []string, servers []*httptest.Server) {
	t.Helper()
	for range n {
		store, err := relay.NewStore(t.TempDir(), relay.DefaultExpiry)
		if err != nil {
			t.Fatal(err)
		}
		s := relay.NewServerWithRateLimit(store, "token", 1000, 1000)
		s.AllowSenders([]relay.Sender{{Name: "owner", PublicKey: owner}})
		server := httptest.NewServer(s.Handler())
		t.Cleanup(server.Close)
		urls, servers = append(urls, server.URL), append(servers, server)
	}
	return urls, servers
}

func TestLevel2DistributeAndVeto(t *testing.T) {
	w := newWorld(t)
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	pub := w.state.Identity.Public
	urls, servers := vaultRelays(t, pub, 3)
	cfg.VaultRelays, cfg.VaultThreshold = urls, 2

	_, setID, _, err := generateAndDistributeKeypair(cfg, w.owner)
	if err != nil {
		t.Fatal(err)
	}
	// What the guardians hold rebuilds a locked key, not the key.
	var payloads []recovery.SharePayload
	for _, id := range []string{"a", "b"} {
		payloads = append(payloads, w.sharePayload(t, id))
	}
	locked, err := recovery.Recover(payloads)
	if err != nil || len(locked) != vault.LockedSize {
		t.Fatalf("guardians rebuilt %d bytes: %v", len(locked), err)
	}
	if payloads[0].VaultThreshold != 2 || len(payloads[0].VaultRelays) != 3 || !bytes.Equal(payloads[0].Fingerprint, setID) {
		t.Errorf("share payload: %+v", payloads[0])
	}

	// Requests filed with the relays alone still reach the owner.
	w.state.SetID, w.state.Vaults = setID, []vaultRef{{SetID: setID, Relays: urls}}
	id := vault.ID(pub, setID)
	for _, guardian := range []string{"a", "b"} {
		m := release.Message{Kind: release.Request, SetID: setID, From: guardian, SignedAt: w.now.Unix(), Reason: release.Duress}
		for _, url := range urls {
			if err := relay.NewClient(url, "").PostVault(id, m.Sign(w.members[guardian].sign)); err != nil {
				t.Fatal(err)
			}
		}
	}
	var out bytes.Buffer
	reportVaults(&out, w.state.Vaults, pub)
	if strings.Count(out.String(), "release pending, asked by a, b") != 3 || strings.Contains(out.String(), "duress") {
		t.Fatalf("owner sees:\n%s", out.String())
	}

	if err := veto(io.Discard, cfg, w.state, w.owner, false, w.now); err != nil {
		t.Fatal(err)
	}
	for _, url := range urls {
		st, err := relay.NewClient(url, "").Vault(id)
		if err != nil || st.Phase != release.Idle || len(st.Filed) != 0 {
			t.Errorf("after the veto %s: %+v %v", url, st, err)
		}
	}

	// A veto that misses a relay is not reported as sent.
	servers[2].Close()
	if err := veto(io.Discard, cfg, w.state, w.owner, false, w.now); err == nil {
		t.Error("a veto that missed a relay was reported as sent")
	}

	// And a distribution that cannot register everywhere sends no share.
	before := len(w.received(t, "a")) + len(w.shares(t, "a"))
	if _, _, _, err := generateAndDistributeKeypair(cfg, w.owner); err == nil {
		t.Error("distributed with a relay down")
	}
	if after := len(w.received(t, "a")) + len(w.shares(t, "a")); after != before {
		t.Errorf("sent %d more message(s) to a guardian", after-before)
	}
}

func (w *world) shares(t *testing.T, id string) []recovery.SharePayload {
	t.Helper()
	blobs, err := w.client.Fetch(id)
	if err != nil {
		t.Fatal(err)
	}
	var out []recovery.SharePayload
	for _, blob := range blobs {
		a, err := alert.Open(blob, w.members[id].boxPub, w.members[id].boxPriv)
		if err != nil {
			t.Fatal(err)
		}
		if a.Type != alert.Share {
			continue
		}
		var p recovery.SharePayload
		if err := json.Unmarshal(a.Data, &p); err != nil {
			t.Fatal(err)
		}
		out = append(out, p)
	}
	return out
}

func (w *world) sharePayload(t *testing.T, id string) recovery.SharePayload {
	t.Helper()
	all := w.shares(t, id)
	if len(all) != 1 {
		t.Fatalf("%s holds %d shares", id, len(all))
	}
	return all[0]
}
