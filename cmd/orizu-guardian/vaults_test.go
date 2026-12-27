package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net/http/httptest"
	"testing"

	"github.com/xbuyan/orizu/internal/relay"
	"github.com/xbuyan/orizu/recovery"
	"github.com/xbuyan/orizu/release"
	"github.com/xbuyan/orizu/vault"
	"github.com/xbuyan/sharekit/shamir"
)

func TestGuardianAndVaultRelays(t *testing.T) {
	ownerPub, owner, _ := ed25519.GenerateKey(nil)
	store, err := relay.NewStore(t.TempDir(), relay.DefaultExpiry)
	if err != nil {
		t.Fatal(err)
	}
	s := relay.NewServerWithRateLimit(store, "token", 1000, 1000)
	s.AllowSenders([]relay.Sender{{Name: "owner", PublicKey: ownerPub}})
	server := httptest.NewServer(s.Handler())
	t.Cleanup(server.Close)

	setID := bytes.Repeat([]byte{3}, 32)
	reg := vault.Registration{OwnerKey: ownerPub, SetID: setID, Threshold: 2,
		Share: shamir.Share{X: 1, YVal: bytes.Repeat([]byte{4}, 32)}}
	keys := map[string]ed25519.PrivateKey{}
	for _, id := range []string{"a", "b"} {
		pub, priv, _ := ed25519.GenerateKey(nil)
		boxKey := make([]byte, 32)
		rand.Read(boxKey)
		keys[id] = priv
		reg.Members = append(reg.Members, vault.Member{ID: id, SignKey: pub, BoxKey: boxKey})
	}
	signed, err := reg.Sign(owner)
	if err != nil {
		t.Fatal(err)
	}
	if err := relay.NewClient(server.URL, "").Register(signed); err != nil {
		t.Fatal(err)
	}

	c := &guardianContext{setID: setID, pin: pinFile{PublicKey: ownerPub, VaultRelays: []string{server.URL}}}
	for _, id := range []string{"a", "b"} {
		if vaultsWaiting(c) {
			t.Fatal("waiting before two guardians asked")
		}
		m := release.Message{Kind: release.Request, SetID: setID, From: id, SignedAt: t0.Unix()}.Sign(keys[id])
		if err := sendToVaults(c, m); err != nil {
			t.Fatal(err)
		}
	}
	if !vaultsWaiting(c) {
		t.Error("two requests did not reach the relay")
	}
	// Not mature, so nothing is released.
	payload := recovery.SharePayload{OwnerKey: ownerPub, Fingerprint: setID, VaultRelays: c.pin.VaultRelays}
	var pub, priv [32]byte
	if got := releasedShares(io.Discard, payload, "a", &pub, &priv); len(got) != 0 {
		t.Errorf("released %d share(s) early", len(got))
	}
	server.Close()
	m := release.Message{Kind: release.Request, SetID: setID, From: "a"}.Sign(keys["a"])
	if sendToVaults(c, m) == nil {
		t.Error("a relay that is down was not reported")
	}
}
