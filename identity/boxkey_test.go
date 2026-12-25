package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"golang.org/x/crypto/nacl/box"
)

func TestBoxKey_OpensWhatIsSealedToIt(t *testing.T) {
	_, signing, _ := ed25519.GenerateKey(nil)
	pub, priv, err := BoxKey(signing)
	if err != nil {
		t.Fatal(err)
	}
	again, _, _ := BoxKey(signing)
	if pub != again {
		t.Fatal("not stable")
	}
	sealed, err := box.SealAnonymous(nil, []byte("request"), &pub, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := box.OpenAnonymous(nil, sealed, &pub, &priv); !ok || string(got) != "request" {
		t.Fatal("cannot open")
	}
}
