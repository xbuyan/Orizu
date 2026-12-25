package main

import (
	"encoding/json"
	"testing"

	"github.com/xbuyan/orizu/internal/config"
	"github.com/xbuyan/orizu/internal/relay"
)

func TestSendersFor(t *testing.T) {
	owner, guardian := make([]byte, 32), make([]byte, 32)
	guardian[0] = 1
	senders, missing := sendersFor(owner, []config.Guardian{{ID: "a", SignKey: guardian}, {ID: "b"}})
	if len(missing) != 1 || missing[0] != "b" {
		t.Fatalf("missing = %v", missing)
	}
	data, err := json.Marshal(senders)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := relay.ParseSenders(data); err != nil || len(got) != 2 {
		t.Fatalf("relay rejects the list: %v", err)
	}
}
