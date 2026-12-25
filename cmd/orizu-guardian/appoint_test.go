package main

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xbuyan/orizu/alert"
	"github.com/xbuyan/orizu/recovery"
)

func TestPoll_AppointmentPinsAndLaterAddsInboxKey(t *testing.T) {
	e := newEnv(t, day(90))
	pub, priv, _ := ed25519.GenerateKey(nil)
	appointment := func(boxKey []byte) alert.Alert {
		data, err := json.Marshal(recovery.SharePayload{OwnerKey: pub, OwnerBoxKey: boxKey})
		if err != nil {
			t.Fatal(err)
		}
		return alert.Alert{Type: alert.Appointment, Timestamp: t0, Data: data}.Sign(priv, e.pub)
	}
	e.put(appointment(nil), t0)
	mustContain(t, e.poll(t0), "Owner key pinned")

	want := make([]byte, 32)
	want[0] = 7
	e.put(appointment(want), t0.Add(time.Second))
	e.poll(t0.Add(time.Second))

	data, err := os.ReadFile(filepath.Join(filepath.Dir(e.state), "owner.json"))
	if err != nil {
		t.Fatal(err)
	}
	var pin pinFile
	if err := json.Unmarshal(data, &pin); err != nil || len(pin.BoxKey) != 32 || pin.BoxKey[0] != 7 {
		t.Fatalf("pin = %+v, %v", pin, err)
	}
}
