package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/xbuyan/orizu/alert"
	"github.com/xbuyan/orizu/internal/relay"
	"github.com/xbuyan/orizu/recovery"
)

func shareAlert(t *testing.T, fingerprint string, after int) alert.Alert {
	t.Helper()
	data, err := json.Marshal(recovery.SharePayload{Fingerprint: []byte(fingerprint), Threshold: 2})
	if err != nil {
		t.Fatal(err)
	}
	return alert.NewShareAlert(data, t0.Add(day(after)))
}

func TestSaveShareAgain(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	if err := saveShare(shareAlert(t, "one", 0)); err != nil {
		t.Fatal(err)
	}
	if err := saveShare(shareAlert(t, "one", 0)); !errors.Is(err, errShareSaved) {
		t.Errorf("same share again: %v", err)
	}
	if err := saveShare(shareAlert(t, "two", 1)); err == nil || errors.Is(err, errShareSaved) {
		t.Errorf("a different share must be refused: %v", err)
	}
}

func TestOnlyNewestShareIsSaved(t *testing.T) {
	old, rotated := shareAlert(t, "old", 0), shareAlert(t, "new", 30)
	for _, order := range [][]alert.Alert{{old, rotated}, {rotated, old}} {
		e := newEnv(t, relay.DefaultExpiry)
		for _, a := range order {
			e.put(a, t0)
		}
		blobs, err := e.store.List(testGuardian, t0)
		if err != nil {
			t.Fatal(err)
		}
		// The store lists in random order, so set the order under test.
		var sorted [][]byte
		for _, a := range order {
			for _, blob := range blobs {
				got, err := alert.Open(blob, e.pub, e.priv)
				if err == nil && got.Timestamp.Equal(a.Timestamp) {
					sorted = append(sorted, blob)
				}
			}
		}
		var saved []alert.Alert
		var out bytes.Buffer
		err = pollReport(&out, sorted, e.pub, e.priv, e.state, t0.Add(day(31)), func(a alert.Alert) error {
			saved = append(saved, a)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(saved) != 1 || !saved[0].Timestamp.Equal(rotated.Timestamp) {
			t.Errorf("saved %d share(s), want only the newest", len(saved))
		}
		if !strings.Contains(out.String(), "older share") {
			t.Errorf("older share not mentioned:\n%s", out.String())
		}
	}
}
