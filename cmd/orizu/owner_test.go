package main

import (
	"testing"
	"time"

	"github.com/xbuyan/orizu/checkin"
)

func TestUpgradeState(t *testing.T) {
	last := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	old, err := checkin.New("normal", "forced", last)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][2]string{{"forced", "normal"}, {"normal", "guess"}, {"guess", "forced"}} {
		if _, err := upgradeState(old, bad[0], bad[1]); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	s, err := upgradeState(old, "normal", "forced")
	if err != nil {
		t.Fatal(err)
	}
	if !s.LastCheckIn.Equal(last) {
		t.Errorf("last check-in = %v", s.LastCheckIn)
	}
	if _, duress, err := s.Identity.Open("forced"); err != nil || !duress {
		t.Errorf("duress passphrase: %v %v", duress, err)
	}
}
