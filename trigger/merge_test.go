package trigger

import (
	"testing"
	"time"

	"github.com/xbuyan/orizu/alert"
	"github.com/xbuyan/orizu/checkin"
)

var mergeNow = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func liveness(t time.Time) alert.Alert { return alert.NewLivenessAlert(t) }

func TestMerge_NothingKnown(t *testing.T) {
	latest, found, ignored := Merge(time.Time{}, false, nil, mergeNow)
	if found || !latest.IsZero() || ignored != 0 {
		t.Fatalf("Merge with nothing = (%v, %v, %d), want zero, false, 0", latest, found, ignored)
	}
}

func TestMerge_RememberedAloneSurvivesAnEmptyRelay(t *testing.T) {
	remembered := mergeNow.Add(-40 * 24 * time.Hour)
	latest, found, _ := Merge(remembered, true, nil, mergeNow)
	if !found || !latest.Equal(remembered) {
		t.Fatalf("Merge = (%v, %v), want the remembered time", latest, found)
	}
	// 40 days is past interval plus grace, so the owner must show as overdue.
	if st := Evaluate(latest, found, mergeNow); !st.Overdue {
		t.Fatal("a remembered 40-day-old check-in should be overdue")
	}
}

func TestMerge_NewerAlertWins(t *testing.T) {
	remembered := mergeNow.Add(-20 * 24 * time.Hour)
	newer := mergeNow.Add(-2 * 24 * time.Hour)
	latest, _, _ := Merge(remembered, true, []alert.Alert{liveness(newer)}, mergeNow)
	if !latest.Equal(newer) {
		t.Fatalf("latest = %v, want %v", latest, newer)
	}
}

func TestMerge_OlderAlertDoesNotReplaceRemembered(t *testing.T) {
	remembered := mergeNow.Add(-2 * 24 * time.Hour)
	older := mergeNow.Add(-20 * 24 * time.Hour)
	latest, _, _ := Merge(remembered, true, []alert.Alert{liveness(older)}, mergeNow)
	if !latest.Equal(remembered) {
		t.Fatalf("latest = %v, want the remembered %v", latest, remembered)
	}
}

func TestMerge_DuressCountsAsACheckInButSharesDoNot(t *testing.T) {
	at := mergeNow.Add(-time.Hour)
	latest, found, _ := Merge(time.Time{}, false, []alert.Alert{alert.NewDuressAlert(at)}, mergeNow)
	if !found || !latest.Equal(at) {
		t.Fatalf("duress check-in: (%v, %v), want %v", latest, found, at)
	}
	if _, found, _ := Merge(time.Time{}, false, []alert.Alert{alert.NewShareAlert(nil, at)}, mergeNow); found {
		t.Fatal("a share must not count as a check-in")
	}
}

func TestMerge_FarFutureAlertIsIgnoredAndCounted(t *testing.T) {
	forged := liveness(mergeNow.Add(200 * 24 * time.Hour))
	genuine := mergeNow.Add(-10 * 24 * time.Hour)
	latest, found, ignored := Merge(time.Time{}, false, []alert.Alert{forged, liveness(genuine)}, mergeNow)
	if !found || !latest.Equal(genuine) || ignored != 1 {
		t.Fatalf("Merge = (%v, %v, %d), want the genuine time, true, 1", latest, found, ignored)
	}
}

func TestMerge_SmallClockSkewIsAccepted(t *testing.T) {
	ahead := mergeNow.Add(MaxClockSkew - time.Minute)
	latest, found, ignored := Merge(time.Time{}, false, []alert.Alert{liveness(ahead)}, mergeNow)
	if !found || !latest.Equal(ahead) || ignored != 0 {
		t.Fatalf("Merge = (%v, %v, %d), want the skewed time accepted", latest, found, ignored)
	}
}

func TestMerge_DeadlineMatchesOwnersDefinition(t *testing.T) {
	last := mergeNow.Add(-(checkin.Interval + checkin.GracePeriod) + time.Hour)
	latest, found, _ := Merge(time.Time{}, false, []alert.Alert{liveness(last)}, mergeNow)
	if Evaluate(latest, found, mergeNow).Overdue {
		t.Fatal("one hour before the deadline must not be overdue")
	}
}
