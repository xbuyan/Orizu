// Package trigger computes overdue status from the guardian's point of
// view: given the most recent Liveness alert a guardian has actually
// received, is the owner now overdue by the same definition their own
// device would use?
//
// This is deliberately observation-only. It never combines Shamir shares,
// never initiates release, and never acts automatically — detecting
// silence is mechanical, but deciding what to do about it stays a human
// guardian decision, consistent with Orizu's guardians-as-humans design
// throughout (see THREAT_MODEL.md). Sentinel decrypts what the rebuilt key
// opens; a delayed release that the owner can veto is future work.
package trigger

import (
	"time"

	"github.com/xbuyan/orizu/alert"
	"github.com/xbuyan/orizu/checkin"
)

// Status is what a guardian can determine from alerts alone.
type Status struct {
	// LastSeen is the timestamp of the most recent Liveness alert
	// observed. Zero if none have ever been seen.
	LastSeen time.Time

	// Overdue is true once now is past LastSeen + checkin.Interval +
	// checkin.GracePeriod — the same deadline definition checkin.CheckIn
	// uses on the owner's own device, computed independently here.
	Overdue bool

	// HasSeenLiveness distinguishes "never received any liveness signal
	// at all" from "received one, but it's now stale." The former usually
	// means guardian setup isn't complete yet, not that the owner is in
	// danger — callers should treat it differently from a genuine overdue
	// status.
	HasSeenLiveness bool
}

// LatestLiveness returns the timestamp of the most recent Liveness-type
// alert in alerts, and whether any were found. Duress-type alerts are
// ignored here — they're surfaced separately (see cmd/orizu-guardian),
// since a duress signal is actionable in its own right regardless of
// overdue status.
func LatestLiveness(alerts []alert.Alert) (time.Time, bool) {
	var latest time.Time
	found := false
	for _, a := range alerts {
		if a.Type != alert.Liveness {
			continue
		}
		if !found || a.Timestamp.After(latest) {
			latest = a.Timestamp
			found = true
		}
	}
	return latest, found
}

// Evaluate computes Status as of now, given the most recent Liveness
// timestamp a guardian has observed (see LatestLiveness). If hasSeen is
// false, Overdue is always false — there's nothing to be overdue relative
// to yet.
func Evaluate(lastSeen time.Time, hasSeen bool, now time.Time) Status {
	if !hasSeen {
		return Status{HasSeenLiveness: false}
	}
	deadline := lastSeen.Add(checkin.Interval).Add(checkin.GracePeriod)
	return Status{
		LastSeen:        lastSeen,
		HasSeenLiveness: true,
		Overdue:         now.After(deadline),
	}
}

// MaxClockSkew is how far into the future a Liveness alert's timestamp may
// be before Merge refuses to believe it. Alerts are stamped by the owner's
// device clock, so some skew is normal; a timestamp far ahead of the
// guardian's clock is either a badly wrong clock or a forgery meant to
// keep a guardian from ever seeing the owner as overdue.
const MaxClockSkew = 24 * time.Hour

// Merge returns the newest liveness time a guardian knows about: the later
// of remembered (the newest one kept from earlier polls) and the newest
// Liveness or Duress alert in alerts. A duress check-in sends only the Duress
// alert, so that it costs the same one post as any check-in, and it still
// shows the owner was there. The relay forgets alerts after relay.DefaultExpiry,
// so a guardian that kept nothing between polls would lose the owner's last
// check-in and could not tell silence from "never heard anything".
//
// Check-in alerts stamped more than MaxClockSkew after now are skipped and
// counted in ignoredFuture; they are never returned, so they can never be
// remembered either.
func Merge(remembered time.Time, hasRemembered bool, alerts []alert.Alert, now time.Time) (latest time.Time, found bool, ignoredFuture int) {
	latest, found = remembered, hasRemembered
	for _, a := range alerts {
		if a.Type != alert.Liveness && a.Type != alert.Duress {
			continue
		}
		if a.Timestamp.After(now.Add(MaxClockSkew)) {
			ignoredFuture++
			continue
		}
		if !found || a.Timestamp.After(latest) {
			latest = a.Timestamp
			found = true
		}
	}
	if !found {
		latest = time.Time{}
	}
	return latest, found, ignoredFuture
}
