package release

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"slices"
	"time"

	"github.com/xbuyan/orizu/checkin"
)

// The settled decisions (section 8 of the design).
const (
	DefaultDelay      = 14 * 24 * time.Hour
	MinDelay          = 3 * 24 * time.Hour
	MaxDelay          = 90 * 24 * time.Hour
	DuressDelay       = 48 * time.Hour
	MaxHold           = 90 * 24 * time.Hour
	MaxAlternateVetos = 2
	MaxClockSkew      = 24 * time.Hour

	overdueAfter = checkin.Interval + checkin.GracePeriod
)

// Rules describes one key set.
type Rules struct {
	SetID      []byte
	Threshold  int
	Delay      time.Duration // zero means DefaultDelay
	OwnerKey   ed25519.PublicKey
	Guardians  map[string]ed25519.PublicKey
	Alternates map[string]ed25519.PublicKey
	// Unverified is for a reader with no evidence about the owner, such as a
	// relay: requests are taken without their reason being checked, and
	// duress never shortens the delay.
	Unverified bool
}

// Evidence is what the evaluator has itself received from the owner, in
// alerts whose signatures it has already checked.
type Evidence struct {
	CheckIns []time.Time
	Duress   []time.Time
}

// Phase is where a release stands.
type Phase string

const (
	Idle    Phase = "idle"    // fewer than Threshold valid requests
	Pending Phase = "pending" // waiting out the delay
	Held    Phase = "held"    // the owner's hold is what is blocking it
	Mature  Phase = "mature"  // guardians may recover
)

// State is the result of Evaluate.
type State struct {
	Phase     Phase
	Filed     []string  // guardians with a valid request
	MatureAt  time.Time // zero while Idle
	HeldUntil time.Time // zero without a hold in force
	Duress    bool      // duress applies, so the short delay does
}

var ErrBadRules = errors.New("release: threshold, delay or keys are invalid")

// Evaluate works out the state at now. The order of msgs does not matter.
// Messages that are wrongly signed, for another set, or dated more than
// MaxClockSkew ahead are ignored.
func Evaluate(r Rules, ev Evidence, msgs []Message, now time.Time) (State, error) {
	if r.Delay == 0 {
		r.Delay = DefaultDelay
	}
	if r.Threshold < 2 || r.Threshold > len(r.Guardians) || r.Delay < MinDelay ||
		r.Delay > MaxDelay || len(r.SetID) == 0 || len(r.OwnerKey) != ed25519.PublicKeySize {
		return State{}, ErrBadRules
	}
	latest := now.Add(MaxClockSkew).Unix()
	var requests, vetos, altVetos, holds []Message
	duress := slices.Clone(ev.Duress)
	for _, m := range msgs {
		if !bytes.Equal(m.SetID, r.SetID) || m.SignedAt > latest {
			continue
		}
		switch {
		case m.Kind == Request && m.signedBy(r.Guardians[m.From]):
			requests = append(requests, m)
		case m.Kind == Veto && m.From != Owner && m.signedBy(r.Alternates[m.From]):
			altVetos = append(altVetos, m)
		case m.From == Owner && m.signedBy(r.OwnerKey) && m.UnderDuress != 0:
			// Does not count, and tells whoever sees it about the duress.
			duress = append(duress, time.Unix(m.SignedAt, 0))
		case m.Kind == Veto && m.From == Owner && m.signedBy(r.OwnerKey):
			vetos = append(vetos, m)
		case m.Kind == Hold && m.From == Owner && m.signedBy(r.OwnerKey) &&
			m.Until >= m.SignedAt && m.Until-m.SignedAt <= int64(MaxHold/time.Second):
			holds = append(holds, m)
		}
	}

	// An owner veto is final: it removes every request it names, and every
	// one dated no later than it.
	var vetoedAt int64
	named := map[string]bool{}
	for _, v := range vetos {
		vetoedAt = max(vetoedAt, v.SignedAt)
		for _, id := range v.Answers {
			named[string(id)] = true
		}
	}
	// Duress counts only if it came after the last genuine veto.
	var st State
	for _, d := range duress {
		if !r.Unverified && d.Unix() > vetoedAt && d.Unix() <= latest {
			st.Duress = true
		}
	}

	// Each guardian's earliest request that was allowed when it was filed.
	first := map[string]int64{}
	for _, m := range requests {
		// Signed or received no later than the veto: either way it is gone.
		if min(m.SignedAt, m.at()) <= vetoedAt || named[string(m.ID())] || (!r.Unverified && !allowed(m, ev, duress)) {
			continue
		}
		if at, ok := first[m.From]; !ok || m.at() < at {
			first[m.From] = m.at()
		}
	}
	var times []int64
	for guardian, at := range first {
		st.Filed = append(st.Filed, guardian)
		times = append(times, at)
	}
	slices.Sort(st.Filed)
	slices.Sort(times)

	// The hold signed last replaces any earlier one.
	var hold Message
	for _, h := range holds {
		if h.SignedAt > hold.SignedAt || (h.SignedAt == hold.SignedAt && h.Until > hold.Until) {
			hold = h
		}
	}
	if hold.Until > now.Unix() {
		st.HeldUntil = time.Unix(hold.Until, 0).UTC()
	}

	st.Phase = Idle
	if len(times) < r.Threshold {
		return st, nil
	}
	delay := r.Delay
	if st.Duress {
		delay = DuressDelay
	}
	since := time.Unix(times[r.Threshold-1], 0).UTC()
	matureAt := since.Add(delay)

	// Each alternate veto made while waiting restarts the clock.
	slices.SortFunc(altVetos, func(a, b Message) int { return int(a.at() - b.at()) })
	used := 0
	for _, v := range altVetos {
		at := time.Unix(v.at(), 0).UTC()
		if used < MaxAlternateVetos && !at.Before(since) && at.Before(matureAt) {
			matureAt = at.Add(delay)
			used++
		}
	}

	st.MatureAt = matureAt
	switch {
	case st.HeldUntil.After(matureAt):
		st.MatureAt, st.Phase = st.HeldUntil, Held
	case now.Before(matureAt):
		st.Phase = Pending
	default:
		st.Phase = Mature
	}
	return st, nil
}

// allowed reports whether a request met the filing condition when it was
// signed, by the guardian's own account and by the evaluator's evidence.
func allowed(m Message, ev Evidence, duress []time.Time) bool {
	at := time.Unix(m.SignedAt, 0)
	switch m.Reason {
	case Duress:
		return slices.ContainsFunc(duress, func(d time.Time) bool { return d.Unix() <= m.SignedAt })
	case Overdue:
		if at.Sub(time.Unix(m.LastSeen, 0)) <= overdueAfter {
			return false
		}
		// The evaluator may know of a check-in the guardian missed.
		return !slices.ContainsFunc(ev.CheckIns, func(c time.Time) bool {
			return !c.After(at) && at.Sub(c) <= overdueAfter
		})
	}
	return false
}
