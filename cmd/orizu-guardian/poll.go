package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"github.com/xbuyan/orizu/alert"
	"github.com/xbuyan/orizu/internal/relay"
	"github.com/xbuyan/orizu/recovery"
	"github.com/xbuyan/orizu/release"
	"github.com/xbuyan/orizu/trigger"
)

// runPoll fetches every alert waiting at the relay for this guardian,
// decrypts each one, persists any Share alert (see saveShare), and
// reports overdue status computed from the newest Liveness alert this
// guardian has ever seen: either one just fetched, or the newest one
// remembered from an earlier poll (see liveness.go). Remembering matters
// because the relay forgets alerts after relay.DefaultExpiry. Unlike the
// owner's checkin output, there is no concealment concern here — the
// guardian is the intended, trusted recipient, so duress, share receipt,
// and overdue status are all reported plainly. That plainness is the
// entire point of this tool.
//
// Overdue detection here is observation-only: it never combines Shamir
// shares or initiates anything automatically. What to do about an overdue
// or duress signal — including whether and when to actually combine
// shares with the other guardians (see `orizu-guardian recover`) —
// remains a human decision. See trigger's package doc.
func runPoll() error { return pollTo(os.Stdout) }

// pollTo is runPoll with a chosen output, so recover can keep stdout for
// the key alone.
func pollTo(w io.Writer) error {
	kf, err := loadKeyFile()
	if err != nil {
		return err
	}

	pubKey, err := decode32(kf.PubKey)
	if err != nil {
		return fmt.Errorf("stored public key is invalid: %w", err)
	}
	privKey, err := decode32(kf.PrivKey)
	if err != nil {
		return fmt.Errorf("stored private key is invalid: %w", err)
	}

	// Empty token: guardians only ever Fetch, never Post, and Fetch
	// requires no authentication — see relay.Server's package doc.
	client := relay.NewClient(kf.RelayURL, "")
	blobs, err := client.Fetch(kf.ID)
	if err != nil {
		return fmt.Errorf("fetching from relay: %w", err)
	}

	statePath, err := livenessPath()
	if err != nil {
		return err
	}
	return pollReport(w, blobs, pubKey, privKey, statePath, time.Now(), saveShare)
}

// pollReport opens blobs, prints what each one is, saves any share with
// save, and prints the owner's status. It is separate from runPoll so
// tests can drive it with a fixed clock and a real relay store.
func pollReport(w io.Writer, blobs [][]byte, pubKey, privKey *[32]byte, statePath string, now time.Time, save func(alert.Alert) error) error {
	var opened []alert.Alert
	var messages []release.Message
	if len(blobs) == 0 {
		fmt.Fprintln(w, "No alerts waiting at the relay.")
	} else {
		fmt.Fprintf(w, "%d alert(s):\n", len(blobs))
	}
	for i, blob := range blobs {
		a, err := alert.Open(blob, pubKey, privKey)
		if err != nil {
			// Consistent with the relay's documented spam/DoS gap: an
			// unauthenticated blob that isn't meant for this key (spam, or
			// corruption) simply fails to decrypt. Reported, not fatal —
			// one bad entry shouldn't hide genuine alerts alongside it.
			fmt.Fprintf(w, "  [%d] could not decrypt (%v) — possibly not intended for you, or corrupted\n", i+1, err)
			continue
		}
		// Release messages carry their own signature, not the owner's.
		if a.Type == alert.Release {
			var m release.Message
			if json.Unmarshal(a.Data, &m) == nil {
				messages = append(messages, m)
				fmt.Fprintf(w, "  [%d] release %s from %s\n", i+1, m.Kind, m.From)
			}
			continue
		}
		opened = append(opened, a)
	}

	opened, err := checkSignatures(w, opened, pubKey, filepath.Join(filepath.Dir(statePath), "owner.json"))
	if err != nil {
		return err
	}
	if err := record(filepath.Dir(statePath), opened, messages, now); err != nil {
		return err
	}
	var pin pinFile
	if err := readJSON(filepath.Join(filepath.Dir(statePath), "owner.json"), &pin); err != nil {
		return err
	}
	reportOwnerDuress(w, pin, messages)
	// The relay returns alerts in no particular order, and still holds the
	// shares from before a rotate. Only the newest share may be saved.
	var newestShare time.Time
	for _, a := range opened {
		if a.Type == alert.Share && a.Timestamp.After(newestShare) {
			newestShare = a.Timestamp
		}
	}
	for i, a := range opened {
		switch a.Type {
		case alert.Duress:
			fmt.Fprintf(w, "  [%d] *** DURESS ALERT *** at %s\n", i+1, a.Timestamp.Format("2006-01-02 15:04:05 MST"))
		case alert.Liveness:
			fmt.Fprintf(w, "  [%d] liveness check-in at %s\n", i+1, a.Timestamp.Format("2006-01-02 15:04:05 MST"))
		case alert.Appointment:
			fmt.Fprintf(w, "  [%d] the owner's keys, sent %s\n", i+1, a.Timestamp.Format("2006-01-02 15:04:05 MST"))
		case alert.Share:
			if a.Timestamp.Before(newestShare) {
				fmt.Fprintf(w, "  [%d] an older share, sent %s, ignored\n", i+1, a.Timestamp.Format("2006-01-02 15:04:05 MST"))
			} else if err := save(a); errors.Is(err, errShareSaved) {
				fmt.Fprintf(w, "  [%d] the share you already have\n", i+1)
			} else if err != nil {
				fmt.Fprintf(w, "  [%d] received a share but failed to save it: %v\n", i+1, err)
			} else {
				fmt.Fprintf(w, "  [%d] Shamir share received and saved at %s\n", i+1, a.Timestamp.Format("2006-01-02 15:04:05 MST"))
			}
		default:
			fmt.Fprintf(w, "  [%d] alert type %q at %s\n", i+1, a.Type, a.Timestamp.Format("2006-01-02 15:04:05 MST"))
		}
	}

	fmt.Fprintln(w)
	status, ignored, warn := pollStatus(statePath, opened, now)
	if warn != nil {
		fmt.Fprintf(w, "Warning: %v\n", warn)
	}
	if ignored > 0 {
		fmt.Fprintf(w, "Warning: %d liveness alert(s) dated more than %s in the future were ignored.\n", ignored, trigger.MaxClockSkew)
	}
	switch {
	case !status.HasSeenLiveness:
		fmt.Fprintln(w, "Status: no liveness signal received yet.")
		fmt.Fprintf(w, "Note: the relay keeps alerts for %d days. If the owner's last check-in is older than that and you had not polled since, it cannot be shown here; ask the owner or the other guardians.\n", int(relay.DefaultExpiry.Hours()/24))
	case status.Overdue:
		fmt.Fprintf(w, "Status: *** OVERDUE *** — no liveness since %s\n", status.LastSeen.Format("2006-01-02 15:04:05 MST"))
	default:
		fmt.Fprintf(w, "Status: OK — last liveness at %s\n", status.LastSeen.Format("2006-01-02 15:04:05 MST"))
	}
	return nil
}

// pollStatus merges the liveness times in opened with the one remembered
// at statePath, remembers the result if it is newer, and evaluates the
// owner's status as of now. A problem reading or writing the remembered
// time is returned as warn and never stops the report: the guardian still
// gets the status the relay's alerts alone support.
func pollStatus(statePath string, opened []alert.Alert, now time.Time) (status trigger.Status, ignored int, warn error) {
	remembered, has, rerr := readLiveness(statePath)
	if rerr != nil {
		warn = fmt.Errorf("could not read the remembered liveness time (%v); using only what the relay returned", rerr)
		has = false
	}
	latest, found, ignored := trigger.Merge(remembered, has, opened, now)
	if found && (!has || latest.After(remembered)) {
		if werr := writeLiveness(statePath, latest); werr != nil {
			warn = errors.Join(warn, fmt.Errorf("could not remember this check-in for next time: %w", werr))
		}
	}
	return trigger.Evaluate(latest, found, now), ignored, warn
}

// sharePath is where this guardian's received share payload (share +
// fingerprint) is persisted.
func sharePath() (string, error) {
	dir, err := guardianDir()
	if err != nil {
		return "", err
	}
	return dir + "/share.json", nil
}

var errShareSaved = errors.New("this share is already saved")

// saveShare decodes a's Data as a recovery.SharePayload and writes it to
// disk. Refuses to overwrite an existing saved share — receiving a second
// Share alert for what should be a one-time setup event is unusual enough
// to warrant a human looking at it rather than silently replacing what
// may still be the correct, currently-relied-upon share.
func saveShare(a alert.Alert) error {
	var payload recovery.SharePayload
	if err := json.Unmarshal(a.Data, &payload); err != nil {
		return fmt.Errorf("decoding share payload: %w", err)
	}

	path, err := sharePath()
	if err != nil {
		return err
	}
	var old recovery.SharePayload
	if _, err := os.Stat(path); err == nil {
		if readJSON(path, &old) == nil && reflect.DeepEqual(old.Share, payload.Share) && bytes.Equal(old.Fingerprint, payload.Fingerprint) {
			return errShareSaved
		}
		return fmt.Errorf("a share is already saved at %s — refusing to overwrite; "+
			"if the owner genuinely redistributed shares, confirm with them before replacing it", path)
	}

	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding share: %w", err)
	}
	// 0600: this file holds actual secret material — one guardian's
	// fraction of the protected secret, plus its (non-secret) fingerprint.
	return os.WriteFile(path, data, 0o600)
}

// record adds what this poll verified to the release ledger. Without a
// pinned owner nothing is verified, so nothing is recorded.
func record(dir string, verified []alert.Alert, messages []release.Message, now time.Time) error {
	var pin pinFile
	if err := readJSON(filepath.Join(dir, "owner.json"), &pin); err != nil || pin.PublicKey == nil {
		return err
	}
	path := filepath.Join(dir, "release.json")
	var l ledger
	if err := readJSON(path, &l); err != nil {
		return err
	}
	l.add(pin, verified, messages, now)
	return writeJSON(path, l)
}
