package main

// The owner's half of delayed release: reading the owner inbox, and sending
// vetoes and holds. See docs/DELAYED_RELEASE.md.
//
// Someone coercing the owner may watch this screen or read this disk. So
// nothing printed or stored here depends on the duress passphrase, or on why
// a guardian filed a request.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/xbuyan/orizu/alert"
	"github.com/xbuyan/orizu/identity"
	"github.com/xbuyan/orizu/internal/config"
	"github.com/xbuyan/orizu/internal/relay"
	"github.com/xbuyan/orizu/internal/retryqueue"
	"github.com/xbuyan/orizu/release"
)

// note is what the owner keeps about a genuine message. It leaves out the
// reason on purpose.
type note struct {
	From     string `json:"from"`
	SignedAt int64  `json:"signed_at"`
	ID       []byte `json:"id"`
	SetID    []byte `json:"set_id"`
}

// inbox is ~/.orizu/release.json.
type inbox struct {
	FetchedAt time.Time `json:"fetched_at"`
	Requests  []note    `json:"requests"`
	AltVetoes []note    `json:"alternate_vetoes"`
	Answered  [][]byte  `json:"answered"` // request IDs the owner has vetoed
	VetoedAt  int64     `json:"vetoed_at"`
	HoldUntil int64     `json:"hold_until"`
}

func inboxPath() (string, error) {
	dir, err := orizuDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "release.json"), nil
}

func loadInbox() (*inbox, error) {
	path, err := inboxPath()
	if err != nil {
		return nil, err
	}
	var in inbox
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return &in, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &in); err != nil {
		return nil, fmt.Errorf("%s is damaged: %w", path, err)
	}
	return &in, nil
}

func saveInbox(in *inbox) error {
	path, err := inboxPath()
	if err != nil {
		return err
	}
	data, err := json.Marshal(in)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path+".tmp", data, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

// add keeps n unless it is already there.
func add(list []note, n note) []note {
	if slices.ContainsFunc(list, func(old note) bool { return bytes.Equal(old.ID, n.ID) }) {
		return list
	}
	return append(list, n)
}

// absorb keeps the requests and alternate vetoes in blobs that are signed by
// a key in config.json. It returns how many release messages were not.
func (in *inbox) absorb(cfg *config.Config, blobs [][]byte, boxPub, boxPriv *[32]byte) (rejected int) {
	signKey := func(list []config.Guardian, id string) ed25519.PublicKey {
		for _, g := range list {
			if g.ID == id {
				return g.SignKey
			}
		}
		return nil
	}
	for _, blob := range blobs {
		a, err := alert.Open(blob, boxPub, boxPriv)
		if err != nil || a.Type != alert.Release {
			continue // anyone may post here
		}
		var m release.Message
		if json.Unmarshal(a.Data, &m) != nil {
			continue
		}
		n := note{From: m.From, SignedAt: m.SignedAt, ID: m.ID(), SetID: m.SetID}
		switch {
		case m.Kind == release.Request && m.Verify(signKey(cfg.Guardians, m.From)):
			in.Requests = add(in.Requests, n)
		case m.Kind == release.Veto && m.Verify(signKey(cfg.Alternates, m.From)):
			in.AltVetoes = add(in.AltVetoes, n)
		default:
			rejected++
		}
	}
	return rejected
}

// pending lists the requests the owner has not vetoed.
func (in *inbox) pending() []note {
	var out []note
	for _, r := range in.Requests {
		answered := slices.ContainsFunc(in.Answered, func(id []byte) bool { return bytes.Equal(id, r.ID) })
		if r.SignedAt > in.VetoedAt && !answered {
			out = append(out, r)
		}
	}
	slices.SortFunc(out, func(a, b note) int { return int(a.SignedAt - b.SignedAt) })
	return out
}

func when(unix int64) string { return time.Unix(unix, 0).Format("2006-01-02 15:04 MST") }

// report prints what the owner needs to know. threshold is k, or 0 if
// config.json could not be read.
func (in *inbox) report(w io.Writer, threshold int, now time.Time) {
	pending := in.pending()
	if len(pending) == 0 {
		fmt.Fprintln(w, "No release requests waiting.")
	} else {
		fmt.Fprintln(w, "*** Your guardians have asked to release your evidence ***")
		who := map[string]bool{}
		for _, r := range pending {
			who[r.From] = true
			fmt.Fprintf(w, "  %s, filed %s\n", r.From, when(r.SignedAt))
		}
		if threshold > 0 {
			fmt.Fprintf(w, "%d asked; %d are needed.\n", len(who), threshold)
		}
		// The same words whatever the reason: see the top of this file.
		fmt.Fprintln(w, "A release can be ready as soon as 48 hours after enough of them ask.")
		fmt.Fprintln(w, "If you do not want it, run `orizu veto` now.")
		for _, v := range in.AltVetoes {
			if v.SignedAt >= pending[0].SignedAt {
				fmt.Fprintf(w, "Your alternate %s vetoed on %s. That delays it, and does not stop it.\n", v.From, when(v.SignedAt))
			}
		}
	}
	if in.VetoedAt > 0 {
		fmt.Fprintln(w, "Your last veto was sent", when(in.VetoedAt))
	}
	if in.HoldUntil > now.Unix() {
		fmt.Fprintln(w, "Your hold: no release before", when(in.HoldUntil))
	}
}

// refreshInbox fetches the owner inbox into the stored one. A relay that
// cannot be reached is reported in err, with the stored inbox still usable.
func refreshInbox(cfg *config.Config, boxPub, boxPriv *[32]byte, now time.Time) (*inbox, int, error) {
	in, err := loadInbox()
	if err != nil {
		return nil, 0, err
	}
	blobs, err := relay.NewClient(cfg.RelayURL, "").Fetch(release.Owner)
	if err != nil {
		return in, 0, fmt.Errorf("could not look for release requests: %w", err)
	}
	rejected := in.absorb(cfg, blobs, boxPub, boxPriv)
	in.FetchedAt = now
	return in, rejected, saveInbox(in)
}

func warnRejected(w io.Writer, rejected int) {
	if rejected > 0 {
		fmt.Fprintf(w, "Warning: %d release message(s) were not signed by a key in config.json and are ignored.\n", rejected)
	}
}

// showRequests fetches and prints. Problems are printed, not returned: the
// command that called it has already done its own work.
func showRequests(w io.Writer, cfg *config.Config, owner ed25519.PrivateKey, now time.Time) {
	boxPub, boxPriv, err := identity.BoxKey(owner)
	if err != nil {
		fmt.Fprintln(w, "Warning:", err)
		return
	}
	in, rejected, err := refreshInbox(cfg, &boxPub, &boxPriv, now)
	if err != nil {
		fmt.Fprintln(w, "Warning:", err)
	}
	if in == nil {
		return
	}
	warnRejected(w, rejected)
	// After a failed look, silence is better than "none waiting".
	if err == nil || len(in.pending()) > 0 {
		in.report(w, cfg.Threshold, now)
	}
}

func loadConfig() (*config.Config, error) {
	path, err := configPath()
	if err != nil {
		return nil, err
	}
	cfg, err := config.Load(path)
	if err != nil {
		return nil, fmt.Errorf("loading guardian config: %w", err)
	}
	return cfg, nil
}

// recordCheckIn counts an unlock as a check-in. A normal and a duress one
// send the same number of alerts of the same size.
func recordCheckIn(s *ownerState, owner ed25519.PrivateKey, duress bool, now time.Time) error {
	s.LastCheckIn = now
	if err := saveState(s); err != nil {
		return err
	}
	notifyGuardians(owner, duress, now)
	return nil
}

// deliver seals each message to every guardian and alternate. Failed posts
// are queued for `orizu retry`, and reported.
func deliver(cfg *config.Config, owner ed25519.PrivateKey, messages []release.Message, now time.Time) error {
	dir, err := retryQueueDir()
	if err != nil {
		return err
	}
	queue, err := retryqueue.NewQueue(dir)
	if err != nil {
		return err
	}
	client := relay.NewClient(cfg.RelayURL, cfg.PostToken).WithSigner(owner)
	var failed []string
	for _, g := range cfg.Everyone() {
		for _, m := range messages {
			data, err := json.Marshal(m)
			if err != nil {
				return err
			}
			sealed, err := alert.Seal(alert.Alert{Type: alert.Release, Timestamp: now, Data: data}, &g.PubKey)
			if err == nil {
				if err = client.Post(g.ID, sealed); err != nil {
					err = errors.Join(err, queue.Enqueue(g.ID, sealed, now))
				}
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "Could not reach %s: %v\n", g.ID, err)
				failed = append(failed, g.ID)
				break
			}
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("NOT delivered to %v. Until it is, they may still release. Run this command again", failed)
	}
	return nil
}

// keySets lists the key sets a veto or hold must name: the current one, and
// any that a waiting request is about.
func keySets(s *ownerState, pending []note) [][]byte {
	var sets [][]byte
	addSet := func(id []byte) {
		if len(id) > 0 && !slices.ContainsFunc(sets, func(old []byte) bool { return bytes.Equal(old, id) }) {
			sets = append(sets, id)
		}
	}
	addSet(s.SetID)
	for _, r := range pending {
		addSet(r.SetID)
	}
	for _, v := range s.Vaults {
		addSet(v.SetID)
	}
	return sets
}

var errNoKeySet = errors.New("no key set is known yet and no request has arrived. Run `orizu distribute`, or `orizu rotate` once if an older Orizu distributed your shares")

// sendOwnerMessage signs m for every key set and delivers it. under is 1
// for the duress passphrase; nothing else differs.
func sendOwnerMessage(cfg *config.Config, s *ownerState, owner ed25519.PrivateKey, in *inbox, m release.Message, under bool, now time.Time) error {
	sets := keySets(s, in.pending())
	if len(sets) == 0 {
		return errNoKeySet
	}
	m.From, m.SignedAt = release.Owner, now.Unix()
	if under {
		m.UnderDuress = 1
	}
	var messages []release.Message
	for _, set := range sets {
		m.SetID = set
		messages = append(messages, m.Sign(owner))
	}
	// Both, whatever fails: the relays are what hold the release back.
	err := deliver(cfg, owner, messages, now)
	if failed := postToVaults(s.Vaults, s.Identity.Public, messages); len(failed) > 0 {
		for _, f := range failed {
			fmt.Fprintln(os.Stderr, "Could not reach vault relay", f)
		}
		err = errors.Join(err, errNotOnRelays)
	}
	return err
}

// veto sends a veto of everything filed up to now.
func veto(w io.Writer, cfg *config.Config, s *ownerState, owner ed25519.PrivateKey, under bool, now time.Time) error {
	showRequests(w, cfg, owner, now)
	in, err := loadInbox()
	if err != nil {
		return err
	}
	var answers [][]byte
	for _, r := range in.pending() {
		answers = append(answers, r.ID)
	}
	err = sendOwnerMessage(cfg, s, owner, in, release.Message{Kind: release.Veto, Answers: answers}, under, now)
	if checkErr := recordCheckIn(s, owner, under, now); checkErr != nil {
		return errors.Join(err, checkErr)
	}
	if err != nil {
		return err
	}
	in.VetoedAt = now.Unix()
	in.Answered = append(in.Answered, answers...)
	if err := saveInbox(in); err != nil {
		return err
	}
	fmt.Fprintln(w, "Veto sent. Guardians see it at their next poll.")
	return nil
}

// hold sends "no release before now plus days". Zero days lifts a hold.
func hold(w io.Writer, cfg *config.Config, s *ownerState, owner ed25519.PrivateKey, under bool, days int, now time.Time) error {
	showRequests(w, cfg, owner, now)
	in, err := loadInbox()
	if err != nil {
		return err
	}
	until := now.Add(time.Duration(days) * 24 * time.Hour).Unix()
	err = sendOwnerMessage(cfg, s, owner, in, release.Message{Kind: release.Hold, Until: until}, under, now)
	if checkErr := recordCheckIn(s, owner, under, now); checkErr != nil {
		return errors.Join(err, checkErr)
	}
	if err != nil {
		return err
	}
	in.HoldUntil = until
	if err := saveInbox(in); err != nil {
		return err
	}
	if days == 0 {
		fmt.Fprintln(w, "Hold lifted.")
	} else {
		fmt.Fprintln(w, "Hold sent: no release before", when(until))
	}
	return nil
}

// unlockOwner loads what veto, hold and watch all need.
func unlockOwner() (*config.Config, *ownerState, ed25519.PrivateKey, bool, error) {
	cfg, err := loadConfig()
	if err != nil {
		return nil, nil, nil, false, err
	}
	s, err := loadState()
	if err != nil {
		return nil, nil, nil, false, err
	}
	owner, under, err := unlock(s)
	return cfg, s, owner, under, err
}

func runVeto() error {
	cfg, s, owner, under, err := unlockOwner()
	if err != nil {
		return err
	}
	return veto(os.Stdout, cfg, s, owner, under, time.Now())
}

const maxHoldDays = int(release.MaxHold / (24 * time.Hour))

func holdDays(args []string) (int, error) {
	if len(args) == 1 {
		if days, err := strconv.Atoi(args[0]); err == nil && days >= 0 && days <= maxHoldDays {
			return days, nil
		}
	}
	return 0, fmt.Errorf("usage: orizu hold <days>, from 0 (lift the hold) to %d", maxHoldDays)
}

func runHold() error {
	days, err := holdDays(os.Args[2:])
	if err != nil {
		return err
	}
	cfg, s, owner, under, err := unlockOwner()
	if err != nil {
		return err
	}
	return hold(os.Stdout, cfg, s, owner, under, days, time.Now())
}

const (
	defaultWatch = time.Hour
	minWatch     = time.Minute
)

func watchEvery(args []string) (time.Duration, error) {
	switch len(args) {
	case 0:
		return defaultWatch, nil
	case 1:
		if d, err := time.ParseDuration(args[0]); err == nil && d >= minWatch {
			return d, nil
		}
	}
	return 0, fmt.Errorf("usage: orizu watch [interval, at least %s, for example 30m]", minWatch)
}

// watchOnce prints only when the waiting requests have changed.
func watchOnce(w io.Writer, cfg *config.Config, boxPub, boxPriv *[32]byte, seen *int, now time.Time) {
	in, rejected, err := refreshInbox(cfg, boxPub, boxPriv, now)
	if err != nil {
		fmt.Fprintln(w, now.Format("15:04"), "Warning:", err)
	}
	if in == nil {
		return
	}
	if n := len(in.pending()); n != *seen && (err == nil || n > 0) {
		*seen = n
		fmt.Fprintln(w, now.Format("2006-01-02 15:04"))
		warnRejected(w, rejected)
		in.report(w, cfg.Threshold, now)
	}
}

// runWatch keeps only the inbox key in memory and looks for requests until
// it is stopped. Nothing new is written to disk for it.
func runWatch() error {
	every, err := watchEvery(os.Args[2:])
	if err != nil {
		return err
	}
	cfg, s, owner, under, err := unlockOwner()
	if err != nil {
		return err
	}
	boxPub, boxPriv, err := identity.BoxKey(owner)
	if err != nil {
		return err
	}
	if err := recordCheckIn(s, owner, under, time.Now()); err != nil {
		return err
	}
	clear(owner)
	fmt.Println("Watching for release requests every", every, "(Ctrl+C to stop).")
	seen, lastVaults := -1, ""
	for {
		watchOnce(os.Stdout, cfg, &boxPub, &boxPriv, &seen, time.Now())
		var vaults strings.Builder
		reportVaults(&vaults, s.Vaults, s.Identity.Public)
		if text := vaults.String(); text != lastVaults {
			lastVaults = text
			fmt.Print(text)
		}
		time.Sleep(every)
	}
}
