package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/xbuyan/orizu/alert"
	"github.com/xbuyan/orizu/checkin"
	"github.com/xbuyan/orizu/internal/relay"
	"github.com/xbuyan/orizu/recovery"
	"github.com/xbuyan/orizu/release"
	"golang.org/x/crypto/nacl/box"
)

// ledger is what a guardian keeps in order to judge a release: check-ins
// and duress signals whose signatures were checked, and release messages.
type ledger struct {
	CheckIns []time.Time       `json:"check_ins"`
	Duress   []time.Time       `json:"duress"`
	Messages []release.Message `json:"messages"`
}

const keepEvidence = 200 * 24 * time.Hour

func readJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("%s is damaged: %w", path, err)
	}
	return nil
}

func writeJSON(path string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path+".tmp", data, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

// rules builds the release rules from the owner's signed member list.
func (p pinFile) rules(setID []byte) release.Rules {
	r := release.Rules{SetID: setID, Threshold: p.Threshold, Delay: time.Duration(p.DelayDays) * 24 * time.Hour,
		OwnerKey: p.PublicKey, Guardians: map[string]ed25519.PublicKey{}, Alternates: map[string]ed25519.PublicKey{}}
	for _, m := range p.Members {
		switch {
		case len(m.SignKey) != ed25519.PublicKeySize:
		case m.Alternate:
			r.Alternates[m.ID] = m.SignKey
		default:
			r.Guardians[m.ID] = m.SignKey
		}
	}
	return r
}

// delayedReleaseReady reports whether the owner has listed enough guardians
// with signing keys for requests to work.
func (p pinFile) delayedReleaseReady() bool {
	_, err := release.Evaluate(p.rules([]byte{0}), release.Evidence{}, nil, time.Now())
	return err == nil
}

// add records verified alerts and release messages. Messages not signed by
// the owner or a listed member are dropped.
func (l *ledger) add(pin pinFile, verified []alert.Alert, messages []release.Message, now time.Time) {
	addTime := func(list []time.Time, t time.Time) []time.Time {
		list = slices.DeleteFunc(list, func(old time.Time) bool { return now.Sub(old) > keepEvidence || old.Equal(t) })
		return append(list, t)
	}
	for _, a := range verified {
		if a.Type != alert.Liveness && a.Type != alert.Duress || a.Timestamp.Sub(now) > release.MaxClockSkew {
			continue
		}
		l.CheckIns = addTime(l.CheckIns, a.Timestamp)
		if a.Type == alert.Duress {
			l.Duress = addTime(l.Duress, a.Timestamp)
		}
	}
	rules := pin.rules(nil)
	for _, m := range messages {
		key := rules.Guardians[m.From]
		if key == nil {
			key = rules.Alternates[m.From]
		}
		if m.From == release.Owner {
			key = rules.OwnerKey
		}
		known := func(old release.Message) bool { return string(old.ID()) == string(m.ID()) }
		if m.Verify(key) && !slices.ContainsFunc(l.Messages, known) {
			l.Messages = append(l.Messages, m)
		}
	}
}

func (l ledger) evaluate(pin pinFile, setID []byte, now time.Time) (release.State, error) {
	return release.Evaluate(pin.rules(setID), release.Evidence{CheckIns: l.CheckIns, Duress: l.Duress}, l.Messages, now)
}

// newRequest builds this guardian's request, if their own evidence allows one.
func (l ledger) newRequest(id string, setID []byte, now time.Time) (release.Message, error) {
	m := release.Message{Kind: release.Request, SetID: setID, From: id, SignedAt: now.Unix()}
	var last time.Time
	for _, t := range l.CheckIns {
		if t.After(last) {
			last = t
		}
	}
	m.LastSeen = last.Unix()
	switch {
	case len(l.Duress) > 0:
		m.Reason = release.Duress
	case last.IsZero():
		return m, errors.New("you have never seen a check-in from the owner, so you cannot tell that they are overdue")
	case now.Sub(last) > checkin.Interval+checkin.GracePeriod:
		m.Reason = release.Overdue
	default:
		return m, fmt.Errorf("the owner is not overdue (last check-in %s) and there is no duress signal", last.Format("2006-01-02"))
	}
	return m, nil
}

func describe(w io.Writer, st release.State, k int) {
	fmt.Fprintf(w, "Release: %s. Requests: %d of %d %s\n", st.Phase, len(st.Filed), k, strings.Join(st.Filed, ", "))
	if !st.MatureAt.IsZero() {
		fmt.Fprintln(w, "Can be recovered from:", st.MatureAt.Format("2006-01-02 15:04 MST"))
	}
	if !st.HeldUntil.IsZero() {
		fmt.Fprintln(w, "The owner has put a hold until", st.HeldUntil.Format("2006-01-02"))
	}
}

// guardianContext is everything the release commands need.
type guardianContext struct {
	kf     *keyFile
	pin    pinFile
	ledger ledger
	setID  []byte
	dir    string
}

func loadContext() (*guardianContext, error) {
	kf, err := loadKeyFile()
	if err != nil {
		return nil, err
	}
	dir, err := guardianDir()
	if err != nil {
		return nil, err
	}
	c := &guardianContext{kf: kf, dir: dir}
	if err := readJSON(filepath.Join(dir, "owner.json"), &c.pin); err != nil {
		return nil, err
	}
	if err := readJSON(filepath.Join(dir, "release.json"), &c.ledger); err != nil {
		return nil, err
	}
	var share recovery.SharePayload
	path, err := sharePath()
	if err != nil {
		return nil, err
	}
	if err := readJSON(path, &share); err != nil {
		return nil, err
	}
	c.setID = share.Fingerprint
	if c.setID == nil { // an alternate holds no share
		c.setID = c.pin.SetID
		for _, m := range c.ledger.Messages {
			c.setID = m.SetID
		}
	}
	return c, nil
}

// refresh polls, then loads what the poll left behind.
func refresh() (*guardianContext, error) {
	if err := runPoll(); err != nil {
		return nil, err
	}
	fmt.Println()
	return loadContext()
}

func runStatus() error {
	c, err := refresh()
	if err != nil {
		return err
	}
	if !c.pin.delayedReleaseReady() {
		return errors.New("delayed release is not set up: the owner must add sign_key for enough guardians and run `orizu appoint`")
	}
	if c.setID == nil {
		fmt.Println("Release: idle. No request seen.")
		return nil
	}
	st, err := c.ledger.evaluate(c.pin, c.setID, time.Now())
	if err != nil {
		return err
	}
	describe(os.Stdout, st, c.pin.Threshold)
	reportVaults(os.Stdout, c)
	return nil
}

func runRequest() error {
	c, err := refresh()
	if err != nil {
		return err
	}
	if !c.pin.delayedReleaseReady() {
		return errors.New("delayed release is not set up: the owner must add sign_key for enough guardians and run `orizu appoint`")
	}
	seed, err := decode32(c.kf.SignSeed)
	if err != nil {
		return errors.New("you have no signing key: run `orizu-guardian signkey` and send the owner the result")
	}
	key := ed25519.NewKeyFromSeed(seed[:])
	listed := c.pin.rules(c.setID).Guardians[c.kf.ID]
	if c.setID == nil || !listed.Equal(key.Public()) {
		return errors.New("you need a share, and the owner's list must have your current signing key")
	}
	now := time.Now()
	m, err := c.ledger.newRequest(c.kf.ID, c.setID, now)
	if err != nil {
		return err
	}
	m = m.Sign(key)
	c.ledger.add(c.pin, nil, []release.Message{m}, now)
	if err := writeJSON(filepath.Join(c.dir, "release.json"), c.ledger); err != nil {
		return err
	}
	// The relays first: at Level 2 they are what releases.
	if err := errors.Join(sendToVaults(c, m), send(c, key, m)); err != nil {
		return err
	}
	st, err := c.ledger.evaluate(c.pin, c.setID, now)
	if err != nil {
		return err
	}
	describe(os.Stdout, st, c.pin.Threshold)
	reportVaults(os.Stdout, c)
	return nil
}

// newVeto builds an alternate's veto of the requests seen, if it would still
// delay the release.
func (c *guardianContext) newVeto(key ed25519.PrivateKey, now time.Time) (release.Message, error) {
	m := release.Message{Kind: release.Veto, SetID: c.setID, From: c.kf.ID, SignedAt: now.Unix()}
	for _, old := range c.ledger.Messages {
		if old.Kind == release.Request && bytes.Equal(old.SetID, c.setID) {
			m.Answers = append(m.Answers, old.ID())
		}
	}
	m = m.Sign(key)
	before, err := c.ledger.evaluate(c.pin, c.setID, now)
	if err != nil {
		return m, err
	}
	with := c.ledger
	with.Messages = append(slices.Clone(with.Messages), m)
	after, err := with.evaluate(c.pin, c.setID, now)
	if err != nil {
		return m, err
	}
	switch {
	case before.Phase == release.Idle:
		return m, errors.New("there is nothing to veto: not enough guardians have asked")
	case before.Phase == release.Mature:
		return m, errors.New("too late: the waiting period is over")
	case before.Phase == release.Pending && !after.MatureAt.After(before.MatureAt):
		return m, fmt.Errorf("a veto would not delay the release now: alternates can restart the wait only %d times", release.MaxAlternateVetos)
	}
	return m, nil
}

func runVeto() error {
	c, err := refresh()
	if err != nil {
		return err
	}
	if !c.pin.delayedReleaseReady() {
		return errors.New("delayed release is not set up: the owner must add sign_key for enough guardians and run `orizu appoint`")
	}
	seed, err := decode32(c.kf.SignSeed)
	if err != nil {
		return errors.New("you have no signing key: run `orizu-guardian signkey` and send the owner the result")
	}
	key := ed25519.NewKeyFromSeed(seed[:])
	if !c.pin.rules(c.setID).Alternates[c.kf.ID].Equal(key.Public()) {
		return errors.New("only an alternate on the owner's list, with their current signing key, can veto")
	}
	if c.setID == nil {
		return errors.New("there is nothing to veto: no request seen")
	}
	now := time.Now()
	m, err := c.newVeto(key, now)
	// Guardians can file with the relays alone, so their view counts too.
	if err != nil && !vaultsWaiting(c) {
		return err
	}
	// Deliver first: a veto that did not arrive must not look as if it had.
	if err := errors.Join(sendToVaults(c, m), send(c, key, m)); err != nil {
		return err
	}
	c.ledger.add(c.pin, nil, []release.Message{m}, now)
	if err := writeJSON(filepath.Join(c.dir, "release.json"), c.ledger); err != nil {
		return err
	}
	st, err := c.ledger.evaluate(c.pin, c.setID, now)
	if err != nil {
		return err
	}
	describe(os.Stdout, st, c.pin.Threshold)
	reportVaults(os.Stdout, c)
	return nil
}

// reportOwnerDuress tells the guardian about genuine owner messages that
// were signed under duress.
func reportOwnerDuress(w io.Writer, pin pinFile, messages []release.Message) {
	for _, m := range messages {
		if m.From == release.Owner && m.UnderDuress != 0 && m.Verify(pin.PublicKey) {
			fmt.Fprintf(w, "  *** DURESS: the owner sent a %s under duress at %s. It does not count. ***\n",
				m.Kind, time.Unix(m.SignedAt, 0).Format("2006-01-02 15:04 MST"))
		}
	}
}

// send seals a release message to the owner and every other member.
func send(c *guardianContext, key ed25519.PrivateKey, m release.Message) error {
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	plain, err := json.Marshal(alert.Alert{Type: alert.Release, Timestamp: time.Now(), Data: data})
	if err != nil {
		return err
	}
	client := relay.NewClient(c.kf.RelayURL, "").WithSigner(key)
	to := map[string][]byte{release.Owner: c.pin.BoxKey}
	for _, member := range c.pin.Members {
		if member.ID != c.kf.ID {
			to[member.ID] = member.BoxKey
		}
	}
	var failed []string
	for id, boxKey := range to {
		if len(boxKey) != 32 {
			failed = append(failed, id+" (no inbox key)")
			continue
		}
		sealed, err := box.SealAnonymous(nil, plain, (*[32]byte)(boxKey), rand.Reader)
		if err == nil {
			err = client.Post(id, sealed)
		}
		if err != nil {
			failed = append(failed, fmt.Sprintf("%s (%v)", id, err))
		}
	}
	if len(failed) > 0 {
		slices.Sort(failed)
		return fmt.Errorf("your %s was not delivered to: %s. The relay must be run with -senders; run it again", m.Kind, strings.Join(failed, "; "))
	}
	fmt.Printf("Your %s was sent to the owner and the others.\n", m.Kind)
	return nil
}

// releaseGate refuses a recovery that has not matured. It only applies
// where delayed release is set up, and it is procedural: someone using other
// software with k shares is not stopped.
func releaseGate(w io.Writer, c *guardianContext, now time.Time) error {
	if c == nil || !c.pin.delayedReleaseReady() || c.setID == nil {
		fmt.Fprintln(w, "Warning: delayed release is not set up on this machine, so no waiting period is checked.")
		return nil
	}
	st, err := c.ledger.evaluate(c.pin, c.setID, now)
	if err != nil {
		return err
	}
	if st.Phase != release.Mature {
		describe(w, st, c.pin.Threshold)
		return errors.New("not recovering: there is no matured release request (see `orizu-guardian status`)")
	}
	return nil
}
