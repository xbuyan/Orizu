package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/xbuyan/orizu/alert"
	"github.com/xbuyan/orizu/internal/config"
	"github.com/xbuyan/orizu/internal/relay"
	"github.com/xbuyan/orizu/recovery"
	"github.com/xbuyan/orizu/vault"
	"github.com/xbuyan/sharekit/shamir"
	"golang.org/x/crypto/nacl/box"
)

// distributionMarkerPath returns the path to a small on-disk marker
// recording that distribution has already happened. It stores no secret
// material — only that the step was completed — so `orizu distribute`
// can refuse to silently run twice (which would generate and send a
// second, different keypair, silently orphaning the first) without ever
// persisting anything sensitive.
func distributionMarkerPath() (string, error) {
	dir, err := orizuDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "distribution.json"), nil
}

type distributionMarker struct {
	DistributedAt time.Time `json:"distributed_at"`
	GuardianIDs   []string  `json:"guardian_ids"`
}

// confirmGuardianFingerprints prints each configured guardian's public-key
// fingerprint and requires the owner to explicitly type "yes" before
// proceeding — see config.Fingerprint's doc comment for why fingerprint
// verification exists at all (guardian key exchange is fundamentally
// trust-on-first-use, and this is the standard mitigation mature systems
// use for that exact problem).
//
// This is a real, enforced gate, not just documentation advice sitting in
// a README that's easy to skip: refusing anything other than an exact
// "yes" means the owner cannot proceed to actually splitting and sending
// the private key without at least being forced to look at each
// fingerprint first. It does not, and cannot, guarantee the owner
// actually called each guardian to compare — that step still depends on
// the owner following through — but it removes the "I forgot" failure
// mode of a purely informational suggestion.
func confirmGuardianFingerprints(cfg *config.Config) error {
	fmt.Println("Before shares are generated and sent, verify each guardian's fingerprint")
	fmt.Println("with them independently (e.g. read it aloud on a call) — this is the only")
	fmt.Println("real defense against a substituted public key. See each guardian's own")
	fmt.Println("`orizu-guardian keygen` output for the fingerprint they should have told you.")
	fmt.Println()
	for _, g := range cfg.Everyone() {
		fmt.Printf("  %s: %s\n", g.ID, g.Fingerprint())
	}
	fmt.Println()

	confirmation, err := promptVisible("Type 'yes' to confirm you have verified ALL of the fingerprints above: ")
	if err != nil {
		return err
	}
	if confirmation != "yes" {
		return fmt.Errorf("fingerprint verification not confirmed — aborting before any shares were generated or sent")
	}
	return nil
}

// evidencePubKeyPath returns the path where the owner's evidence
// encryption public key is stored — the ONE piece of key material this
// command persists. It's safe to keep openly: encrypting to a public key
// requires no secret, so this file lets the owner protect evidence
// indefinitely without ever holding the matching private key.
func evidencePubKeyPath() (string, error) {
	dir, err := orizuDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "evidence-pubkey.json"), nil
}

type evidencePubKeyFile struct {
	PubKey string `json:"pub_key"` // base64
}

// generateAndDistributeKeypair generates a fresh NaCl keypair, splits the
// PRIVATE half into one Shamir share per configured guardian, any
// cfg.Threshold of which rebuild it, and delivers one share to each configured
// guardian via the relay, sealed to their public key exactly like a
// Duress or Liveness alert. Returns the PUBLIC key for the caller to
// persist — this function itself never writes anything to disk, so both
// `orizu distribute` (first-time setup) and `orizu rotate` (replacing an
// existing keypair) can share this core logic while handling the
// marker-file bookkeeping differently around it.
//
// This is an asymmetric design deliberately chosen to resolve a real
// conflict: the owner needs an ongoing way to encrypt new evidence as
// it's captured (see the Sentinel bridge), which requires holding
// something usable at any time — but Orizu's core guarantee is that the
// owner alone must never be able to decrypt or release evidence, only
// guardians acting together. A keypair satisfies both: the owner keeps
// the PUBLIC key forever (harmless — sealed-box encryption to a pubkey
// needs no secret), while the PRIVATE key is split k-of-n among guardians
// and never touches disk on the owner's machine at all.
func generateAndDistributeKeypair(cfg *config.Config, owner ed25519.PrivateKey) (pubKey [32]byte, setID []byte, sent []string, err error) {
	pub, privKey, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return pubKey, nil, nil, fmt.Errorf("generating keypair: %w", err)
	}
	pubKey = *pub

	// With vault relays the guardians split the locked key instead, and the
	// relays are registered first, so a failure there sends nothing.
	secret := privKey[:]
	if len(cfg.VaultRelays) > 0 {
		locked, token, err := lockForVaults(cfg, owner, secret, recovery.Fingerprint)
		if err != nil {
			return pubKey, nil, nil, err
		}
		secret = locked
		fmt.Println()
		fmt.Println("=== Print this token backup, keep it safe, and do not store it on this computer ===")
		fmt.Println(vault.Backup(token))
		fmt.Println("Without it and without your relays, your evidence can never be opened.")
		fmt.Println()
	}

	shares, err := shamir.SplitKN(secret, cfg.Threshold, len(cfg.Guardians))
	if err != nil {
		return pubKey, nil, nil, fmt.Errorf("splitting private key: %w", err)
	}
	if len(shares) != len(cfg.Guardians) {
		return pubKey, nil, nil, fmt.Errorf("internal error: %d shares for %d guardians — these must match", len(shares), len(cfg.Guardians))
	}

	// Computed once, before the private key goes out of scope, and
	// embedded in every guardian's payload. Safe to distribute openly: a
	// SHA-256 fingerprint reveals nothing about the key itself, but lets
	// a future recovery ceremony detect a corrupted or mismatched share
	// instead of silently reconstructing the wrong key — see
	// recovery's package doc for why this matters.
	fingerprint := recovery.Fingerprint(secret)

	keys, err := ownerKeys(cfg, owner)
	if err != nil {
		return pubKey, nil, nil, err
	}
	if len(cfg.VaultRelays) > 0 {
		keys.VaultRelays, keys.VaultThreshold = cfg.VaultRelays, cfg.VaultThreshold
	}

	client := relay.NewClient(cfg.RelayURL, cfg.PostToken).WithSigner(owner)
	now := time.Now()

	for i, guardian := range cfg.Guardians {
		payload := keys
		payload.Share, payload.Fingerprint, payload.Threshold = shares[i], fingerprint, cfg.Threshold
		shareData, err := json.Marshal(payload)
		if err != nil {
			return pubKey, nil, sent, fmt.Errorf("encoding share for %s: %w", guardian.ID, err)
		}

		a := alert.NewShareAlert(shareData, now)
		sealed, err := alert.Seal(a.Sign(owner, &guardian.PubKey), &guardian.PubKey)
		if err != nil {
			return pubKey, nil, sent, fmt.Errorf("sealing share for %s: %w", guardian.ID, err)
		}

		if err := client.Post(guardian.ID, sealed); err != nil {
			// Unlike a routine Liveness ping, a failed Share delivery is
			// NOT swallowed — the owner needs to know a guardian didn't
			// receive their share, since without it the threshold may
			// never be satisfied. Stop rather than silently
			// half-distribute.
			return pubKey, nil, sent, fmt.Errorf("delivering share to %s failed: %w (already sent to: %v — do not assume they can be combined; consider re-running once the issue is fixed, after checking whether already-sent guardians should discard their share)", guardian.ID, err, sent)
		}
		sent = append(sent, guardian.ID)
	}

	// Alternates get no share, only the owner's keys. A failure here is
	// reported but does not undo the distribution.
	if failed, err := appoint(cfg, owner, fingerprint, cfg.VaultRelays, cfg.Alternates); err != nil || len(failed) > 0 {
		fmt.Println("Some alternates were not reached; run `orizu appoint` later.", err)
	}

	// privKey and shares fall out of scope here — this is the only place
	// the private key ever exists on the owner's machine, and this
	// function never writes it to disk.
	return pubKey, fingerprint, sent, nil
}

// printTrustSummary tells the owner, in plain words, what the configured
// k-of-n means before anything is sent.
func printTrustSummary(cfg *config.Config) {
	fmt.Printf("=== Guardian set: %d of %d ===\n", cfg.Threshold, len(cfg.Guardians))
	for _, line := range cfg.TrustLines() {
		fmt.Println("  - " + line)
	}
	fmt.Println()
}

// runDistribute is the first-time setup path: refuses to run if a
// keypair was already distributed (see `orizu rotate` for replacing an
// existing one deliberately).
func runDistribute() error {
	markerPath, err := distributionMarkerPath()
	if err != nil {
		return err
	}
	if _, err := os.Stat(markerPath); err == nil {
		return fmt.Errorf("a keypair was already distributed (see %s) — refusing to generate and "+
			"send a new one, which would orphan the private-key shares guardians already hold and "+
			"invalidate the public key already in use for encryption. "+
			"Use `orizu rotate` if you genuinely need to replace it", markerPath)
	}

	cfgPath, err := configPath()
	if err != nil {
		return err
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return fmt.Errorf("loading guardian config: %w", err)
	}

	st, err := loadState()
	if err != nil {
		return err
	}
	owner, duress, err := unlock(st)
	if err != nil {
		return err
	}
	// Under duress, carry on as usual and warn the guardians silently.
	if duress {
		notifyGuardians(owner, true, time.Now())
	}

	printTrustSummary(cfg)
	fmt.Println("Your owner fingerprint (guardians see it when they pin your key):", ownerFingerprint(st.Identity.Public))

	if err := confirmGuardianFingerprints(cfg); err != nil {
		return err
	}

	pubKey, setID, sent, err := generateAndDistributeKeypair(cfg, owner)
	if err != nil {
		return err
	}

	pubKeyPath, err := evidencePubKeyPath()
	if err != nil {
		return err
	}
	pubKeyData, err := json.MarshalIndent(evidencePubKeyFile{PubKey: base64.StdEncoding.EncodeToString(pubKey[:])}, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding public key: %w", err)
	}
	if err := os.WriteFile(pubKeyPath, pubKeyData, 0o644); err != nil {
		// 0644, not 0600: this file contains only a public key, safe to
		// be world-readable — it needs to be, since Sentinel's encrypt
		// step reads it routinely.
		return fmt.Errorf("writing public key: %w", err)
	}

	st.SetID = setID
	if len(cfg.VaultRelays) > 0 {
		st.Vaults = append(st.Vaults, vaultRef{SetID: setID, Relays: cfg.VaultRelays})
	}
	if err := saveState(st); err != nil {
		return err
	}

	marker := distributionMarker{DistributedAt: time.Now(), GuardianIDs: sent}
	data, err := json.MarshalIndent(marker, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding distribution marker: %w", err)
	}
	if err := os.WriteFile(markerPath, data, 0o600); err != nil {
		return fmt.Errorf("writing distribution marker: %w", err)
	}

	fmt.Println("Keypair generated. Private-key shares distributed to all guardians:", sent)
	fmt.Println("Public key saved at", pubKeyPath, "— use this for encrypting evidence going forward.")
	fmt.Println("The private key has not been retained anywhere, including on this machine.")
	return nil
}
