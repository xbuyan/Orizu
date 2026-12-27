// Package config loads Orizu's local configuration: the relay's URL, the
// shared POST authentication token, the guardians' identities and public
// keys, and the release threshold (k of n). This is deliberately a single flat JSON file rather
// than flags or environment variables, since it doesn't change often and
// is easier to review/back up as one artifact.
package config

import (
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/xbuyan/orizu/vault"
)

const (
	// MinGuardians is the smallest guardian set Shamir can split among
	// (threshold k >= 2, so n >= 2).
	MinGuardians = 2
	// MaxGuardians is the largest set one byte of x-coordinate allows.
	MaxGuardians = 255
)

// Guardian identifies one guardian: an opaque ID (used as the relay path
// segment, see internal/relay) and their NaCl box public key.
type Guardian struct {
	ID     string   `json:"id"`
	PubKey [32]byte `json:"-"`
	// SignKey is the guardian's Ed25519 public key; nil if not yet given.
	SignKey []byte `json:"-"`
}

// guardianJSON is the on-disk shape; PubKey is base64 in the file but a
// fixed-size array in memory (what alert.Seal expects).
type guardianJSON struct {
	ID      string `json:"id"`
	PubKey  string `json:"pub_key"`
	SignKey []byte `json:"sign_key,omitempty"` // base64 in the file
}

// Config is Orizu's local configuration.
type Config struct {
	RelayURL  string     `json:"relay_url"`
	PostToken string     `json:"-"`
	Guardians []Guardian `json:"-"`
	// Threshold is k: how many guardians must act together to rebuild the
	// private key. When the file has no "threshold" it defaults to the
	// number of guardians (every guardian must cooperate), which is
	// exactly the behaviour of every earlier Orizu version.
	Threshold int `json:"-"`
	// Alternates hold no share. They are told what guardians are told and
	// will be able to veto a release.
	Alternates []Guardian `json:"-"`
	// DelayDays is the release waiting period, 3 to 90; 0 means 14.
	DelayDays int `json:"-"`
	// VaultRelays turns on Level 2 at the next distribute or rotate: each
	// holds a share of the token, VaultThreshold of which are needed.
	VaultRelays    []string `json:"-"`
	VaultThreshold int      `json:"-"`
}

// Everyone returns the guardians followed by the alternates.
func (c *Config) Everyone() []Guardian {
	return append(append([]Guardian{}, c.Guardians...), c.Alternates...)
}

type configJSON struct {
	RelayURL   string         `json:"relay_url"`
	PostToken  string         `json:"post_token"`
	Threshold  int            `json:"threshold,omitempty"`
	Guardians  []guardianJSON `json:"guardians"`
	Alternates []guardianJSON `json:"alternates,omitempty"`
	DelayDays  int            `json:"delay_days,omitempty"`

	VaultRelays    []string `json:"vault_relays,omitempty"`
	VaultThreshold int      `json:"vault_threshold,omitempty"`
}

// Sentinel errors returned by this package.
var (
	ErrMissingRelayURL    = errors.New("config: relay_url must not be empty")
	ErrMissingPostToken   = errors.New("config: post_token must not be empty — required to authenticate with the relay, see relay.Server's package doc")
	ErrWrongGuardianCount = fmt.Errorf("config: between %d and %d guardians are required", MinGuardians, MaxGuardians)
	ErrInvalidThreshold   = errors.New("config: threshold must be at least 2 and no more than the number of guardians")
	ErrInvalidPubKey      = errors.New("config: guardian public key must be 32 bytes, base64-encoded")
	ErrDuplicateGuardian  = errors.New(`config: guardian and alternate ids must be unique, and not "owner"`)
)

// Load reads and validates a Config from path.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: reading %s: %w", path, err)
	}

	var raw configJSON
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("config: parsing %s: %w", path, err)
	}

	if raw.RelayURL == "" {
		return nil, ErrMissingRelayURL
	}
	if raw.PostToken == "" {
		return nil, ErrMissingPostToken
	}
	if len(raw.Guardians) < MinGuardians || len(raw.Guardians) > MaxGuardians {
		return nil, ErrWrongGuardianCount
	}
	threshold := raw.Threshold
	if threshold == 0 {
		threshold = len(raw.Guardians)
	}
	if threshold < 2 || threshold > len(raw.Guardians) {
		return nil, ErrInvalidThreshold
	}

	// "owner" names the owner's own relay inbox.
	seen := map[string]bool{"owner": true}
	parse := func(list []guardianJSON) ([]Guardian, error) {
		out := make([]Guardian, len(list))
		for i, g := range list {
			if seen[g.ID] {
				return nil, ErrDuplicateGuardian
			}
			seen[g.ID] = true

			keyBytes, err := base64.StdEncoding.DecodeString(g.PubKey)
			if err != nil || len(keyBytes) != 32 {
				return nil, ErrInvalidPubKey
			}
			if len(g.SignKey) != 0 && len(g.SignKey) != 32 {
				return nil, ErrInvalidPubKey
			}
			out[i] = Guardian{ID: g.ID, PubKey: [32]byte(keyBytes), SignKey: g.SignKey}
		}
		return out, nil
	}
	if raw.DelayDays != 0 && (raw.DelayDays < 3 || raw.DelayDays > 90) {
		return nil, errors.New("config: delay_days must be between 3 and 90")
	}
	guardians, err := parse(raw.Guardians)
	if err != nil {
		return nil, err
	}
	alternates, err := parse(raw.Alternates)
	if err != nil {
		return nil, err
	}

	vaultThreshold := 0
	if len(raw.VaultRelays) > 0 {
		vaultThreshold = cmp.Or(raw.VaultThreshold, vault.DefaultThreshold)
		distinct := slices.Compact(slices.Sorted(slices.Values(raw.VaultRelays)))
		if len(distinct) != len(raw.VaultRelays) || vaultThreshold < 2 || vaultThreshold > len(distinct) || len(distinct) > vault.MaxRelays {
			return nil, errors.New("config: vault_relays needs 2 to 10 different relays, and vault_threshold between 2 and their number")
		}
	}

	return &Config{VaultRelays: raw.VaultRelays, VaultThreshold: vaultThreshold, RelayURL: raw.RelayURL, PostToken: raw.PostToken, Guardians: guardians, Threshold: threshold, Alternates: alternates, DelayDays: raw.DelayDays}, nil
}

// Fingerprint computes a short, human-comparable representation of a
// public key: the first 16 bytes of its SHA-256 hash, formatted as 8
// groups of 4 uppercase hex characters.
//
// This exists because guardian public-key exchange is, and fundamentally
// has to be, trust-on-first-use — there is no code-level fix for a
// substituted key exchanged over a compromised channel. What every
// mature system facing this same problem actually does (SSH host keys,
// Signal's safety numbers, PGP fingerprints) is give both parties a
// short value they can read aloud and compare over an independent
// channel, so a substitution is at least detectable rather than silent.
// This is that value for Orizu. See cmd/orizu/distribute.go, which
// requires the owner to explicitly confirm they've done this comparison
// before shares are ever sent.
func Fingerprint(pubKey [32]byte) string {
	sum := sha256.Sum256(pubKey[:])
	hexStr := strings.ToUpper(hex.EncodeToString(sum[:16]))

	var groups []string
	for i := 0; i < len(hexStr); i += 4 {
		groups = append(groups, hexStr[i:i+4])
	}
	return strings.Join(groups, " ")
}

// Fingerprint returns this guardian's public-key fingerprint — see the
// package-level Fingerprint function.
func (g Guardian) Fingerprint() string {
	return Fingerprint(g.PubKey)
}

// TrustLines returns plain-language statements of what this guardian set
// means for the owner: who can release, and what is lost if shares are
// lost. They are printed before any share is distributed so the owner
// chooses k and n knowing both risks.
func (c *Config) TrustLines() []string {
	k, n := c.Threshold, len(c.Guardians)
	lines := []string{
		fmt.Sprintf("Any %d of your %d guardians, acting together, can rebuild the key and release your evidence without you.", k, n),
		fmt.Sprintf("Fewer than %d guardians learn nothing about the key.", k),
	}
	if k == n {
		lines = append(lines, "Every guardian must cooperate: if any one of them loses their share, the evidence can never be decrypted by anyone.")
	} else {
		lines = append(lines, fmt.Sprintf("If %d or more guardians lose their share, the evidence can never be decrypted by anyone.", n-k+1))
	}
	lines = append(lines, fmt.Sprintf("Choose guardians who cannot be pressured or bribed together: if %d of them collude, nothing in Orizu stops an early release.", k))
	return lines
}
