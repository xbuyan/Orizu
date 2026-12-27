package config

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestVaultRelays(t *testing.T) {
	load := func(relays []string, threshold int) (*Config, error) {
		key := base64.StdEncoding.EncodeToString(make([]byte, 32))
		data, _ := json.Marshal(map[string]any{"relay_url": "u", "post_token": "t", "vault_relays": relays, "vault_threshold": threshold,
			"guardians": []any{map[string]string{"id": "a", "pub_key": key}, map[string]string{"id": "b", "pub_key": key}}})
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return Load(path)
	}
	if c, err := load(nil, 0); err != nil || c.VaultThreshold != 0 {
		t.Errorf("without vault relays: %v", err)
	}
	if c, err := load([]string{"x", "y", "z"}, 0); err != nil || c.VaultThreshold != 2 {
		t.Errorf("default threshold: %v", err)
	}
	for _, bad := range []struct {
		relays    []string
		threshold int
	}{{[]string{"x"}, 0}, {[]string{"x", "x"}, 0}, {[]string{"x", "y"}, 3}, {[]string{"x", "y"}, 1}} {
		if _, err := load(bad.relays, bad.threshold); err == nil {
			t.Errorf("accepted %v with threshold %d", bad.relays, bad.threshold)
		}
	}
}
