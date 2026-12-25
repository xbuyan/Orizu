package config

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestLoad_SignKey(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	load := func(signKey string) (*Config, error) {
		path := filepath.Join(t.TempDir(), "config.json")
		data := fmt.Sprintf(`{"relay_url":"u","post_token":"t","guardians":[{"id":"a","pub_key":%q,"sign_key":%q},{"id":"b","pub_key":%q}]}`, key, signKey, key)
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		return Load(path)
	}
	cfg, err := load(key)
	if err != nil || len(cfg.Guardians[0].SignKey) != 32 || cfg.Guardians[1].SignKey != nil {
		t.Fatalf("Load: %v", err)
	}
	if _, err := load("AAAA"); err == nil {
		t.Error("short sign_key accepted")
	}
}
