package config

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestLoad_Alternates(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	load := func(alternate string) (*Config, error) {
		path := filepath.Join(t.TempDir(), "config.json")
		data := fmt.Sprintf(`{"relay_url":"u","post_token":"t","guardians":[{"id":"a","pub_key":%q},{"id":"b","pub_key":%q}],"alternates":[{"id":%q,"pub_key":%q}]}`, key, key, alternate, key)
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		return Load(path)
	}
	cfg, err := load("z")
	if err != nil || len(cfg.Alternates) != 1 || len(cfg.Everyone()) != 3 || cfg.Threshold != 2 {
		t.Fatalf("Load: %v", err)
	}
	for _, id := range []string{"a", "owner"} {
		if _, err := load(id); err == nil {
			t.Errorf("alternate id %q accepted", id)
		}
	}
}
