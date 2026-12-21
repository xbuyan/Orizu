package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// livenessState is what a guardian remembers between polls: the newest
// liveness check-in time they have ever seen from the owner. The relay
// only keeps alerts for a limited time, so without this a guardian who
// polls once a month could lose the owner's last check-in before the
// overdue deadline passes, and `poll` would report "no signal yet"
// instead of OVERDUE.
type livenessState struct {
	LastLiveness time.Time `json:"last_liveness"`
}

// livenessPath is where the remembered liveness time lives.
func livenessPath() (string, error) {
	dir, err := guardianDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "liveness.json"), nil
}

// readLiveness returns the remembered time, and false if nothing has been
// remembered yet. A missing file is not an error.
func readLiveness(path string) (time.Time, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return time.Time{}, false, nil
		}
		return time.Time{}, false, fmt.Errorf("reading %s: %w", path, err)
	}
	var st livenessState
	if err := json.Unmarshal(data, &st); err != nil {
		return time.Time{}, false, fmt.Errorf("parsing %s: %w", path, err)
	}
	if st.LastLiveness.IsZero() {
		return time.Time{}, false, nil
	}
	return st.LastLiveness, true, nil
}

// writeLiveness remembers t. It writes a temporary file and renames it
// into place so an interrupted write cannot leave a half-written file.
func writeLiveness(path string, t time.Time) error {
	data, err := json.MarshalIndent(livenessState{LastLiveness: t.UTC()}, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding liveness state: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("writing %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replacing %s: %w", path, err)
	}
	return nil
}
