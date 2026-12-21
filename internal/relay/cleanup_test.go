package relay

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRemoveExpired_DeletesOnlyExpiredRecords(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(dir, DefaultExpiry)
	if err != nil {
		t.Fatal(err)
	}
	old := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := old.Add(DefaultExpiry + 24*time.Hour)
	recent := now.Add(-time.Hour)

	if _, err := store.Put("guardian-1", []byte("old-1"), old); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put("guardian-1", []byte("recent-1"), recent); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put("guardian-2", []byte("old-2"), old); err != nil {
		t.Fatal(err)
	}

	n, err := store.RemoveExpired(now)
	if err != nil {
		t.Fatalf("RemoveExpired: %v", err)
	}
	if n != 2 {
		t.Fatalf("removed %d records, want 2", n)
	}

	blobs, err := store.List("guardian-1", now)
	if err != nil || len(blobs) != 1 || string(blobs[0]) != "recent-1" {
		t.Fatalf("guardian-1 after cleanup = %q, %v; want just recent-1", blobs, err)
	}
	if files, _ := os.ReadDir(filepath.Join(dir, "guardian-1")); len(files) != 1 {
		t.Fatalf("guardian-1 has %d files on disk, want 1", len(files))
	}
	if files, _ := os.ReadDir(filepath.Join(dir, "guardian-2")); len(files) != 0 {
		t.Fatalf("guardian-2 has %d files on disk, want 0", len(files))
	}

	again, err := store.RemoveExpired(now)
	if err != nil || again != 0 {
		t.Fatalf("second sweep = %d, %v; want 0, nil", again, err)
	}
}

func TestRemoveExpired_KeepsRecordAtExactlyTheExpiry(t *testing.T) {
	store, err := NewStore(t.TempDir(), DefaultExpiry)
	if err != nil {
		t.Fatal(err)
	}
	stored := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, err := store.Put("guardian-1", []byte("x"), stored); err != nil {
		t.Fatal(err)
	}
	// List treats a record as expired only when strictly older than the
	// expiry; cleanup must agree, or it would delete what List still shows.
	n, err := store.RemoveExpired(stored.Add(DefaultExpiry))
	if err != nil || n != 0 {
		t.Fatalf("removed %d, err %v; want 0, nil", n, err)
	}
	blobs, _ := store.List("guardian-1", stored.Add(DefaultExpiry))
	if len(blobs) != 1 {
		t.Fatalf("List shows %d, want 1", len(blobs))
	}
}

func TestRemoveExpired_LeavesUnparseableAndForeignFilesAlone(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(dir, DefaultExpiry)
	if err != nil {
		t.Fatal(err)
	}
	gdir := filepath.Join(dir, "guardian-1")
	if err := os.MkdirAll(gdir, 0o700); err != nil {
		t.Fatal(err)
	}
	corrupt := filepath.Join(gdir, "corrupt.json")
	notes := filepath.Join(gdir, "notes.txt")
	for _, p := range []string{corrupt, notes} {
		if err := os.WriteFile(p, []byte("{not json"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A directory whose name is not a valid guardian ID is not ours.
	strange := filepath.Join(dir, "not a guardian")
	if err := os.MkdirAll(strange, 0o700); err != nil {
		t.Fatal(err)
	}
	foreign := filepath.Join(strange, "x.json")
	if err := os.WriteFile(foreign, []byte(`{"stored_at":"2000-01-01T00:00:00Z","blob":""}`), 0o600); err != nil {
		t.Fatal(err)
	}

	n, err := store.RemoveExpired(time.Now())
	if err != nil || n != 0 {
		t.Fatalf("removed %d, err %v; want 0, nil", n, err)
	}
	for _, p := range []string{corrupt, notes, foreign} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("%s should still exist: %v", p, err)
		}
	}
}

func TestRemoveExpired_EmptyStoreIsFine(t *testing.T) {
	store, err := NewStore(t.TempDir(), DefaultExpiry)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := store.RemoveExpired(time.Now()); err != nil || n != 0 {
		t.Fatalf("empty store sweep = %d, %v; want 0, nil", n, err)
	}
}
