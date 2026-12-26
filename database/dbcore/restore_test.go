package dbcore

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type restoreZipEntry struct {
	name    string
	content []byte
	mode    os.FileMode
}

func writeRestoreTestZip(t *testing.T, zipPath string, entries []restoreZipEntry) {
	t.Helper()
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for _, e := range entries {
		hdr := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		if e.mode != 0 {
			hdr.SetMode(e.mode)
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatal(err)
		}
		if len(e.content) > 0 {
			if _, err := w.Write(e.content); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRestoreBackupIfPresentAtomicSwapAndPreRestoreSnapshot(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(filepath.Join(dataDir, "theme", "old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "komari.db"), []byte("old-db"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "theme", "old", "a.txt"), []byte("old-theme"), 0o644); err != nil {
		t.Fatal(err)
	}

	writeRestoreTestZip(t, filepath.Join(dataDir, "backup.zip"), []restoreZipEntry{
		{name: "komari-backup-markup", content: []byte("markup")},
		{name: "komari.db", content: []byte("new-db"), mode: os.ModeSetuid | 0o777},
		{name: "theme/new/index.html", content: []byte("<h1>new</h1>"), mode: 0o755},
	})

	if err := restoreBackupIfPresent(dataDir); err != nil {
		t.Fatalf("restoreBackupIfPresent failed: %v", err)
	}

	// New data is installed.
	gotDB, err := os.ReadFile(filepath.Join(dataDir, "komari.db"))
	if err != nil || string(gotDB) != "new-db" {
		t.Fatalf("restored komari.db = %q, err=%v", gotDB, err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(dataDir, "komari.db"))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode()&os.ModeSetuid != 0 || info.Mode().Perm()&0o111 != 0 {
			t.Fatalf("restored file kept unsafe mode: %v", info.Mode())
		}
	}
	if _, err := os.Stat(filepath.Join(dataDir, "theme", "old")); !os.IsNotExist(err) {
		t.Fatalf("old theme directory still exists: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "backup.zip")); !os.IsNotExist(err) {
		t.Fatalf("backup.zip should be removed after successful restore: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "komari-backup-markup")); !os.IsNotExist(err) {
		t.Fatalf("komari-backup-markup should be removed after successful restore: %v", err)
	}

	// pre-restore snapshot exists and contains the old database.
	matches, err := filepath.Glob(filepath.Join(dataDir, "backup", "pre-restore-*.zip"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("pre-restore snapshots = %v, err=%v", matches, err)
	}
	zr, err := zip.OpenReader(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	foundOldDB := false
	for _, f := range zr.File {
		if f.Name == "komari.db" {
			foundOldDB = true
		}
		if strings.HasPrefix(f.Name, ".restore-") {
			t.Fatalf("staging temp dir leaked into pre-restore snapshot: %s", f.Name)
		}
	}
	if !foundOldDB {
		t.Fatal("pre-restore snapshot missing original komari.db")
	}
}

func TestRestoreBackupFailurePreservesExistingDataAndBackupZip(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, zipPath string)
		limit int64
	}{
		{
			name: "corrupted zip",
			setup: func(t *testing.T, zipPath string) {
				if err := os.WriteFile(zipPath, []byte("not-a-zip"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "path traversal entry",
			setup: func(t *testing.T, zipPath string) {
				writeRestoreTestZip(t, zipPath, []restoreZipEntry{
					{name: "komari-backup-markup", content: []byte("ok")},
					{name: "../escaped.txt", content: []byte("evil")},
				})
			},
		},
		{
			name: "missing markup",
			setup: func(t *testing.T, zipPath string) {
				writeRestoreTestZip(t, zipPath, []restoreZipEntry{
					{name: "komari.db", content: []byte("new-db")},
				})
			},
		},
		{
			name: "zip bomb exceeds extraction limit",
			setup: func(t *testing.T, zipPath string) {
				writeRestoreTestZip(t, zipPath, []restoreZipEntry{
					{name: "komari-backup-markup", content: []byte("ok")},
					{name: "komari.db", content: bytes.Repeat([]byte("x"), 2048)},
				})
			},
			limit: 512,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dataDir := filepath.Join(t.TempDir(), "data")
			if err := os.MkdirAll(dataDir, 0o755); err != nil {
				t.Fatal(err)
			}
			origDBPath := filepath.Join(dataDir, "komari.db")
			if err := os.WriteFile(origDBPath, []byte("existing-prod-db"), 0o600); err != nil {
				t.Fatal(err)
			}
			zipPath := filepath.Join(dataDir, "backup.zip")
			tc.setup(t, zipPath)

			var err error
			if tc.limit > 0 {
				err = restoreBackupIfPresentWithLimits(dataDir, maxRestoreEntries, tc.limit, tc.limit)
			} else {
				err = restoreBackupIfPresent(dataDir)
			}
			if err == nil {
				t.Fatalf("expected restore failure for %s", tc.name)
			}

			// Critical invariant: existing komari.db must remain untouched so server never falls back to first-time install.
			gotDB, readErr := os.ReadFile(origDBPath)
			if readErr != nil || string(gotDB) != "existing-prod-db" {
				t.Fatalf("existing komari.db lost or modified: data=%q err=%v", gotDB, readErr)
			}
			if _, statErr := os.Stat(zipPath); statErr != nil {
				t.Fatalf("backup.zip should be preserved on failure for investigation: %v", statErr)
			}
		})
	}
}
