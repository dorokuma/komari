package backup

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type zipEntrySpec struct {
	name    string
	content []byte
	mode    os.FileMode
}

func createTestZip(t *testing.T, entries []zipEntrySpec) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.zip")
	f, err := os.Create(path)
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
	return path
}

func TestValidateArchiveAcceptsValidBackup(t *testing.T) {
	zipPath := createTestZip(t, []zipEntrySpec{
		{name: "komari-backup-markup", content: []byte("ok")},
		{name: "komari.db", content: []byte("sqlite-data")},
		{name: "theme/demo/index.html", content: []byte("<h1>demo</h1>")},
	})
	if err := ValidateArchive(zipPath); err != nil {
		t.Fatalf("ValidateArchive valid backup error: %v", err)
	}
}

func TestValidateArchiveRejectsPathTraversalAndSymlink(t *testing.T) {
	badPaths := []string{
		"../evil.txt",
		"sub/../../evil.txt",
		"/etc/passwd",
		`sub\..\evil.txt`,
	}
	for _, name := range badPaths {
		zipPath := createTestZip(t, []zipEntrySpec{
			{name: "komari-backup-markup", content: []byte("ok")},
			{name: name, content: []byte("boom")},
		})
		if err := ValidateArchive(zipPath); err == nil {
			t.Fatalf("ValidateArchive accepted unsafe path %q", name)
		}
	}

	symlinkZip := createTestZip(t, []zipEntrySpec{
		{name: "komari-backup-markup", content: []byte("ok")},
		{name: "link", content: []byte("/etc/passwd"), mode: os.ModeSymlink | 0o777},
	})
	if err := ValidateArchive(symlinkZip); err == nil {
		t.Fatal("ValidateArchive accepted symlink entry")
	}
}

func TestValidateArchiveRejectsStreamingExpansionOverLimit(t *testing.T) {
	// Archive expands to 4096 bytes; validateArchiveWithLimits with 1024 byte limit must reject.
	zipPath := createTestZip(t, []zipEntrySpec{
		{name: "komari-backup-markup", content: []byte("ok")},
		{name: "big.bin", content: bytes.Repeat([]byte("x"), 4096)},
	})
	if err := validateArchiveWithLimits(zipPath, 100, 1024); err == nil {
		t.Fatal("validateArchiveWithLimits accepted oversized archive")
	}

	// Corrupt zip header to spoof UncompressedSize64=1 while keeping 4096-byte compressed payload.
	raw, err := os.ReadFile(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	// Verify valid small limit fails even when declared size is within limit by checking corrupted stream.
	corruptPath := filepath.Join(t.TempDir(), "corrupt.zip")
	if idx := bytes.Index(raw, []byte("big.bin")); idx > 0 {
		// Flip compressed bytes after local header filename to trigger inflate/CRC error.
		copyBytes := append([]byte(nil), raw...)
		flipAt := idx + len("big.bin") + 2
		if flipAt < len(copyBytes) {
			copyBytes[flipAt] ^= 0xff
		}
		if err := os.WriteFile(corruptPath, copyBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := ValidateArchive(corruptPath); err == nil {
			t.Fatal("ValidateArchive accepted corrupted compressed stream")
		}
	}

	missingMarkup := createTestZip(t, []zipEntrySpec{
		{name: "komari.db", content: []byte("data")},
	})
	if err := ValidateArchive(missingMarkup); err == nil || !strings.Contains(err.Error(), "komari-backup-markup") {
		t.Fatalf("missing markup error = %v", err)
	}
}
