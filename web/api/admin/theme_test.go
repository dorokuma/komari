package admin

import (
	"archive/zip"
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/komari-monitor/komari/database/models"
)

// TestIsValidThemeShort_PathTraversal 防止 DeleteTheme/UpdateTheme/SetTheme
// 的路径穿越漏洞：req.Short 直接进入 filepath.Join("./data/theme", short)，
// 若 short 含 "../" 会规范化到 ./data/theme 之外，配合 os.RemoveAll 可删除
// 工作目录外任意目录。isValidMarketShort 必须拒绝所有此类 payload。
func TestIsValidThemeShort_PathTraversal(t *testing.T) {
	// 必须被拒绝：路径穿越 / 绝对路径 / 目录分隔符 / 空值 / default
	deny := []string{
		"",
		"default",
		"..",
		"../",
		"./",
		"../../etc",
		"../..",
		"foo/../bar",
		"/etc/passwd",
		"foo/bar",
		"foo\\bar",
		"a b",
		"a;b",
		"a$(id)",
	}
	for _, in := range deny {
		if isValidMarketShort(in) {
			t.Errorf("isValidMarketShort(%q) = true, want false (路径穿越/非法字符未被拦截)", in)
		}
	}

	// 必须被接受：仅字母数字下划线连字符
	accept := []string{
		"mytheme",
		"my-theme",
		"my_theme",
		"theme123",
		"ABC",
		"a",
	}
	for _, in := range accept {
		if !isValidMarketShort(in) {
			t.Errorf("isValidMarketShort(%q) = false, want true (合法名称被误拒)", in)
		}
	}
}

func TestValidateThemeManifestAcceptsLocalizedMetadata(t *testing.T) {
	theme := models.Theme{
		Name: map[string]any{
			"zh-CN": "配置字段演示主题",
			"en":    "Managed Configuration Demo Theme",
		},
		Short: "managed-config-demo",
		Description: map[string]any{
			"zh-CN": "用于验证全部托管配置字段的测试主题。",
			"en":    "A test theme covering every managed configuration field type.",
		},
		Author: map[string]any{
			"zh-CN": "Komari 团队",
			"en":    "Komari",
		},
	}

	if err := validateThemeManifest(theme); err != nil {
		t.Fatalf("localized theme metadata was rejected: %v", err)
	}
}

func TestPeekThemeFromZipAcceptsLocalizedMetadata(t *testing.T) {
	zipPath := filepath.Join(t.TempDir(), "localized-theme.zip")
	archive, err := os.Create(zipPath)
	if err != nil {
		t.Fatalf("create zip: %v", err)
	}
	writer := zip.NewWriter(archive)
	manifest, err := writer.Create("komari-theme.json")
	if err != nil {
		t.Fatalf("create manifest: %v", err)
	}
	_, err = manifest.Write([]byte(`{
  "name": {"zh-CN": "本地化主题", "en": "Localized Theme"},
  "short": "localized-theme",
  "description": {"zh-CN": "描述", "en": "Description"},
  "author": {"zh-CN": "作者", "en": "Author"},
  "version": "1.0.0"
}`))
	if err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close zip writer: %v", err)
	}
	if err := archive.Close(); err != nil {
		t.Fatalf("close zip file: %v", err)
	}

	theme, err := peekThemeFromZip(zipPath)
	if err != nil {
		t.Fatalf("localized theme package was rejected: %v", err)
	}
	if theme.Short != "localized-theme" {
		t.Fatalf("short = %q, want localized-theme", theme.Short)
	}

	workDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("change working directory: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(workDir)
	})

	installed, err := extractAndValidateTheme(zipPath)
	if err != nil {
		t.Fatalf("localized theme upload package was rejected: %v", err)
	}
	if installed.Short != "localized-theme" {
		t.Fatalf("installed short = %q, want localized-theme", installed.Short)
	}
}

func TestExtractThemeArchiveEnforcesSafeModeAndStreamingLimits(t *testing.T) {
	zipPath := filepath.Join(t.TempDir(), "theme.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	hdr := &zip.FileHeader{Name: "run.sh", Method: zip.Deflate}
	hdr.SetMode(os.ModeSetuid | 0o777)
	w, err := zw.CreateHeader(hdr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write(bytes.Repeat([]byte("x"), 512))
	hdr2 := &zip.FileHeader{Name: "asset.js", Method: zip.Deflate}
	hdr2.SetMode(0o755)
	w2, err := zw.CreateHeader(hdr2)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w2.Write(bytes.Repeat([]byte("y"), 512))
	_ = zw.Close()
	_ = f.Close()

	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()

	// Single-file limit exceeded.
	if err := extractThemeArchiveWithLimits(zr.File, t.TempDir(), 256, 2048); err == nil {
		t.Fatal("expected single-file limit error")
	}
	// Total limit exceeded.
	if err := extractThemeArchiveWithLimits(zr.File, t.TempDir(), 600, 800); err == nil {
		t.Fatal("expected total extraction limit error")
	}

	// Normal extraction strips special & execute bits to 0644.
	outDir := t.TempDir()
	if err := extractThemeArchiveWithLimits(zr.File, outDir, 1024, 2048); err != nil {
		t.Fatalf("extractThemeArchiveWithLimits failed: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(outDir, "run.sh"))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			t.Fatalf("special mode bits not stripped: %v", info.Mode())
		}
		if info.Mode().Perm()&0o111 != 0 || info.Mode().Perm()&0o022 != 0 {
			t.Fatalf("unexpected permissions %o, want 0644 (or stricter umask)", info.Mode().Perm())
		}
	}
}

func TestGetGitHubReleaseDownloadURLHardening(t *testing.T) {
	// Parameter validation rejects traversal / query injection.
	badPairs := [][2]string{
		{"", "repo"},
		{"owner", ""},
		{"../evil", "repo"},
		{"owner/sub", "repo"},
		{"owner", "repo?foo=1"},
		{"owner", ".."},
		{"-bad", "repo"},
	}
	for _, pair := range badPairs {
		if _, err := getGitHubReleaseDownloadURL(pair[0], pair[1]); err == nil {
			t.Fatalf("expected rejection for owner=%q repo=%q", pair[0], pair[1])
		}
	}

	origBase := githubAPIBaseURL
	origClient := githubHTTPClient
	t.Cleanup(func() {
		githubAPIBaseURL = origBase
		githubHTTPClient = origClient
	})

	// Valid release response.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/komari-monitor/demo-theme/releases/latest":
			_, _ = w.Write([]byte(`{"assets":[{"browser_download_url":"https://example.com/theme.zip"}]}`))
		case "/repos/komari-monitor/oversized/releases/latest":
			_, _ = w.Write(bytes.Repeat([]byte("a"), int(maxGitHubReleaseMetadataBytes)+1024))
		case "/repos/komari-monitor/slow/releases/latest":
			time.Sleep(250 * time.Millisecond)
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	githubAPIBaseURL = srv.URL
	githubHTTPClient = &http.Client{Timeout: 80 * time.Millisecond}

	dlURL, err := getGitHubReleaseDownloadURL("komari-monitor", "demo-theme")
	if err != nil || dlURL != "https://example.com/theme.zip" {
		t.Fatalf("getGitHubReleaseDownloadURL = %q, %v", dlURL, err)
	}
	if _, err := getGitHubReleaseDownloadURL("komari-monitor", "oversized"); err == nil {
		t.Fatal("expected error for oversized GitHub API response")
	}
	if _, err := getGitHubReleaseDownloadURL("komari-monitor", "slow"); err == nil {
		t.Fatal("expected timeout error for slow GitHub API response")
	}
}

func TestWriteTempThemeZipUsesUniqueFileAndMode0600(t *testing.T) {
	p1, err := writeTempThemeZip([]byte("zip-1"))
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(p1)
	p2, err := writeTempThemeZip([]byte("zip-2"))
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(p2)

	if p1 == p2 {
		t.Fatalf("temp paths collided: %s", p1)
	}
	if !strings.HasPrefix(filepath.Base(p1), "komari-theme-") || !strings.HasSuffix(p1, ".zip") {
		t.Fatalf("unexpected temp path name: %s", p1)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(p1)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("temp zip mode = %04o, want 0600", info.Mode().Perm())
		}
	}
}
