package admin

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/internal/config"
)

func TestSSRFProtectionDefaultsTrueAndPreservesExistingFalse(t *testing.T) {
	db := dbcore.GetDBInstance()
	if err := db.Where("key = ?", config.SSRFProtectionEnabledKey).Delete(&config.ConfigItem{}).Error; err != nil {
		t.Fatalf("delete existing ssrf key: %v", err)
	}

	// Uninitialized key defaults to true (fail-closed) and persists true.
	enabled, err := ssrfProtectionEnabled()
	if err != nil {
		t.Fatalf("ssrfProtectionEnabled() error = %v", err)
	}
	if !enabled {
		t.Fatal("ssrfProtectionEnabled() = false for uninitialized DB, want true")
	}

	// Verify DownloadMarketURL blocks loopback when enabled by default.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("internal-secret"))
	}))
	defer srv.Close()
	if _, err := DownloadMarketURL(srv.URL, 1024); err == nil {
		t.Fatal("DownloadMarketURL allowed loopback request while SSRF protection is enabled by default")
	}

	// Explicit false in DB must NOT be overwritten by ssrfProtectionEnabled() or GetManyAs[Settings]().
	if err := config.Set(config.SSRFProtectionEnabledKey, false); err != nil {
		t.Fatalf("set ssrf false: %v", err)
	}
	enabled, err = ssrfProtectionEnabled()
	if err != nil {
		t.Fatalf("ssrfProtectionEnabled() error = %v", err)
	}
	if enabled {
		t.Fatal("ssrfProtectionEnabled() overwrote existing false DB record")
	}
	settings, err := config.GetManyAs[config.Settings]()
	if err != nil {
		t.Fatalf("GetManyAs[Settings] error = %v", err)
	}
	if settings.SSRFProtectionEnabled {
		t.Fatal("GetManyAs[Settings] overwrote existing false ssrf_protection_enabled")
	}

	// When explicitly disabled, loopback download succeeds.
	data, err := DownloadMarketURL(srv.URL, 1024)
	if err != nil || string(data) != "internal-secret" {
		t.Fatalf("DownloadMarketURL with SSRF disabled = %q, %v", data, err)
	}

	// Fresh GetManyAs[Settings] without DB key defaults SSRFProtectionEnabled to true.
	if err := db.Where("key = ?", config.SSRFProtectionEnabledKey).Delete(&config.ConfigItem{}).Error; err != nil {
		t.Fatalf("delete ssrf key: %v", err)
	}
	settings, err = config.GetManyAs[config.Settings]()
	if err != nil {
		t.Fatalf("GetManyAs[Settings] error = %v", err)
	}
	if !settings.SSRFProtectionEnabled {
		t.Fatal("GetManyAs[Settings] default SSRFProtectionEnabled = false, want true")
	}
}
