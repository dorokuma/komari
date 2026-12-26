package admin

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/accounts"
	"github.com/komari-monitor/komari/web/oauth"
)

func TestBindingExternalAccountCookieAttributesAndSingleUseNonce(t *testing.T) {
	gin.SetMode(gin.TestMode)
	user, err := accounts.CreateAccount("admin-oauth-cookie", "StrongPass123!")
	if err != nil {
		t.Fatalf("create account: %v", err)
	}
	t.Cleanup(func() {
		_ = accounts.DeleteAccountByUsername("admin-oauth-cookie")
		_ = accounts.DeleteAllSessions()
	})
	session, err := accounts.CreateSession(user.UUID, 3600, "test-ua", "127.0.0.1", "password")
	if err != nil {
		t.Fatalf("create session: %v", err)
	}

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodGet, "https://panel.example/api/admin/oauth2/bind", nil)
	c.Request.AddCookie(&http.Cookie{Name: "session_token", Value: session})

	BindingExternalAccount(c)

	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/api/oauth" {
		t.Fatalf("status=%d location=%q, want 302 /api/oauth", rec.Code, rec.Header().Get("Location"))
	}

	var bindCookie *http.Cookie
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == "binding_external_account" {
			bindCookie = ck
			break
		}
	}
	if bindCookie == nil {
		t.Fatal("missing binding_external_account cookie")
	}
	if bindCookie.MaxAge != 300 {
		t.Fatalf("MaxAge = %d, want 300", bindCookie.MaxAge)
	}
	if bindCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("SameSite = %v, want SameSiteLaxMode", bindCookie.SameSite)
	}
	if !bindCookie.HttpOnly || !bindCookie.Secure {
		t.Fatalf("cookie flags HttpOnly=%v Secure=%v, want both true on HTTPS", bindCookie.HttpOnly, bindCookie.Secure)
	}
	if bindCookie.Value == "" || bindCookie.Value == user.UUID {
		t.Fatalf("cookie value should be a server-issued nonce, got %q", bindCookie.Value)
	}

	gotUUID, ok := oauth.ConsumeBindNonce(bindCookie.Value)
	if !ok || gotUUID != user.UUID {
		t.Fatalf("ConsumeBindNonce = (%q, %v), want (%q, true)", gotUUID, ok, user.UUID)
	}
	if _, replayOK := oauth.ConsumeBindNonce(bindCookie.Value); replayOK {
		t.Fatal("ConsumeBindNonce allowed replay")
	}
}
