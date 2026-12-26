package public

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/accounts"
	"github.com/komari-monitor/komari/internal/config"
	"github.com/komari-monitor/komari/web/oauth"
	_ "github.com/komari-monitor/komari/web/oauth/qq"
)

func setupQQProvider(t *testing.T, allowRelayMismatch bool) *httptest.Server {
	t.Helper()
	aggServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("act") {
		case "login":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0,
				"url":  "https://qq.example/auth?state=" + url.QueryEscape(r.URL.Query().Get("state")),
			})
		case "callback":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code":       0,
				"social_uid": "qq-uid-42",
			})
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(aggServer.Close)

	cfgBytes, err := json.Marshal(map[string]any{
		"aggregation_url":            aggServer.URL,
		"app_id":                     "app-id",
		"app_key":                    "app-key",
		"login_type":                 "qq",
		"allow_relay_state_mismatch": allowRelayMismatch,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := oauth.LoadProvider("qq", string(cfgBytes)); err != nil {
		t.Fatalf("load qq provider: %v", err)
	}
	if err := config.Set(config.OAuthEnabledKey, true); err != nil {
		t.Fatalf("enable oauth: %v", err)
	}
	return aggServer
}

func findCookie(cookies []*http.Cookie, name string) *http.Cookie {
	for _, ck := range cookies {
		if ck.Name == name {
			return ck
		}
	}
	return nil
}

func TestOAuthQQRequiresStateMatchByDefaultAndClearsCookiesOnError(t *testing.T) {
	gin.SetMode(gin.TestMode)
	setupQQProvider(t, false)

	// Step 1: /api/oauth issues a 300s SameSite=Lax oauth_state cookie.
	startRec := httptest.NewRecorder()
	startCtx, _ := gin.CreateTestContext(startRec)
	startCtx.Request = httptest.NewRequest(http.MethodGet, "https://panel.example/api/oauth", nil)
	OAuth(startCtx)
	if startRec.Code != http.StatusFound {
		t.Fatalf("OAuth status = %d, want 302", startRec.Code)
	}
	stateCookie := findCookie(startRec.Result().Cookies(), "oauth_state")
	if stateCookie == nil || stateCookie.Value == "" {
		t.Fatal("missing oauth_state cookie")
	}
	if stateCookie.MaxAge != 300 || stateCookie.SameSite != http.SameSiteLaxMode || !stateCookie.HttpOnly || !stateCookie.Secure {
		t.Fatalf("unexpected oauth_state cookie attrs: %+v", stateCookie)
	}

	// Step 2: Callback with mismatched query state MUST fail even for QQ by default,
	// and MUST immediately clear both oauth_state and binding_external_account cookies.
	cbRec := httptest.NewRecorder()
	cbCtx, _ := gin.CreateTestContext(cbRec)
	cbCtx.Request = httptest.NewRequest(http.MethodGet, "https://panel.example/api/oauth_callback?code=atk&state=wrong", nil)
	cbCtx.Request.AddCookie(&http.Cookie{Name: "oauth_state", Value: stateCookie.Value})
	cbCtx.Request.AddCookie(&http.Cookie{Name: "binding_external_account", Value: "some-nonce"})
	OAuthCallback(cbCtx)

	if cbRec.Code != http.StatusBadRequest {
		t.Fatalf("QQ mismatched state callback status = %d, want 400 (body=%s)", cbRec.Code, cbRec.Body.String())
	}
	clearedState := findCookie(cbRec.Result().Cookies(), "oauth_state")
	clearedBind := findCookie(cbRec.Result().Cookies(), "binding_external_account")
	if clearedState == nil || clearedState.MaxAge >= 0 {
		t.Fatalf("oauth_state cookie was not cleared: %+v", clearedState)
	}
	if clearedBind == nil || clearedBind.MaxAge >= 0 {
		t.Fatalf("binding_external_account cookie was not cleared: %+v", clearedBind)
	}

	// Step 3: Replaying the consumed state with matching query state MUST also fail.
	replayRec := httptest.NewRecorder()
	replayCtx, _ := gin.CreateTestContext(replayRec)
	replayCtx.Request = httptest.NewRequest(http.MethodGet, "https://panel.example/api/oauth_callback?code=atk&state="+url.QueryEscape(stateCookie.Value), nil)
	replayCtx.Request.AddCookie(&http.Cookie{Name: "oauth_state", Value: stateCookie.Value})
	OAuthCallback(replayCtx)
	if replayRec.Code != http.StatusBadRequest {
		t.Fatalf("replayed state status = %d, want 400", replayRec.Code)
	}
}

func TestOAuthQQRelayModeEnforcesSingleUseServerStateAndBindNonce(t *testing.T) {
	gin.SetMode(gin.TestMode)
	setupQQProvider(t, true)

	user, err := accounts.CreateAccount("oauth-bind-user", "StrongPass123!")
	if err != nil {
		t.Fatalf("create account: %v", err)
	}
	t.Cleanup(func() {
		_ = accounts.DeleteAccountByUsername("oauth-bind-user")
		_ = accounts.DeleteAllSessions()
	})
	session, err := accounts.CreateSession(user.UUID, 3600, "test-ua", "127.0.0.1", "password")
	if err != nil {
		t.Fatalf("create session: %v", err)
	}

	// Forged oauth_state (not server-issued) must still be rejected even when allow_relay_state_mismatch=true.
	forgedRec := httptest.NewRecorder()
	forgedCtx, _ := gin.CreateTestContext(forgedRec)
	forgedCtx.Request = httptest.NewRequest(http.MethodGet, "http://panel.example/api/oauth_callback?code=ok&state=relay", nil)
	forgedCtx.Request.AddCookie(&http.Cookie{Name: "oauth_state", Value: "forged-state"})
	OAuthCallback(forgedCtx)
	if forgedRec.Code != http.StatusBadRequest {
		t.Fatalf("forged state in relay mode status = %d, want 400", forgedRec.Code)
	}

	// Valid server-issued state + server-issued single-use bind nonce succeeds.
	startRec := httptest.NewRecorder()
	startCtx, _ := gin.CreateTestContext(startRec)
	startCtx.Request = httptest.NewRequest(http.MethodGet, "http://panel.example/api/oauth", nil)
	OAuth(startCtx)
	stateCookie := findCookie(startRec.Result().Cookies(), "oauth_state")
	if stateCookie == nil {
		t.Fatal("missing oauth_state cookie")
	}
	bindNonce, err := oauth.IssueBindNonce(user.UUID)
	if err != nil {
		t.Fatalf("IssueBindNonce: %v", err)
	}

	bindRec := httptest.NewRecorder()
	bindCtx, _ := gin.CreateTestContext(bindRec)
	bindCtx.Request = httptest.NewRequest(http.MethodGet, "http://panel.example/api/oauth_callback?code=ok&state=rewritten-by-relay", nil)
	bindCtx.Request.AddCookie(&http.Cookie{Name: "oauth_state", Value: stateCookie.Value})
	bindCtx.Request.AddCookie(&http.Cookie{Name: "binding_external_account", Value: bindNonce})
	bindCtx.Request.AddCookie(&http.Cookie{Name: "session_token", Value: session})
	OAuthCallback(bindCtx)
	if bindRec.Code != http.StatusFound || !strings.HasSuffix(bindRec.Header().Get("Location"), "/admin/dashboard") {
		t.Fatalf("relay bind callback status=%d loc=%q body=%s", bindRec.Code, bindRec.Header().Get("Location"), bindRec.Body.String())
	}

	// Forged bind nonce (e.g. raw user.UUID instead of server-issued nonce) must be rejected.
	startRec2 := httptest.NewRecorder()
	startCtx2, _ := gin.CreateTestContext(startRec2)
	startCtx2.Request = httptest.NewRequest(http.MethodGet, "http://panel.example/api/oauth", nil)
	OAuth(startCtx2)
	stateCookie2 := findCookie(startRec2.Result().Cookies(), "oauth_state")

	badBindRec := httptest.NewRecorder()
	badBindCtx, _ := gin.CreateTestContext(badBindRec)
	badBindCtx.Request = httptest.NewRequest(http.MethodGet, "http://panel.example/api/oauth_callback?code=ok&state=rewritten", nil)
	badBindCtx.Request.AddCookie(&http.Cookie{Name: "oauth_state", Value: stateCookie2.Value})
	badBindCtx.Request.AddCookie(&http.Cookie{Name: "binding_external_account", Value: user.UUID})
	badBindCtx.Request.AddCookie(&http.Cookie{Name: "session_token", Value: session})
	OAuthCallback(badBindCtx)
	if badBindRec.Code != http.StatusBadRequest {
		t.Fatalf("forged bind nonce status = %d, want 400 (body=%s)", badBindRec.Code, badBindRec.Body.String())
	}
}
