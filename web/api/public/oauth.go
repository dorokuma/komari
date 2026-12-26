package public

import (
	"crypto/subtle"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/accounts"
	"github.com/komari-monitor/komari/database/auditlog"
	"github.com/komari-monitor/komari/internal/config"
	"github.com/komari-monitor/komari/utils"
	"github.com/komari-monitor/komari/web/oauth"
)

const oauthStateCookieMaxAge = int(oauth.StateTTL / time.Second)

func setOAuthCookie(c *gin.Context, name, value string, maxAge int) {
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		Secure:   utils.GetScheme(c) == "https",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

// /api/oauth
func OAuth(c *gin.Context) {
	OAuthEnabled, _ := config.GetAs[bool](config.OAuthEnabledKey, false)
	if !OAuthEnabled {
		c.JSON(403, gin.H{"status": "error", "error": "OAuth is not enabled"})
		return
	}

	provider := oauth.CurrentProvider()
	if provider == nil {
		c.JSON(500, gin.H{"status": "error", "error": "OAuth provider not initialized"})
		return
	}

	authURL, state := provider.GetAuthorizationURL(utils.GetCallbackURL(c))
	if authURL == "" || state == "" {
		c.JSON(500, gin.H{"status": "error", "error": "Failed to generate OAuth authorization URL"})
		return
	}

	oauth.IssueStateNonce(state, provider.GetName())
	setOAuthCookie(c, "oauth_state", state, oauthStateCookieMaxAge)

	c.Redirect(302, authURL)
}

// /api/oauth_callback
func OAuthCallback(c *gin.Context) {
	// 立即读取并清理 state 与 binding Cookie，防止任意错误路径残留绑定态。
	state, _ := c.Cookie("oauth_state")
	setOAuthCookie(c, "oauth_state", "", -1)
	bindNonce, _ := c.Cookie("binding_external_account")
	setOAuthCookie(c, "binding_external_account", "", -1)

	provider := oauth.CurrentProvider()
	if provider == nil {
		c.JSON(500, gin.H{"status": "error", "error": "OAuth provider not initialized"})
		return
	}
	providerName := provider.GetName()

	// 严格校验服务端单次签发 state，杜绝重放与跨 provider 混用。
	if state == "" || !oauth.ConsumeStateNonce(state, providerName) {
		c.JSON(400, gin.H{"status": "error", "error": "Invalid state"})
		return
	}

	// 默认对全部提供商（含 QQ）严格校验 query state == cookie state；
	// 仅在提供商显式配置允许聚合中转改写 state 时放行不匹配（仍受上方服务端单次 state 与绑定 nonce 约束）。
	allowStateMismatch := false
	if policy, ok := provider.(oauth.StateMatchPolicy); ok {
		allowStateMismatch = policy.AllowStateMismatch()
	}
	queryState := c.Query("state")
	stateMatched := queryState != "" && subtle.ConstantTimeCompare([]byte(state), []byte(queryState)) == 1
	if !stateMatched && !allowStateMismatch {
		c.JSON(400, gin.H{"status": "error", "error": "Invalid state"})
		return
	}

	queries := make(map[string]string)
	for key, values := range c.Request.URL.Query() {
		queries[key] = values[0]
	}
	oidcUser, err := provider.OnCallback(c, state, queries, utils.GetCallbackURL(c))
	if err != nil {
		c.JSON(500, gin.H{"status": "error", "error": "Failed to get user info: " + err.Error()})
		return
	}

	// ID作为SSO ID
	sso_id := fmt.Sprintf("%s_%s", providerName, oidcUser.UserId)

	// 如果cookie中有binding_external_account，说明是绑定外部账号
	// 否则是登录
	if bindNonce != "" {
		// 校验单次服务端签发的绑定 nonce
		uuid, ok := oauth.ConsumeBindNonce(bindNonce)
		if !ok {
			c.JSON(400, gin.H{"status": "error", "message": "Invalid or expired binding state"})
			return
		}
		// 绑定外部账号
		session, _ := c.Cookie("session_token")
		user, err := accounts.GetUserBySession(session)
		if err != nil || user.UUID != uuid {
			c.JSON(403, gin.H{"status": "error", "message": "Binding failed"})
			return
		}
		if err := accounts.BindingExternalAccount(user.UUID, sso_id); err != nil {
			c.JSON(500, gin.H{"status": "error", "message": "Binding failed"})
			return
		}
		auditlog.Log(
			c.ClientIP(),
			user.UUID,
			fmt.Sprintf("Bound external account (OAuth): user=%s, provider=%s, sso_id=%s", auditlog.FormatUser(user.Username, user.UUID), providerName, sso_id),
			"login",
		)
		c.Redirect(302, "/admin/dashboard")
		return
	}

	// 尝试获取用户
	user, err := accounts.GetUserBySSO(sso_id)
	if err != nil {
		auditlog.Log(
			c.ClientIP(),
			"",
			fmt.Sprintf("OAuth login failed: provider=%s, sso_id=%s, reason=account not bound", providerName, sso_id),
			"warn",
		)
		c.JSON(401, gin.H{
			"status":  "error",
			"message": "please log in and bind your external account first.",
		})
		return
	}

	// 创建会话
	session, err := accounts.CreateSession(user.UUID, sessionCookieMaxAge, c.Request.UserAgent(), c.ClientIP(), "oauth")
	if err != nil {
		c.JSON(500, gin.H{"status": "error", "message": err.Error()})
		return
	}

	// 设置cookie并返回
	setSessionCookie(c, session, sessionCookieMaxAge)
	ua := auditlog.Truncate(strings.TrimSpace(c.Request.UserAgent()), 160)
	msg := fmt.Sprintf("Logged in (OAuth): user=%s, provider=%s, sso_id=%s", auditlog.FormatUser(user.Username, user.UUID), providerName, sso_id)
	if ua != "" {
		msg += ", ua=" + ua
	}
	auditlog.Log(c.ClientIP(), user.UUID, msg, "login")
	c.Redirect(302, "/admin/dashboard")
}
