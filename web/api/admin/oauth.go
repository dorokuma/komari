package admin

import (
	"fmt"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/accounts"
	"github.com/komari-monitor/komari/database/auditlog"
	"github.com/komari-monitor/komari/utils"
	"github.com/komari-monitor/komari/web/api"
	"github.com/komari-monitor/komari/web/oauth"
)

// oauth.go
// 外部账号绑定/解绑：绑定走 302 重定向，保留为 REST handler（不走 RPC 桥）。
// OIDC provider 配置的 get/set 已迁移为 RPC2 方法（见 web/rpc/jsonrpc/admin.provider.go）。

const bindingCookieMaxAge = int(oauth.StateTTL / time.Second)

func BindingExternalAccount(c *gin.Context) {
	session, _ := c.Cookie("session_token")
	user, err := accounts.GetUserBySession(session)
	if err != nil {
		api.RespondError(c, 500, "No user found: "+err.Error())
		return
	}
	bindNonce, err := oauth.IssueBindNonce(user.UUID)
	if err != nil {
		api.RespondError(c, 500, "Failed to initiate binding: "+err.Error())
		return
	}
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     "binding_external_account",
		Value:    bindNonce,
		Path:     "/",
		MaxAge:   bindingCookieMaxAge,
		Secure:   utils.GetScheme(c) == "https",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	c.Redirect(302, "/api/oauth")
}

func UnbindExternalAccount(c *gin.Context) {
	session, _ := c.Cookie("session_token")
	user, err := accounts.GetUserBySession(session)
	if err != nil {
		api.RespondError(c, 500, "No user found: "+err.Error())
		return
	}
	if err := accounts.UnbindExternalAccount(user.UUID); err != nil {
		api.RespondError(c, 500, "Failed to unbind external account: "+err.Error())
		return
	}
	msg := fmt.Sprintf("Unbound external account (OAuth): user=%s", auditlog.FormatUser(user.Username, user.UUID))
	if user.SSOID != "" {
		msg += ", previous_sso_id=" + user.SSOID
	}
	auditlog.Log(c.ClientIP(), user.UUID, msg, "warn")
	api.RespondSuccess(c, nil)
}
