package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"mihomo-proxy/internal/auth"
	"mihomo-proxy/internal/freenodes"
	"mihomo-proxy/internal/panel"
)

type ctxKey string

const authPrincipalKey ctxKey = "auth_principal"

type principal struct {
	Username    string
	Role        string
	SessionHash string
	ViaToken    bool
	User        *auth.PublicUser
}

type Server struct {
	panel         *panel.Service
	auth          *auth.Manager
	dashboardHTML []byte
	faviconSVG    []byte
	logger        *slog.Logger
	mux           *http.ServeMux
}

func New(panelSvc *panel.Service, authMgr *auth.Manager, dashboardHTML, faviconSVG []byte, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	s := &Server{
		panel:         panelSvc,
		auth:          authMgr,
		dashboardHTML: dashboardHTML,
		faviconSVG:    faviconSVG,
		logger:        logger,
		mux:           http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) Handler() http.Handler {
	return s.withSecurityHeaders(s.withCORS(s.withAuth(s.mux)))
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /health", s.handleHealth)
	s.mux.HandleFunc("GET /{$}", s.handleIndex)
	s.mux.HandleFunc("GET /favicon.svg", s.handleFavicon)
	s.mux.HandleFunc("GET /favicon.ico", s.handleFavicon)

	// Auth & 2FA & Sessions
	s.mux.HandleFunc("GET /api/auth/status", s.handleAuthStatus)
	s.mux.HandleFunc("GET /api/auth/check", s.handleAuthStatus)
	s.mux.HandleFunc("POST /api/auth/setup", s.handleAuthSetup)
	s.mux.HandleFunc("POST /api/auth/login", s.handleAuthLogin)
	s.mux.HandleFunc("POST /api/auth/login/2fa", s.handleAuthLogin2FA)
	s.mux.HandleFunc("POST /api/auth/logout", s.handleAuthLogout)
	s.mux.HandleFunc("POST /api/auth/password", s.handleChangePassword)
	s.mux.HandleFunc("POST /api/auth/2fa/begin", s.handle2FABegin)
	s.mux.HandleFunc("POST /api/auth/2fa/confirm", s.handle2FAConfirm)
	s.mux.HandleFunc("POST /api/auth/2fa/disable", s.handle2FADisable)
	s.mux.HandleFunc("GET /api/auth/sessions", s.handleListSessions)
	s.mux.HandleFunc("POST /api/auth/sessions/revoke-others", s.handleRevokeOtherSessions)

	// Admin User Management
	s.mux.HandleFunc("GET /api/users", s.handleListUsers)
	s.mux.HandleFunc("POST /api/users", s.handleCreateUser)
	s.mux.HandleFunc("PUT /api/users/{username}", s.handleUpdateUser)
	s.mux.HandleFunc("DELETE /api/users/{username}", s.handleDeleteUser)

	// Gateway Status & Routing
	s.mux.HandleFunc("GET /api/status", s.handleStatus)
	s.mux.HandleFunc("GET /api/mode", s.handleStatus)
	s.mux.HandleFunc("PUT /api/mode", s.handleSetMode)
	s.mux.HandleFunc("POST /api/mihomo/restart", s.handleMihomoRestart)

	s.mux.HandleFunc("GET /api/nodes", s.handleNodes)
	s.mux.HandleFunc("POST /api/nodes/delay", s.handleNodesDelay)
	s.mux.HandleFunc("POST /api/panel/test-delay", s.handleNodesDelay)
	s.mux.HandleFunc("PUT /api/select/node", s.handleSelectNode)

	s.mux.HandleFunc("GET /api/groups", s.handleListGroups)
	s.mux.HandleFunc("POST /api/groups", s.handleApplyGroup)
	s.mux.HandleFunc("PUT /api/groups/{name}", s.handleSaveGroup)
	s.mux.HandleFunc("DELETE /api/groups/{name}", s.handleDeleteGroup)

	// Port-IP bindings
	s.mux.HandleFunc("GET /api/bindings", s.handleListBindings)
	s.mux.HandleFunc("POST /api/bindings", s.handleAddBinding)
	s.mux.HandleFunc("PUT /api/bindings/{port}", s.handleUpdateBinding)
	s.mux.HandleFunc("DELETE /api/bindings/{port}", s.handleDeleteBinding)
	s.mux.HandleFunc("POST /api/bindings/{port}/test", s.handleTestBinding)

	// Subscriptions / Proxy Pool / Free Nodes
	s.mux.HandleFunc("GET /api/panel/subscriptions", s.handleListSubscriptions)
	s.mux.HandleFunc("POST /api/panel/subscriptions", s.handleAddSubscription)
	s.mux.HandleFunc("POST /api/panel/subscriptions/refresh", s.handleRefreshSubscriptions)
	s.mux.HandleFunc("DELETE /api/panel/subscriptions/{name}", s.handleDeleteSubscription)

	s.mux.HandleFunc("GET /api/panel/proxies", s.handleListProxies)
	s.mux.HandleFunc("POST /api/panel/proxies", s.handleAddProxies)
	s.mux.HandleFunc("POST /api/panel/proxies/check", s.handleCheckProxies)
	// Use prefix handler so encoded proxy URLs containing "%2F" are preserved intact.
	s.mux.HandleFunc("DELETE /api/panel/proxies/", s.handleDeleteProxy)

	s.mux.HandleFunc("GET /api/panel/free-nodes", s.handleFreeNodesStatus)
	s.mux.HandleFunc("GET /api/panel/free-nodes/regions", s.handleFreeNodeRegions)
	s.mux.HandleFunc("POST /api/panel/free-nodes/fetch", s.handleFetchFreeNodes)
	s.mux.HandleFunc("DELETE /api/panel/free-nodes", s.handleDeleteFreeNodes)
}

func (s *Server) withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) withCORS(next http.Handler) http.Handler {
	origins := s.panel.Config().CORSAllowOrigins
	trustProxy := s.panel.Config().TrustProxy
	allowed := map[string]bool{}
	for _, o := range origins {
		// Never allow wildcard "*" to reflect arbitrary Origins with credentials.
		if o != "" && o != "*" {
			allowed[strings.TrimRight(strings.ToLower(o), "/")] = true
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		normOrigin := strings.TrimRight(strings.ToLower(origin), "/")

		if origin != "" && allowed[normOrigin] {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Admin-Token")
		}
		if r.Method == http.MethodOptions {
			if origin != "" && !allowed[normOrigin] && !isSameOrigin(origin, r, trustProxy) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}

		// CSRF origin check for browser-originated state-changing API requests.
		if strings.HasPrefix(r.URL.Path, "/api/") && isStateChangingMethod(r.Method) && origin != "" {
			if extractToken(r) == "" && !isSameOrigin(origin, r, trustProxy) && !allowed[normOrigin] {
				writeError(w, http.StatusForbidden, "跨站请求被拒绝（Origin 不匹配）")
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

func isStateChangingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func isSameOrigin(origin string, r *http.Request, trustProxy bool) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	reqHost := strings.TrimSpace(r.Host)
	if trustProxy {
		if fh := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0]); fh != "" {
			reqHost = fh
		}
	}
	return strings.EqualFold(u.Host, reqHost)
}

func isPublicAPIPath(path string) bool {
	switch path {
	case "/api/auth/status",
		"/api/auth/check",
		"/api/auth/setup",
		"/api/auth/login",
		"/api/auth/login/2fa",
		"/api/auth/logout":
		return true
	default:
		return false
	}
}

func (s *Server) authenticateRequest(r *http.Request) (*principal, bool) {
	// 1. Check cookie session first.
	if s.auth != nil {
		if c, err := r.Cookie(auth.SessionCookieName); err == nil && c.Value != "" {
			if user, hash, ok := s.auth.ValidateSession(c.Value); ok {
				return &principal{
					Username:    user.Username,
					Role:        user.Role,
					SessionHash: hash,
					User:        user,
				}, true
			}
		}
	}

	// 2. Check optional static ADMIN_TOKEN (for headless API / automation scripts).
	token := s.panel.Config().AdminToken
	if token != "" {
		provided := extractToken(r)
		if provided != "" && subtle.ConstantTimeCompare([]byte(provided), []byte(token)) == 1 {
			return &principal{
				Username: "api-token",
				Role:     auth.RoleAdmin,
				ViaToken: true,
			}, true
		}
	}

	return nil, false
}

func (s *Server) withAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") || isPublicAPIPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		p, ok := s.authenticateRequest(r)
		if !ok {
			if s.auth != nil && s.auth.NeedsSetup() {
				writeError(w, http.StatusUnauthorized, "请先初始化管理员账户")
				return
			}
			writeError(w, http.StatusUnauthorized, "未登录或会话已过期，请重新登录")
			return
		}
		ctx := context.WithValue(r.Context(), authPrincipalKey, p)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func currentPrincipal(r *http.Request) *principal {
	p, _ := r.Context().Value(authPrincipalKey).(*principal)
	return p
}

func extractToken(r *http.Request) string {
	if h := strings.TrimSpace(r.Header.Get("X-Admin-Token")); h != "" {
		return h
	}
	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authHdr) > 7 && strings.EqualFold(authHdr[:7], "bearer ") {
		return strings.TrimSpace(authHdr[7:])
	}
	return ""
}

// --- Static & Health Handlers ---

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "ok",
		"service":  "mihomo-proxy",
		"runtime":  "go",
		"mode":     s.panel.CurrentMode(),
		"web_port": s.panel.Config().WebListenPort,
	})
}

func (s *Server) handleIndex(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(s.dashboardHTML)
}

func (s *Server) handleFavicon(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = w.Write(s.faviconSVG)
}

// --- Auth & 2FA & User Management Handlers ---

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	needsSetup := s.auth != nil && s.auth.NeedsSetup()
	p, authed := s.authenticateRequest(r)
	resp := map[string]any{
		"auth_required":       true,
		"needs_setup":         needsSetup,
		"authenticated":       authed,
		"admin_token_enabled": s.panel.Config().AdminToken != "",
		"https":               s.auth != nil && s.auth.IsHTTPS(r),
	}
	if authed && p != nil {
		if p.ViaToken {
			resp["auth_method"] = "token"
			resp["user"] = map[string]any{
				"username":     p.Username,
				"role":         p.Role,
				"totp_enabled": false,
			}
		} else if p.User != nil {
			resp["auth_method"] = "session"
			resp["user"] = p.User
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	if s.auth == nil {
		writeError(w, http.StatusServiceUnavailable, "认证模块未启用")
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := s.auth.SetupFirstAdmin(body.Username, body.Password, s.auth.ClientIP(r), r.UserAgent())
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.auth.SetSessionCookie(w, r, res.SessionToken, res.ExpiresAt)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"user": res.User,
	})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if s.auth == nil {
		writeError(w, http.StatusServiceUnavailable, "认证模块未启用")
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Remember bool   `json:"remember"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := s.auth.Login(body.Username, body.Password, body.Remember, s.auth.ClientIP(r), r.UserAgent())
	if err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	if res.Requires2FA {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":              true,
			"requires_2fa":    true,
			"challenge_token": res.ChallengeToken,
		})
		return
	}
	s.auth.SetSessionCookie(w, r, res.SessionToken, res.ExpiresAt)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"requires_2fa": false,
		"user":         res.User,
	})
}

func (s *Server) handleAuthLogin2FA(w http.ResponseWriter, r *http.Request) {
	if s.auth == nil {
		writeError(w, http.StatusServiceUnavailable, "认证模块未启用")
		return
	}
	var body struct {
		ChallengeToken string `json:"challenge_token"`
		Code           string `json:"code"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := s.auth.VerifyLogin2FA(body.ChallengeToken, body.Code, s.auth.ClientIP(r), r.UserAgent())
	if err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	s.auth.SetSessionCookie(w, r, res.SessionToken, res.ExpiresAt)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"user": res.User,
	})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if s.auth != nil {
		if c, err := r.Cookie(auth.SessionCookieName); err == nil && c.Value != "" {
			s.auth.Logout(c.Value)
		}
		s.auth.ClearSessionCookie(w, r)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	p := currentPrincipal(r)
	if p == nil || p.ViaToken {
		writeError(w, http.StatusBadRequest, "请使用账号登录后再修改密码")
		return
	}
	var body struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.auth.ChangePassword(p.Username, body.CurrentPassword, body.NewPassword, p.SessionHash); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "密码已更新"})
}

func (s *Server) handle2FABegin(w http.ResponseWriter, r *http.Request) {
	p := currentPrincipal(r)
	if p == nil || p.ViaToken {
		writeError(w, http.StatusBadRequest, "请使用账号登录后再配置 2FA")
		return
	}
	payload, err := s.auth.Begin2FASetup(p.Username)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) handle2FAConfirm(w http.ResponseWriter, r *http.Request) {
	p := currentPrincipal(r)
	if p == nil || p.ViaToken {
		writeError(w, http.StatusBadRequest, "请使用账号登录后再配置 2FA")
		return
	}
	var body struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	user, err := s.auth.Confirm2FASetup(p.Username, body.Code)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "user": user})
}

func (s *Server) handle2FADisable(w http.ResponseWriter, r *http.Request) {
	p := currentPrincipal(r)
	if p == nil || p.ViaToken {
		writeError(w, http.StatusBadRequest, "请使用账号登录后再操作 2FA")
		return
	}
	var body struct {
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	user, err := s.auth.Disable2FA(p.Username, body.Password)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "user": user})
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	p := currentPrincipal(r)
	if p == nil || p.ViaToken {
		writeJSON(w, http.StatusOK, map[string]any{"sessions": []any{}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sessions": s.auth.ListUserSessions(p.Username, p.SessionHash),
	})
}

func (s *Server) handleRevokeOtherSessions(w http.ResponseWriter, r *http.Request) {
	p := currentPrincipal(r)
	if p == nil || p.ViaToken {
		writeError(w, http.StatusBadRequest, "当前为 Token 访问模式")
		return
	}
	n, err := s.auth.RevokeOtherSessions(p.Username, p.SessionHash)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "revoked": n})
}

func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) (*principal, bool) {
	p := currentPrincipal(r)
	if p == nil || p.Role != auth.RoleAdmin {
		writeError(w, http.StatusForbidden, "需要管理员权限")
		return nil, false
	}
	return p, true
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": s.auth.ListUsers()})
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	user, err := s.auth.CreateUser(body.Username, body.Password, body.Role)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "user": user})
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	target := r.PathValue("username")
	var body auth.UpdateUserInput
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	user, err := s.auth.UpdateUser(p.Username, target, body)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "user": user})
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	target := r.PathValue("username")
	if err := s.auth.DeleteUser(p.Username, target); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- Gateway & Panel Handlers ---

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.panel.GatewayStatus(r.Context()))
}

func (s *Server) handleMihomoRestart(w http.ResponseWriter, _ *http.Request) {
	sup := s.panel.Supervisor()
	if sup == nil {
		writeError(w, http.StatusBadRequest, "未启用 Mihomo 进程守护")
		return
	}
	if err := sup.Restart(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "已触发 Mihomo 进程重启"})
}

func (s *Server) handleSetMode(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Mode  string `json:"mode"`
		Group string `json:"group"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := s.panel.SetMode(r.Context(), body.Mode, body.Group)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleNodes(w http.ResponseWriter, r *http.Request) {
	nodes := s.panel.ListNodes(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"nodes": nodes, "total": len(nodes)})
}

func (s *Server) handleNodesDelay(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Nodes []string `json:"nodes"`
	}
	_ = decodeJSONOptional(r, &body)
	writeJSON(w, http.StatusOK, s.panel.TestNodesDelay(r.Context(), body.Nodes))
}

func (s *Server) handleSelectNode(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Node string `json:"node"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := s.panel.SetSelectedNode(r.Context(), body.Node)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListGroups(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"groups": s.panel.ListGroups()})
}

func (s *Server) handleApplyGroup(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Group string `json:"group"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := s.panel.ApplyGroup(r.Context(), body.Group)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSaveGroup(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var body struct {
		Nodes []string `json:"nodes"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := s.panel.SaveGroup(name, body.Nodes)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDeleteGroup(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	res, err := s.panel.DeleteGroup(r.Context(), name)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListBindings(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.panel.ListBindings())
}

func (s *Server) handleAddBinding(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Port    int    `json:"port"`
		Node    string `json:"node"`
		Remark  string `json:"remark"`
		Enabled *bool  `json:"enabled"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	res, err := s.panel.SaveBinding(r.Context(), body.Port, body.Node, body.Remark, enabled)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleUpdateBinding(w http.ResponseWriter, r *http.Request) {
	port, err := strconv.Atoi(strings.TrimSpace(r.PathValue("port")))
	if err != nil || port <= 0 {
		writeError(w, http.StatusBadRequest, "无效端口号")
		return
	}
	var body struct {
		Node    string `json:"node"`
		Remark  string `json:"remark"`
		Enabled *bool  `json:"enabled"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	res, err := s.panel.SaveBinding(r.Context(), port, body.Node, body.Remark, enabled)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDeleteBinding(w http.ResponseWriter, r *http.Request) {
	port, err := strconv.Atoi(strings.TrimSpace(r.PathValue("port")))
	if err != nil || port <= 0 {
		writeError(w, http.StatusBadRequest, "无效端口号")
		return
	}
	res, err := s.panel.DeleteBinding(r.Context(), port)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleTestBinding(w http.ResponseWriter, r *http.Request) {
	port, err := strconv.Atoi(strings.TrimSpace(r.PathValue("port")))
	if err != nil || port <= 0 {
		writeError(w, http.StatusBadRequest, "无效端口号")
		return
	}
	res := s.panel.TestBindingEgress(r.Context(), port)
	status := http.StatusOK
	if !res.OK {
		status = http.StatusBadGateway
	}
	writeJSON(w, status, res)
}

func (s *Server) handleListSubscriptions(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.panel.ListSubscriptions(r.Context()))
}

func (s *Server) handleAddSubscription(w http.ResponseWriter, r *http.Request) {
	var body struct {
		URL  string `json:"url"`
		Name string `json:"name"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := s.panel.AddSubscription(r.Context(), body.URL, body.Name)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleRefreshSubscriptions(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.panel.RefreshSubscriptions(r.Context(), nil))
}

func (s *Server) handleDeleteSubscription(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	res, err := s.panel.DeleteSubscription(r.Context(), name)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListProxies(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.panel.ListProxies())
}

func (s *Server) handleAddProxies(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Text string `json:"text"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := s.panel.AddProxies(r.Context(), body.Text)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDeleteProxy(w http.ResponseWriter, r *http.Request) {
	escaped := strings.TrimPrefix(r.URL.EscapedPath(), "/api/panel/proxies/")
	addr, err := url.PathUnescape(escaped)
	if err != nil || strings.TrimSpace(addr) == "" {
		writeError(w, http.StatusBadRequest, "无效的代理地址")
		return
	}
	res, err := s.panel.RemoveProxy(r.Context(), addr)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleCheckProxies(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Addrs []string `json:"addrs"`
	}
	_ = decodeJSONOptional(r, &body)
	writeJSON(w, http.StatusOK, s.panel.CheckProxies(r.Context(), body.Addrs))
}

func (s *Server) handleFreeNodesStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.panel.GetFreeNodesStatus())
}

func (s *Server) handleFreeNodeRegions(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, freenodes.GetRegionOptions())
}

func (s *Server) handleFetchFreeNodes(w http.ResponseWriter, r *http.Request) {
	var body struct {
		MaxNodes   int    `json:"max_nodes"`
		RegionMode string `json:"region_mode"`
		Region     string `json:"region"`
	}
	_ = decodeJSONOptional(r, &body)
	res, err := s.panel.FetchFreeNodes(r.Context(), body.MaxNodes, body.RegionMode, body.Region)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDeleteFreeNodes(w http.ResponseWriter, r *http.Request) {
	res, err := s.panel.DeleteFreeNodes(r.Context())
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func decodeJSON(r *http.Request, dst any) error {
	if r.Body == nil {
		return fmt.Errorf("请求体不能为空")
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(dst); err != nil {
		return fmt.Errorf("无效 JSON 请求体: %w", err)
	}
	return nil
}

func decodeJSONOptional(r *http.Request, dst any) error {
	if r.Body == nil {
		return nil
	}
	err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(dst)
	if err == io.EOF {
		return nil
	}
	return err
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]any{
		"ok":    false,
		"error": map[string]string{"message": message},
	})
}
