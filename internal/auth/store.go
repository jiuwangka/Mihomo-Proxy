package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	SessionCookieName = "mihomo_session"
	RoleAdmin         = "admin"
	RoleOperator      = "operator"
)

var usernameRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{3,32}$`)

type UserRecord struct {
	Username           string   `json:"username"`
	PasswordHash       string   `json:"password_hash"`
	Role               string   `json:"role"`
	Enabled            bool     `json:"enabled"`
	TOTPEnabled        bool     `json:"totp_enabled"`
	TOTPSecret         string   `json:"totp_secret,omitempty"`
	RecoveryCodeHashes []string `json:"recovery_code_hashes,omitempty"`
	CreatedAt          string   `json:"created_at"`
	LastLoginAt        string   `json:"last_login_at,omitempty"`
	LastLoginIP        string   `json:"last_login_ip,omitempty"`
}

// PublicUser is the sanitized user view safe for JSON responses.
type PublicUser struct {
	Username               string `json:"username"`
	Role                   string `json:"role"`
	Enabled                bool   `json:"enabled"`
	TOTPEnabled            bool   `json:"totp_enabled"`
	RecoveryCodesRemaining int    `json:"recovery_codes_remaining"`
	CreatedAt              string `json:"created_at"`
	LastLoginAt            string `json:"last_login_at,omitempty"`
	LastLoginIP            string `json:"last_login_ip,omitempty"`
}

func (u UserRecord) Public() PublicUser {
	return PublicUser{
		Username:               u.Username,
		Role:                   u.Role,
		Enabled:                u.Enabled,
		TOTPEnabled:            u.TOTPEnabled,
		RecoveryCodesRemaining: len(u.RecoveryCodeHashes),
		CreatedAt:              u.CreatedAt,
		LastLoginAt:            u.LastLoginAt,
		LastLoginIP:            u.LastLoginIP,
	}
}

type SessionRecord struct {
	TokenHash  string `json:"token_hash"`
	Username   string `json:"username"`
	Role       string `json:"role"`
	CreatedAt  string `json:"created_at"`
	ExpiresAt  string `json:"expires_at"`
	LastSeenAt string `json:"last_seen_at"`
	IP         string `json:"ip"`
	UserAgent  string `json:"user_agent"`
}

type PublicSession struct {
	ID         string `json:"id"`
	Username   string `json:"username"`
	CreatedAt  string `json:"created_at"`
	ExpiresAt  string `json:"expires_at"`
	LastSeenAt string `json:"last_seen_at"`
	IP         string `json:"ip"`
	UserAgent  string `json:"user_agent"`
	Current    bool   `json:"current"`
}

type authDiskData struct {
	Version  int                      `json:"version"`
	Users    map[string]UserRecord    `json:"users"`
	Sessions map[string]SessionRecord `json:"sessions"`
}

type pendingChallenge struct {
	Username   string
	RememberMe bool
	Attempts   int
	ExpiresAt  time.Time
}

type pendingTOTPSetup struct {
	Secret        string
	RecoveryPlain []string
	ExpiresAt     time.Time
}

type failAttemptBucket struct {
	Count        int
	WindowStart  time.Time
	BlockedUntil time.Time
}

type TOTPSetupPayload struct {
	Secret        string   `json:"secret"`
	OTPAuthURI    string   `json:"otpauth_uri"`
	QRDataURL     string   `json:"qr_data_url"`
	RecoveryCodes []string `json:"recovery_codes"`
}

type LoginResult struct {
	Requires2FA    bool        `json:"requires_2fa"`
	ChallengeToken string      `json:"challenge_token,omitempty"`
	SessionToken   string      `json:"-"`
	ExpiresAt      time.Time   `json:"-"`
	User           *PublicUser `json:"user,omitempty"`
}

// Manager handles user accounts, cookie sessions, optional TOTP 2FA, and login rate limiting.
type Manager struct {
	filePath   string
	totpIssuer string
	sessionTTL time.Duration
	trustProxy bool

	mu           sync.Mutex
	users        map[string]UserRecord
	sessions     map[string]SessionRecord
	challenges   map[string]pendingChallenge
	totpSetups   map[string]pendingTOTPSetup
	attempts     map[string]failAttemptBucket
	lastTOTPStep map[string]int64
}

func NewManager(filePath, totpIssuer string, sessionTTL time.Duration, trustProxy bool) (*Manager, error) {
	if sessionTTL <= 0 {
		sessionTTL = 7 * 24 * time.Hour
	}
	if strings.TrimSpace(totpIssuer) == "" {
		totpIssuer = "mihomo-proxy"
	}
	m := &Manager{
		filePath:     filePath,
		totpIssuer:   totpIssuer,
		sessionTTL:   sessionTTL,
		trustProxy:   trustProxy,
		users:        map[string]UserRecord{},
		sessions:     map[string]SessionRecord{},
		challenges:   map[string]pendingChallenge{},
		totpSetups:   map[string]pendingTOTPSetup{},
		attempts:     map[string]failAttemptBucket{},
		lastTOTPStep: map[string]int64{},
	}
	if err := m.loadLocked(); err != nil {
		return nil, err
	}
	return m, nil
}

// SeedAdminIfEmpty creates an initial admin user from env vars when no users exist yet.
func (m *Manager) SeedAdminIfEmpty(username, password string) error {
	username = strings.TrimSpace(username)
	if username == "" || password == "" {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.users) > 0 {
		return nil
	}
	if !usernameRe.MatchString(username) {
		return fmt.Errorf("无效初始管理员用户名 %q（需 3-32 位字母/数字/._-）", username)
	}
	hash, err := HashPassword(password)
	if err != nil {
		return err
	}
	m.users[username] = UserRecord{
		Username:     username,
		PasswordHash: hash,
		Role:         RoleAdmin,
		Enabled:      true,
		CreatedAt:    time.Now().UTC().Format(time.RFC3339),
	}
	return m.saveLocked()
}

func (m *Manager) NeedsSetup() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.users) == 0
}

// SetupFirstAdmin initializes the first admin user and returns a ready session.
func (m *Manager) SetupFirstAdmin(username, password, ip, ua string) (*LoginResult, error) {
	username = strings.TrimSpace(username)
	if !usernameRe.MatchString(username) {
		return nil, errors.New("用户名需为 3-32 位字母、数字、点、下划线或短横线")
	}
	hash, err := HashPassword(password)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.users) > 0 {
		return nil, errors.New("管理员账户已初始化，请直接登录")
	}
	now := time.Now().UTC()
	rec := UserRecord{
		Username:     username,
		PasswordHash: hash,
		Role:         RoleAdmin,
		Enabled:      true,
		CreatedAt:    now.Format(time.RFC3339),
		LastLoginAt:  now.Format(time.RFC3339),
		LastLoginIP:  ip,
	}
	m.users[username] = rec
	token, exp, err := m.createSessionLocked(rec, true, ip, ua)
	if err != nil {
		return nil, err
	}
	if err := m.saveLocked(); err != nil {
		return nil, err
	}
	pub := rec.Public()
	return &LoginResult{
		Requires2FA:  false,
		SessionToken: token,
		ExpiresAt:    exp,
		User:         &pub,
	}, nil
}

// Login validates credentials. When 2FA is enabled, returns Requires2FA=true with a short-lived challenge token.
func (m *Manager) Login(username, password string, remember bool, ip, ua string) (*LoginResult, error) {
	username = strings.TrimSpace(username)
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.users) == 0 {
		return nil, errors.New("尚未初始化管理员账户")
	}
	ipKey := "ip:" + ip
	userKey := "user:" + strings.ToLower(username)
	if err := m.checkRateLimitLocked(ipKey); err != nil {
		return nil, err
	}
	if username != "" {
		if err := m.checkRateLimitLocked(userKey); err != nil {
			return nil, err
		}
	}

	rec, ok := m.users[username]
	if !ok || !VerifyPassword(password, rec.PasswordHash) {
		m.recordFailureLocked(ipKey)
		if username != "" {
			m.recordFailureLocked(userKey)
		}
		return nil, errors.New("用户名或密码错误")
	}
	if !rec.Enabled {
		return nil, errors.New("该账户已被禁用，请联系管理员")
	}

	if rec.TOTPEnabled && rec.TOTPSecret != "" {
		m.pruneEphemeralLocked()
		chal, err := randomToken(24)
		if err != nil {
			return nil, err
		}
		m.challenges[chal] = pendingChallenge{
			Username:   rec.Username,
			RememberMe: remember,
			ExpiresAt:  time.Now().Add(5 * time.Minute),
		}
		return &LoginResult{
			Requires2FA:    true,
			ChallengeToken: chal,
		}, nil
	}

	m.clearFailureLocked(ipKey)
	m.clearFailureLocked(userKey)
	rec.LastLoginAt = time.Now().UTC().Format(time.RFC3339)
	rec.LastLoginIP = ip
	m.users[rec.Username] = rec

	token, exp, err := m.createSessionLocked(rec, remember, ip, ua)
	if err != nil {
		return nil, err
	}
	if err := m.saveLocked(); err != nil {
		return nil, err
	}
	pub := rec.Public()
	return &LoginResult{
		Requires2FA:  false,
		SessionToken: token,
		ExpiresAt:    exp,
		User:         &pub,
	}, nil
}

// VerifyLogin2FA completes a pending 2FA challenge using either a 6-digit TOTP code or a single-use recovery code.
func (m *Manager) VerifyLogin2FA(challengeToken, code, ip, ua string) (*LoginResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	ipKey := "ip:" + ip
	if err := m.checkRateLimitLocked(ipKey); err != nil {
		return nil, err
	}
	m.pruneEphemeralLocked()

	chalKey := strings.TrimSpace(challengeToken)
	chal, ok := m.challenges[chalKey]
	if !ok || time.Now().After(chal.ExpiresAt) {
		delete(m.challenges, chalKey)
		return nil, errors.New("二次验证会话已过期，请重新登录")
	}
	userKey := "user:" + strings.ToLower(chal.Username)
	if err := m.checkRateLimitLocked(userKey); err != nil {
		return nil, err
	}
	rec, ok := m.users[chal.Username]
	if !ok || !rec.Enabled {
		delete(m.challenges, chalKey)
		return nil, errors.New("账户不可用")
	}

	valid := false
	if step, ok := ValidateTOTPWithStep(rec.TOTPSecret, code, time.Now()); ok {
		if prevStep, used := m.lastTOTPStep[rec.Username]; !used || step > prevStep {
			m.lastTOTPStep[rec.Username] = step
			valid = true
		} else {
			return nil, errors.New("该动态验证码已使用，请等待下一组 6 位验证码")
		}
	}
	if !valid {
		// Fall back to single-use recovery code.
		norm := normalizeRecoveryCode(code)
		if len(norm) >= 8 {
			codeHash := sha256Hex(norm)
			for i, h := range rec.RecoveryCodeHashes {
				if h == codeHash {
					rec.RecoveryCodeHashes = append(rec.RecoveryCodeHashes[:i], rec.RecoveryCodeHashes[i+1:]...)
					valid = true
					break
				}
			}
		}
	}
	if !valid {
		chal.Attempts++
		m.recordFailureLocked(ipKey)
		m.recordFailureLocked(userKey)
		if chal.Attempts >= 5 {
			delete(m.challenges, chalKey)
			return nil, errors.New("二次验证失败次数过多，会话已失效，请重新输入账号密码")
		}
		m.challenges[chalKey] = chal
		return nil, errors.New("验证码无效，请检查认证器时间或使用恢复码")
	}

	delete(m.challenges, chalKey)
	m.clearFailureLocked(ipKey)
	m.clearFailureLocked(userKey)
	rec.LastLoginAt = time.Now().UTC().Format(time.RFC3339)
	rec.LastLoginIP = ip
	m.users[rec.Username] = rec

	token, exp, err := m.createSessionLocked(rec, chal.RememberMe, ip, ua)
	if err != nil {
		return nil, err
	}
	if err := m.saveLocked(); err != nil {
		return nil, err
	}
	pub := rec.Public()
	return &LoginResult{
		Requires2FA:  false,
		SessionToken: token,
		ExpiresAt:    exp,
		User:         &pub,
	}, nil
}

// ValidateSession verifies a raw cookie token and returns the active user and session hash.
func (m *Manager) ValidateSession(rawToken string) (*PublicUser, string, bool) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return nil, "", false
	}
	hash := sha256Hex(rawToken)

	m.mu.Lock()
	defer m.mu.Unlock()

	sess, ok := m.sessions[hash]
	if !ok {
		return nil, "", false
	}
	exp, err := time.Parse(time.RFC3339, sess.ExpiresAt)
	if err != nil || time.Now().After(exp) {
		delete(m.sessions, hash)
		_ = m.saveLocked()
		return nil, "", false
	}
	user, ok := m.users[sess.Username]
	if !ok || !user.Enabled {
		delete(m.sessions, hash)
		_ = m.saveLocked()
		return nil, "", false
	}
	pub := user.Public()
	return &pub, hash, true
}

func (m *Manager) Logout(rawToken string) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return
	}
	hash := sha256Hex(rawToken)
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sessions[hash]; ok {
		delete(m.sessions, hash)
		_ = m.saveLocked()
	}
}

func (m *Manager) ListUserSessions(username, currentHash string) []PublicSession {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneExpiredSessionsLocked()

	var out []PublicSession
	for hash, sess := range m.sessions {
		if sess.Username != username {
			continue
		}
		shortID := hash
		if len(shortID) > 12 {
			shortID = shortID[:12]
		}
		out = append(out, PublicSession{
			ID:         shortID,
			Username:   sess.Username,
			CreatedAt:  sess.CreatedAt,
			ExpiresAt:  sess.ExpiresAt,
			LastSeenAt: sess.LastSeenAt,
			IP:         sess.IP,
			UserAgent:  sess.UserAgent,
			Current:    hash == currentHash,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Current != out[j].Current {
			return out[i].Current
		}
		return out[i].CreatedAt > out[j].CreatedAt
	})
	return out
}

func (m *Manager) RevokeOtherSessions(username, keepHash string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	removed := 0
	for hash, sess := range m.sessions {
		if sess.Username == username && hash != keepHash {
			delete(m.sessions, hash)
			removed++
		}
	}
	if removed > 0 {
		if err := m.saveLocked(); err != nil {
			return 0, err
		}
	}
	return removed, nil
}

func (m *Manager) ChangePassword(username, currentPass, newPass, keepSessionHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	rec, ok := m.users[username]
	if !ok {
		return errors.New("用户不存在")
	}
	if !VerifyPassword(currentPass, rec.PasswordHash) {
		return errors.New("当前密码不正确")
	}
	newHash, err := HashPassword(newPass)
	if err != nil {
		return err
	}
	rec.PasswordHash = newHash
	m.users[username] = rec
	for hash, sess := range m.sessions {
		if sess.Username == username && hash != keepSessionHash {
			delete(m.sessions, hash)
		}
	}
	return m.saveLocked()
}

// Begin2FASetup generates a temporary TOTP secret, QR code data URL, and backup codes for the user.
func (m *Manager) Begin2FASetup(username string) (*TOTPSetupPayload, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	rec, ok := m.users[username]
	if !ok {
		return nil, errors.New("用户不存在")
	}
	secret, err := GenerateTOTPSecret()
	if err != nil {
		return nil, err
	}
	codes, err := GenerateRecoveryCodes(8)
	if err != nil {
		return nil, err
	}
	uri := BuildOTPAuthURI(m.totpIssuer, rec.Username, secret)
	qrData, err := RenderQRCodeDataURL(uri)
	if err != nil {
		return nil, err
	}

	m.totpSetups[username] = pendingTOTPSetup{
		Secret:        secret,
		RecoveryPlain: codes,
		ExpiresAt:     time.Now().Add(10 * time.Minute),
	}
	return &TOTPSetupPayload{
		Secret:        secret,
		OTPAuthURI:    uri,
		QRDataURL:     qrData,
		RecoveryCodes: codes,
	}, nil
}

// Confirm2FASetup verifies the 6-digit code from the authenticator app and enables 2FA.
func (m *Manager) Confirm2FASetup(username, code string) (*PublicUser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	rec, ok := m.users[username]
	if !ok {
		return nil, errors.New("用户不存在")
	}
	pending, ok := m.totpSetups[username]
	if !ok || time.Now().After(pending.ExpiresAt) {
		delete(m.totpSetups, username)
		return nil, errors.New("2FA 绑定会话已过期，请重新生成二维码")
	}
	if !ValidateTOTP(pending.Secret, code, time.Now()) {
		return nil, errors.New("6 位动态验证码不正确，请确认手机时间已自动同步")
	}

	hashedCodes := make([]string, 0, len(pending.RecoveryPlain))
	for _, c := range pending.RecoveryPlain {
		hashedCodes = append(hashedCodes, sha256Hex(normalizeRecoveryCode(c)))
	}
	rec.TOTPEnabled = true
	rec.TOTPSecret = pending.Secret
	rec.RecoveryCodeHashes = hashedCodes
	m.users[username] = rec
	delete(m.totpSetups, username)

	if err := m.saveLocked(); err != nil {
		return nil, err
	}
	pub := rec.Public()
	return &pub, nil
}

// Disable2FA disables 2FA for the current user after verifying password.
func (m *Manager) Disable2FA(username, password string) (*PublicUser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	rec, ok := m.users[username]
	if !ok {
		return nil, errors.New("用户不存在")
	}
	if !VerifyPassword(password, rec.PasswordHash) {
		return nil, errors.New("密码不正确，无法关闭 2FA")
	}
	rec.TOTPEnabled = false
	rec.TOTPSecret = ""
	rec.RecoveryCodeHashes = nil
	m.users[username] = rec
	delete(m.totpSetups, username)
	if err := m.saveLocked(); err != nil {
		return nil, err
	}
	pub := rec.Public()
	return &pub, nil
}

// Admin User Management

func (m *Manager) ListUsers() []PublicUser {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]PublicUser, 0, len(m.users))
	for _, u := range m.users {
		out = append(out, u.Public())
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Role != out[j].Role {
			return out[i].Role == RoleAdmin
		}
		return out[i].Username < out[j].Username
	})
	return out
}

func (m *Manager) CreateUser(username, password, role string) (*PublicUser, error) {
	username = strings.TrimSpace(username)
	if !usernameRe.MatchString(username) {
		return nil, errors.New("用户名需为 3-32 位字母、数字、点、下划线或短横线")
	}
	role = normalizeRole(role)
	hash, err := HashPassword(password)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.users[username]; exists {
		return nil, fmt.Errorf("用户 %q 已存在", username)
	}
	rec := UserRecord{
		Username:     username,
		PasswordHash: hash,
		Role:         role,
		Enabled:      true,
		CreatedAt:    time.Now().UTC().Format(time.RFC3339),
	}
	m.users[username] = rec
	if err := m.saveLocked(); err != nil {
		return nil, err
	}
	pub := rec.Public()
	return &pub, nil
}

type UpdateUserInput struct {
	Role        *string `json:"role"`
	Enabled     *bool   `json:"enabled"`
	NewPassword *string `json:"password"`
	Reset2FA    bool    `json:"reset_2fa"`
}

func (m *Manager) UpdateUser(actor, target string, in UpdateUserInput) (*PublicUser, error) {
	target = strings.TrimSpace(target)
	m.mu.Lock()
	defer m.mu.Unlock()

	rec, ok := m.users[target]
	if !ok {
		return nil, fmt.Errorf("用户 %q 不存在", target)
	}
	nextRole := rec.Role
	if in.Role != nil {
		nextRole = normalizeRole(*in.Role)
	}
	nextEnabled := rec.Enabled
	if in.Enabled != nil {
		nextEnabled = *in.Enabled
	}
	if target == actor && (!nextEnabled || nextRole != RoleAdmin) {
		return nil, errors.New("不能禁用当前登录账户或取消自己的管理员权限")
	}
	if rec.Role == RoleAdmin && rec.Enabled && (nextRole != RoleAdmin || !nextEnabled) {
		if m.countEnabledAdminsLocked() <= 1 {
			return nil, errors.New("系统至少需要保留一名启用中的管理员")
		}
	}

	rec.Role = nextRole
	rec.Enabled = nextEnabled
	if in.NewPassword != nil && strings.TrimSpace(*in.NewPassword) != "" {
		h, err := HashPassword(*in.NewPassword)
		if err != nil {
			return nil, err
		}
		rec.PasswordHash = h
		m.revokeAllUserSessionsLocked(target)
	}
	if in.Reset2FA {
		rec.TOTPEnabled = false
		rec.TOTPSecret = ""
		rec.RecoveryCodeHashes = nil
		delete(m.totpSetups, target)
	}
	if !rec.Enabled {
		m.revokeAllUserSessionsLocked(target)
	}

	m.users[target] = rec
	if err := m.saveLocked(); err != nil {
		return nil, err
	}
	pub := rec.Public()
	return &pub, nil
}

func (m *Manager) DeleteUser(actor, target string) error {
	target = strings.TrimSpace(target)
	m.mu.Lock()
	defer m.mu.Unlock()

	rec, ok := m.users[target]
	if !ok {
		return fmt.Errorf("用户 %q 不存在", target)
	}
	if target == actor {
		return errors.New("不能删除当前登录的管理员账户")
	}
	if rec.Role == RoleAdmin && rec.Enabled && m.countEnabledAdminsLocked() <= 1 {
		return errors.New("不能删除系统最后一名管理员")
	}
	delete(m.users, target)
	delete(m.totpSetups, target)
	m.revokeAllUserSessionsLocked(target)
	return m.saveLocked()
}

// ClientIP extracts the real client IP safely behind Nginx.
// Prioritizes X-Real-IP (overwritten by Nginx with $remote_addr), then the rightmost X-Forwarded-For
// hop added by the trusted reverse proxy — never the attacker-spoofable leftmost X-Forwarded-For entry.
func (m *Manager) ClientIP(r *http.Request) string {
	if m.trustProxy {
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if ip := net.ParseIP(xri); ip != nil {
				return ip.String()
			}
		}
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			parts := strings.Split(xff, ",")
			for i := len(parts) - 1; i >= 0; i-- {
				cand := strings.TrimSpace(parts[i])
				if ip := net.ParseIP(cand); ip != nil {
					return ip.String()
				}
			}
		}
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

// IsHTTPS detects whether the request arrived over TLS directly or behind an Nginx HTTPS reverse proxy.
func (m *Manager) IsHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if m.trustProxy {
		proto := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]))
		if proto == "https" {
			return true
		}
	}
	return false
}

func (m *Manager) SetSessionCookie(w http.ResponseWriter, r *http.Request, token string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    token,
		Path:     "/",
		Expires:  expires,
		HttpOnly: true,
		Secure:   m.IsHTTPS(r),
		SameSite: http.SameSiteStrictMode,
	})
}

func (m *Manager) ClearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
		HttpOnly: true,
		Secure:   m.IsHTTPS(r),
		SameSite: http.SameSiteStrictMode,
	})
}

// Internal helpers

func (m *Manager) createSessionLocked(u UserRecord, remember bool, ip, ua string) (string, time.Time, error) {
	m.pruneExpiredSessionsLocked()
	raw, err := randomToken(32)
	if err != nil {
		return "", time.Time{}, err
	}
	ttl := m.sessionTTL
	if !remember && ttl > 24*time.Hour {
		ttl = 24 * time.Hour
	}
	now := time.Now().UTC()
	exp := now.Add(ttl)
	if len(ua) > 160 {
		ua = ua[:160]
	}
	hash := sha256Hex(raw)
	m.sessions[hash] = SessionRecord{
		TokenHash:  hash,
		Username:   u.Username,
		Role:       u.Role,
		CreatedAt:  now.Format(time.RFC3339),
		ExpiresAt:  exp.Format(time.RFC3339),
		LastSeenAt: now.Format(time.RFC3339),
		IP:         ip,
		UserAgent:  ua,
	}
	return raw, exp, nil
}

func (m *Manager) revokeAllUserSessionsLocked(username string) {
	for hash, sess := range m.sessions {
		if sess.Username == username {
			delete(m.sessions, hash)
		}
	}
}

func (m *Manager) countEnabledAdminsLocked() int {
	n := 0
	for _, u := range m.users {
		if u.Role == RoleAdmin && u.Enabled {
			n++
		}
	}
	return n
}

func (m *Manager) pruneExpiredSessionsLocked() {
	now := time.Now()
	for hash, sess := range m.sessions {
		exp, err := time.Parse(time.RFC3339, sess.ExpiresAt)
		if err != nil || now.After(exp) {
			delete(m.sessions, hash)
		}
	}
}

func (m *Manager) pruneEphemeralLocked() {
	now := time.Now()
	for k, v := range m.challenges {
		if now.After(v.ExpiresAt) {
			delete(m.challenges, k)
		}
	}
	for k, v := range m.totpSetups {
		if now.After(v.ExpiresAt) {
			delete(m.totpSetups, k)
		}
	}
}

func (m *Manager) checkRateLimitLocked(ip string) error {
	now := time.Now()
	b, ok := m.attempts[ip]
	if !ok {
		return nil
	}
	if !b.BlockedUntil.IsZero() && now.Before(b.BlockedUntil) {
		wait := int(time.Until(b.BlockedUntil).Seconds()) + 1
		return fmt.Errorf("登录失败次数过多，请 %d 秒后重试", wait)
	}
	if now.Sub(b.WindowStart) > 5*time.Minute {
		delete(m.attempts, ip)
	}
	return nil
}

func (m *Manager) recordFailureLocked(ip string) {
	now := time.Now()
	b := m.attempts[ip]
	if b.WindowStart.IsZero() || now.Sub(b.WindowStart) > 5*time.Minute {
		b = failAttemptBucket{Count: 1, WindowStart: now}
	} else {
		b.Count++
	}
	if b.Count >= 8 {
		b.BlockedUntil = now.Add(5 * time.Minute)
	}
	m.attempts[ip] = b
}

func (m *Manager) clearFailureLocked(ip string) {
	delete(m.attempts, ip)
}

func (m *Manager) loadLocked() error {
	data, err := os.ReadFile(m.filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var disk authDiskData
	if err := json.Unmarshal(data, &disk); err != nil {
		return fmt.Errorf("解析认证存储文件失败: %w", err)
	}
	if disk.Users != nil {
		m.users = disk.Users
	}
	if disk.Sessions != nil {
		m.sessions = disk.Sessions
	}
	m.pruneExpiredSessionsLocked()
	return nil
}

func (m *Manager) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(m.filePath), 0o755); err != nil {
		return err
	}
	disk := authDiskData{
		Version:  1,
		Users:    m.users,
		Sessions: m.sessions,
	}
	raw, err := json.MarshalIndent(disk, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := fmt.Sprintf("%s.tmp.%d", m.filePath, time.Now().UnixNano())
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, m.filePath); err != nil {
		_ = os.Remove(tmp)
		return os.WriteFile(m.filePath, raw, 0o600)
	}
	return nil
}

func normalizeRole(role string) string {
	if strings.EqualFold(strings.TrimSpace(role), RoleAdmin) {
		return RoleAdmin
	}
	return RoleOperator
}
