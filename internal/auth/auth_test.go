package auth

import (
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPasswordAndTOTPAndUserLifecycle(t *testing.T) {
	tmp := t.TempDir()
	mgr, err := NewManager(filepath.Join(tmp, "auth.json"), "mihomo-proxy", 24*time.Hour, true)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if !mgr.NeedsSetup() {
		t.Fatalf("expected NeedsSetup=true on fresh store")
	}

	// 1. Setup first admin
	res, err := mgr.SetupFirstAdmin("admin", "StrongPass123", "1.2.3.4", "Mozilla/5.0")
	if err != nil {
		t.Fatalf("SetupFirstAdmin failed: %v", err)
	}
	if res.SessionToken == "" || res.User == nil || res.User.Role != RoleAdmin {
		t.Fatalf("unexpected setup result: %+v", res)
	}
	if mgr.NeedsSetup() {
		t.Fatalf("expected NeedsSetup=false after setup")
	}

	// 2. Validate session
	user, hash, ok := mgr.ValidateSession(res.SessionToken)
	if !ok || user.Username != "admin" || hash == "" {
		t.Fatalf("session validation failed")
	}

	// 3. Begin & confirm 2FA
	setup2FA, err := mgr.Begin2FASetup("admin")
	if err != nil {
		t.Fatalf("Begin2FASetup failed: %v", err)
	}
	if setup2FA.Secret == "" || !strings.HasPrefix(setup2FA.QRDataURL, "data:image/png;base64,") || len(setup2FA.RecoveryCodes) != 8 {
		t.Fatalf("unexpected 2FA setup payload: %+v", setup2FA)
	}
	code, err := GenerateTOTPAt(setup2FA.Secret, time.Now())
	if err != nil {
		t.Fatalf("GenerateTOTPAt failed: %v", err)
	}
	pub, err := mgr.Confirm2FASetup("admin", code)
	if err != nil || !pub.TOTPEnabled {
		t.Fatalf("Confirm2FASetup failed: pub=%+v err=%v", pub, err)
	}

	// 4. Login requires 2FA, then succeeds with TOTP and also with recovery code
	loginRes, err := mgr.Login("admin", "StrongPass123", true, "1.2.3.4", "test-agent")
	if err != nil || !loginRes.Requires2FA || loginRes.ChallengeToken == "" {
		t.Fatalf("expected 2FA challenge, got %+v err=%v", loginRes, err)
	}
	code2, _ := GenerateTOTPAt(setup2FA.Secret, time.Now())
	finalRes, err := mgr.VerifyLogin2FA(loginRes.ChallengeToken, code2, "1.2.3.4", "test-agent")
	if err != nil || finalRes.SessionToken == "" {
		t.Fatalf("VerifyLogin2FA failed: %v", err)
	}

	// Recovery code login consumes one code
	loginRes2, err := mgr.Login("admin", "StrongPass123", false, "1.2.3.4", "test-agent")
	if err != nil || !loginRes2.Requires2FA {
		t.Fatalf("expected 2FA challenge 2: %v", err)
	}
	finalRes2, err := mgr.VerifyLogin2FA(loginRes2.ChallengeToken, setup2FA.RecoveryCodes[0], "1.2.3.4", "test-agent")
	if err != nil || finalRes2.User.RecoveryCodesRemaining != 7 {
		t.Fatalf("recovery code login failed: res=%+v err=%v", finalRes2, err)
	}

	// 5. Create & delete second user; cannot delete self
	if _, err := mgr.CreateUser("ops1", "OpsPass123", RoleOperator); err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}
	if err := mgr.DeleteUser("admin", "admin"); err == nil {
		t.Fatalf("expected self-delete to fail")
	}
	if err := mgr.DeleteUser("admin", "ops1"); err != nil {
		t.Fatalf("DeleteUser ops1 failed: %v", err)
	}

	// 6. Persistence across reload
	mgr2, err := NewManager(filepath.Join(tmp, "auth.json"), "mihomo-proxy", 24*time.Hour, true)
	if err != nil {
		t.Fatalf("reload NewManager failed: %v", err)
	}
	if _, _, ok := mgr2.ValidateSession(finalRes.SessionToken); !ok {
		t.Fatalf("expected session to survive restart")
	}
}

func TestSecurityAntiSpoofAntiReplayAndChallengeLockout(t *testing.T) {
	tmp := t.TempDir()
	mgr, err := NewManager(filepath.Join(tmp, "auth.json"), "mihomo-proxy", 24*time.Hour, true)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if _, err := mgr.SetupFirstAdmin("admin", "StrongPass123", "1.1.1.1", "ua"); err != nil {
		t.Fatalf("SetupFirstAdmin failed: %v", err)
	}

	// 1. ClientIP must ignore spoofed leftmost X-Forwarded-For and trust X-Real-IP / rightmost XFF.
	req, _ := http.NewRequest(http.MethodPost, "http://localhost/api/auth/login", nil)
	req.RemoteAddr = "127.0.0.1:54321"
	req.Header.Set("X-Forwarded-For", "9.9.9.9, 203.0.113.55")
	if got := mgr.ClientIP(req); got != "203.0.113.55" {
		t.Fatalf("expected rightmost XFF IP 203.0.113.55, got %q", got)
	}
	req.Header.Set("X-Real-IP", "198.51.100.77")
	if got := mgr.ClientIP(req); got != "198.51.100.77" {
		t.Fatalf("expected X-Real-IP 198.51.100.77, got %q", got)
	}

	// 2. Enable 2FA and verify TOTP anti-replay + challenge invalidation after 5 bad attempts.
	setup, err := mgr.Begin2FASetup("admin")
	if err != nil {
		t.Fatalf("Begin2FASetup failed: %v", err)
	}
	nowCode, _ := GenerateTOTPAt(setup.Secret, time.Now())
	if _, err := mgr.Confirm2FASetup("admin", nowCode); err != nil {
		t.Fatalf("Confirm2FASetup failed: %v", err)
	}

	// First login with valid TOTP succeeds
	r1, err := mgr.Login("admin", "StrongPass123", false, "10.0.0.1", "ua")
	if err != nil || !r1.Requires2FA {
		t.Fatalf("expected 2FA login challenge: %v", err)
	}
	if _, err := mgr.VerifyLogin2FA(r1.ChallengeToken, nowCode, "10.0.0.1", "ua"); err != nil {
		t.Fatalf("first TOTP verify failed: %v", err)
	}
	// Immediate replay of the exact same TOTP code in the same 30s step must fail
	r2, err := mgr.Login("admin", "StrongPass123", false, "10.0.0.1", "ua")
	if err != nil || !r2.Requires2FA {
		t.Fatalf("expected 2FA login challenge 2: %v", err)
	}
	if _, err := mgr.VerifyLogin2FA(r2.ChallengeToken, nowCode, "10.0.0.1", "ua"); err == nil {
		t.Fatalf("expected replayed TOTP code to be rejected")
	}

	// 5 wrong 2FA codes invalidate the challenge token
	for i := 0; i < 5; i++ {
		_, _ = mgr.VerifyLogin2FA(r2.ChallengeToken, "000000", "10.0.0.2", "ua")
	}
	if _, err := mgr.VerifyLogin2FA(r2.ChallengeToken, setup.RecoveryCodes[0], "10.0.0.2", "ua"); err == nil {
		t.Fatalf("expected invalidated challenge token to fail even with recovery code")
	}

	// 3. Distributed IPs attacking same username still trigger per-user rate-limit lockout.
	for i := 0; i < 8; i++ {
		_, _ = mgr.Login("admin", "WrongPassword", false, "198.51.100."+string(rune('1'+i)), "ua")
	}
	if _, err := mgr.Login("admin", "StrongPass123", false, "203.0.113.99", "ua"); err == nil || !strings.Contains(err.Error(), "失败次数过多") {
		t.Fatalf("expected per-username lockout after distributed failures, got err=%v", err)
	}
}
