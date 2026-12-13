package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mihomo-proxy/internal/api"
	"mihomo-proxy/internal/auth"
	"mihomo-proxy/internal/config"
	"mihomo-proxy/internal/mihomo"
	"mihomo-proxy/internal/panel"
)

func startEchoListener(t *testing.T, tag string) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo %s: %v", tag, err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				first, err := br.Peek(1)
				if err != nil {
					return
				}
				if first[0] == 0x05 {
					hdr := make([]byte, 2)
					if _, err := io.ReadFull(br, hdr); err != nil {
						return
					}
					methods := make([]byte, int(hdr[1]))
					_, _ = io.ReadFull(br, methods)
					_, _ = conn.Write([]byte{0x05, 0x00})
					buf := make([]byte, 64)
					n, _ := br.Read(buf)
					_, _ = conn.Write([]byte(tag + ":" + string(buf[:n])))
					return
				}
				var sb strings.Builder
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					sb.WriteString(line)
					if line == "\r\n" || line == "\n" {
						break
					}
				}
				body := tag + "\n" + sb.String()
				_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }
}

func TestSplitProxyAndWebAdminWithAuth2FA(t *testing.T) {
	mainPort, closeMain := startEchoListener(t, "MAIN-MIHOMO")
	defer closeMain()

	tmp := t.TempDir()
	cfg := config.Config{
		ListenHost:         "127.0.0.1",
		ListenPort:         0,
		WebListenHost:      "127.0.0.1",
		WebListenPort:      17890,
		PublicProxyHost:    "127.0.0.1",
		PublicProxyPort:    7890,
		PortBindMin:        10001,
		PortBindMax:        10050,
		MihomoManaged:      false,
		MihomoConfigDir:    filepath.Join(tmp, "mihomo"),
		MihomoInternalHost: "127.0.0.1",
		MihomoInternalPort: mainPort,
		MihomoAPIPort:      19090,
		MihomoAPIURL:       "http://127.0.0.1:19090",
		DataDir:            filepath.Join(tmp, "data"),
		ProxyListFile:      filepath.Join(tmp, "data", "proxies.txt"),
		ProxyStateFile:     filepath.Join(tmp, "data", "proxy_pool_state.json"),
		AdminToken:         "secret-token",
		TOTPIssuer:         "mihomo-proxy",
		SessionTTLHours:    24,
		TrustProxy:         true,
		CORSAllowOrigins:   nil,
	}
	svc := panel.NewService(cfg, mihomo.NewClient(cfg.MihomoAPIURL, ""), nil, nil)
	_ = svc.NormalizeConfig()

	authMgr, err := auth.NewManager(cfg.AuthFile(), cfg.TOTPIssuer, 24*time.Hour, true)
	if err != nil {
		t.Fatalf("auth manager init failed: %v", err)
	}
	apiSrv := api.New(svc, authMgr, []byte("<html>ok</html>"), []byte("<svg></svg>"), nil)
	webSrv := httptest.NewServer(apiSrv.Handler())
	defer webSrv.Close()

	gw := New("127.0.0.1:0", "127.0.0.1", mainPort, nil)
	addr, err := gw.Start()
	if err != nil {
		t.Fatalf("gateway start failed: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = gw.Shutdown(ctx)
	}()

	gwAddr := addr.String()

	// 1. Proxy port rejects origin-form web requests (not shared with Web UI).
	resp, err := http.Get("http://" + gwAddr + "/health")
	if err != nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on proxy port origin-form HTTP, got resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// 2. Proxy port forwards HTTP CONNECT to MAIN-MIHOMO.
	conn, err := net.Dial("tcp", gwAddr)
	if err != nil {
		t.Fatalf("dial gw: %v", err)
	}
	_, _ = conn.Write([]byte("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"))
	raw, _ := io.ReadAll(conn)
	_ = conn.Close()
	if !strings.Contains(string(raw), "MAIN-MIHOMO") {
		t.Fatalf("expected MAIN-MIHOMO, got %q", string(raw))
	}

	// 3. Proxy port forwards SOCKS5 to MAIN-MIHOMO.
	conn, err = net.Dial("tcp", gwAddr)
	if err != nil {
		t.Fatalf("dial socks5: %v", err)
	}
	_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil || reply[0] != 0x05 || reply[1] != 0x00 {
		t.Fatalf("unexpected socks5 reply: %v err=%v", reply, err)
	}
	_, _ = conn.Write([]byte("PING"))
	raw, _ = io.ReadAll(conn)
	_ = conn.Close()
	if !strings.Contains(string(raw), "MAIN-MIHOMO:PING") {
		t.Fatalf("expected MAIN-MIHOMO:PING, got %q", string(raw))
	}

	// 4. Web Admin port serves "/" directly, serves "/favicon.svg", and removes "/dashboard".
	resp, err = http.Get(webSrv.URL + "/")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	resp, err = http.Get(webSrv.URL + "/favicon.svg")
	if err != nil || resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("Content-Type"), "image/svg+xml") {
		t.Fatalf("GET /favicon.svg failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	resp, err = http.Get(webSrv.URL + "/dashboard")
	if err != nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected /dashboard to return 404, got resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// 5. Unauthenticated /api/status returns 401; setup + cookie session succeeds.
	resp, err = http.Get(webSrv.URL + "/api/status")
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without session or token, got resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	setupBody := bytes.NewBufferString(`{"username":"admin","password":"Password123"}`)
	resp, err = client.Post(webSrv.URL+"/api/auth/setup", "application/json", setupBody)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/auth/setup failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	resp, err = client.Get(webSrv.URL + "/api/status")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with session cookie, got resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// 6. Enable 2FA via API and verify encoded proxy URL deletion with ADMIN_TOKEN.
	resp, err = client.Post(webSrv.URL+"/api/auth/2fa/begin", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("begin 2FA failed: resp=%v err=%v", resp, err)
	}
	var setup2FA auth.TOTPSetupPayload
	_ = json.NewDecoder(resp.Body).Decode(&setup2FA)
	_ = resp.Body.Close()
	code, _ := auth.GenerateTOTPAt(setup2FA.Secret, time.Now())
	resp, err = client.Post(webSrv.URL+"/api/auth/2fa/confirm", "application/json", bytes.NewBufferString(fmt.Sprintf(`{"code":%q}`, code)))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("confirm 2FA failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// 7. Cross-origin credential reflection and CSRF Origin mismatch must be blocked.
	evilReq, _ := http.NewRequest(http.MethodPost, webSrv.URL+"/api/mode", bytes.NewBufferString(`{"mode":"select"}`))
	evilReq.Header.Set("Origin", "https://evil.example.com")
	resp, err = client.Do(evilReq)
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin POST with cookie, got resp=%v err=%v", resp, err)
	}
	if resp.Header.Get("Access-Control-Allow-Origin") != "" || resp.Header.Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("must not reflect evil Origin with CORS credentials headers")
	}
	_ = resp.Body.Close()

	_, _ = svc.AddProxies(context.Background(), "http://1.2.3.4:8080")
	delReq, _ := http.NewRequest(http.MethodDelete, webSrv.URL+"/api/panel/proxies/http%3A%2F%2F1.2.3.4%3A8080", nil)
	delReq.Header.Set("X-Admin-Token", "secret-token")
	resp, err = http.DefaultClient.Do(delReq)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("encoded proxy delete failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()
}
