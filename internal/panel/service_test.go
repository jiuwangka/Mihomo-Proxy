package panel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"gopkg.in/yaml.v3"

	"mihomo-proxy/internal/config"
	"mihomo-proxy/internal/mihomo"
)

func newTestService(t *testing.T, mihomoHandler http.Handler) (*Service, string) {
	t.Helper()
	tmp := t.TempDir()
	srv := httptest.NewServer(mihomoHandler)
	t.Cleanup(srv.Close)

	cfg := config.Config{
		ListenHost:         "127.0.0.1",
		ListenPort:         7890,
		PublicProxyHost:    "127.0.0.1",
		PublicProxyPort:    7890,
		PortBindMin:        10001,
		PortBindMax:        10050,
		MihomoManaged:      true,
		MihomoConfigDir:    filepath.Join(tmp, "mihomo"),
		MihomoInternalHost: "127.0.0.1",
		MihomoInternalPort: 17890,
		MihomoAPIPort:      19090,
		MihomoAPIURL:       srv.URL,
		DataDir:            filepath.Join(tmp, "data"),
		ProxyListFile:      filepath.Join(tmp, "data", "proxies.txt"),
		ProxyStateFile:     filepath.Join(tmp, "data", "proxy_pool_state.json"),
		FreeNodesMax:       50,
		LatencyTimeoutMs:   5000,
	}
	client := mihomo.NewClient(cfg.MihomoAPIURL, "")
	svc := NewService(cfg, client, nil, nil)
	svc.skipSSRFGuard = true
	svc.httpClient = &http.Client{}
	if err := svc.NormalizeConfig(); err != nil {
		t.Fatalf("NormalizeConfig failed: %v", err)
	}
	return svc, tmp
}

func TestModesGroupsPortBindingsAndSubscriptions(t *testing.T) {
	var mu sync.Mutex
	var reloads int
	var selectedNode string

	mihomoMock := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/configs":
			mu.Lock()
			reloads++
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPut && r.URL.Path == "/proxies/PROXY":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			selectedNode = body["name"]
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/providers/proxies":
			_ = json.NewEncoder(w).Encode(map[string]any{"providers": map[string]any{}})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/healthcheck"):
			_ = json.NewEncoder(w).Encode(map[string]any{"delay": 88})
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		}
	})

	svc, _ := newTestService(t, mihomoMock)
	ctx := context.Background()

	// Serve a full Clash subscription config; service must strip top-level keys into provider proxies-only YAML.
	subServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`
mixed-port: 7890
proxies:
  - name: HK-1
    type: trojan
    server: 1.1.1.1
    port: 443
    password: secret
  - name: US-1
    type: trojan
    server: 8.8.8.8
    port: 443
    password: secret
rules:
  - MATCH,DIRECT
`))
	}))
	defer subServer.Close()

	addRes, err := svc.AddSubscription(ctx, subServer.URL, "自用机场-香港")
	if err != nil || addRes["node_count"] != 2 {
		t.Fatalf("AddSubscription failed: res=%#v err=%v", addRes, err)
	}

	// Verify Chinese subscription name is listed and its provider file only stores proxies.
	subs := svc.ListSubscriptions(ctx)
	if len(subs) != 1 || subs[0].Name != "自用机场-香港" {
		t.Fatalf("expected Chinese subscription name, got %#v", subs)
	}
	provRel := strings.TrimPrefix(subs[0].Path, "./")
	rawProv, err := os.ReadFile(filepath.Join(svc.Config().MihomoConfigDir, filepath.FromSlash(provRel)))
	if err != nil {
		t.Fatalf("provider file missing: %v", err)
	}
	var provDoc map[string]any
	_ = yaml.Unmarshal(rawProv, &provDoc)
	if _, hasRules := provDoc["rules"]; hasRules {
		t.Fatalf("provider file must not include top-level rules")
	}

	// Save group and switch to Scheme 1 load_balance with group.
	if _, err := svc.SaveGroup("HK-Only", []string{"HK-1"}); err != nil {
		t.Fatalf("SaveGroup failed: %v", err)
	}
	if _, err := svc.SetMode(ctx, "load_balance", "HK-Only"); err != nil {
		t.Fatalf("SetMode load_balance failed: %v", err)
	}

	// Switch to Scheme 2 select.
	if _, err := svc.SetSelectedNode(ctx, "US-1"); err != nil {
		t.Fatalf("SetSelectedNode failed: %v", err)
	}
	mu.Lock()
	gotSelected := selectedNode
	mu.Unlock()
	if gotSelected != "US-1" {
		t.Fatalf("expected Mihomo PROXY selection US-1, got %q", gotSelected)
	}

	// Add Port-IP bindings: auto-assign first port (10001) and explicit port (10005).
	autoRes, err := svc.SaveBinding(ctx, 0, "HK-1", "爬虫容器A", true)
	if err != nil || autoRes["port"] != 10001 {
		t.Fatalf("auto SaveBinding failed: res=%#v err=%v", autoRes, err)
	}
	if _, err := svc.SaveBinding(ctx, 10005, "US-1", "业务容器B", true); err != nil {
		t.Fatalf("explicit SaveBinding failed: %v", err)
	}
	if _, err := svc.SaveBinding(ctx, 9999, "HK-1", "out-of-range", true); err == nil {
		t.Fatalf("expected out-of-range port to be rejected")
	}

	summary := svc.ListBindings()
	if summary.Total != 2 || summary.NextPort != 10002 {
		t.Fatalf("unexpected bindings summary: %#v", summary)
	}
	if summary.Bindings[0].HTTPProxy != "http://127.0.0.1:10001" || summary.Bindings[0].Remark != "爬虫容器A" {
		t.Fatalf("unexpected first binding: %#v", summary.Bindings[0])
	}

	// Verify mihomo/config.yaml contains PORT-BIND listeners.
	rawCfg, err := os.ReadFile(svc.Config().MihomoConfigFile())
	if err != nil {
		t.Fatalf("read mihomo config failed: %v", err)
	}
	cfgText := string(rawCfg)
	if !strings.Contains(cfgText, "port-binding-10001") || !strings.Contains(cfgText, "PORT-BIND-10005") {
		t.Fatalf("expected Port-IP listeners in config.yaml:\n%s", cfgText)
	}

	// Concurrent node delay probe.
	delayRes := svc.TestNodesDelay(ctx, nil)
	if delayRes.Healthy != 2 || delayRes.Results["HK-1"] != 88 {
		t.Fatalf("unexpected delay test result: %#v", delayRes)
	}

	// Add & remove manual proxy pool entries.
	poolRes, err := svc.AddProxies(ctx, "socks5://user:pass@1.2.3.4:1080\nhttp://5.6.7.8:8080")
	if err != nil || poolRes["total"] != 2 {
		t.Fatalf("AddProxies failed: res=%#v err=%v", poolRes, err)
	}
	if _, err := svc.RemoveProxy(ctx, "socks5://user:pass@1.2.3.4:1080"); err != nil {
		t.Fatalf("RemoveProxy failed: %v", err)
	}

	// Delete subscription cleans up provider and stale Port-IP bindings.
	if _, err := svc.DeleteSubscription(ctx, "自用机场-香港"); err != nil {
		t.Fatalf("DeleteSubscription failed: %v", err)
	}
	if after := svc.ListBindings(); after.Total != 0 {
		t.Fatalf("expected stale port bindings to be pruned, got %#v", after)
	}
	mu.Lock()
	if reloads == 0 {
		t.Fatalf("expected at least one mihomo reload")
	}
	mu.Unlock()
}

func TestNormalizeProxyURL(t *testing.T) {
	if got := NormalizeProxyURL("socks5://1.2.3.4:1080"); got != "socks5h://1.2.3.4:1080" {
		t.Fatalf("got %q", got)
	}
	if got := NormalizeProxyURL("HTTP://1.2.3.4:8080"); got != "HTTP://1.2.3.4:8080" {
		t.Fatalf("got %q", got)
	}
}

func TestSubscriptionSSRFBlocked(t *testing.T) {
	svc, _ := newTestService(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	svc.skipSSRFGuard = false

	for _, badURL := range []string{
		"http://127.0.0.1:19090/configs",
		"http://localhost:17890/api/status",
		"http://169.254.169.254/latest/meta-data/",
		"http://100.100.100.200/latest/meta-data/",
		"file:///etc/passwd",
	} {
		if _, err := svc.AddSubscription(context.Background(), badURL, "evil"); err == nil {
			t.Fatalf("expected SSRF URL %q to be blocked", badURL)
		}
	}
}
