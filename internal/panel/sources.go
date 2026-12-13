package panel

import (
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"
	"gopkg.in/yaml.v3"

	"mihomo-proxy/internal/freenodes"
	"mihomo-proxy/internal/netutil"
)

var (
	nonSafeNameRe = regexp.MustCompile(`[^0-9A-Za-z_-]+`)
	proxySplitRe  = regexp.MustCompile(`[\r\n,]+`)
)

// --- Subscriptions ---

func DecodeSubscription(content []byte) (string, error) {
	raw := strings.TrimSpace(strings.TrimPrefix(string(content), "\ufeff"))

	parseYAML := func(text string) (string, bool) {
		var doc map[string]any
		if err := yaml.Unmarshal([]byte(text), &doc); err != nil || doc == nil {
			return "", false
		}
		rawList := asSlice(doc["proxies"])
		if len(rawList) == 0 {
			return "", false
		}
		var proxies []map[string]any
		for _, item := range rawList {
			if m := asMap(item); m != nil {
				proxies = append(proxies, m)
			}
		}
		if len(proxies) == 0 {
			return "", false
		}
		out, err := yaml.Marshal(map[string]any{"proxies": proxies})
		if err != nil {
			return "", false
		}
		return string(out), true
	}

	if parsed, ok := parseYAML(raw); ok {
		return parsed, nil
	}

	parseURIs := func(text string) (string, bool) {
		var nodes []freenodes.Node
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				continue
			}
			if n := freenodes.ParseURI(trimmed); n != nil {
				nodes = append(nodes, n)
			}
		}
		if len(nodes) == 0 {
			return "", false
		}
		out, err := freenodes.ToClashYAML(nodes)
		if err != nil {
			return "", false
		}
		return out, true
	}

	if parsed, ok := parseURIs(raw); ok {
		return parsed, nil
	}

	compact := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, raw)
	if mod := len(compact) % 4; mod != 0 {
		compact += strings.Repeat("=", 4-mod)
	}
	decodedBytes, err := base64.StdEncoding.DecodeString(compact)
	if err != nil {
		decodedBytes, err = base64.URLEncoding.DecodeString(compact)
		if err != nil {
			return "", errors.New("无法识别订阅格式")
		}
	}
	decoded := string(decodedBytes)
	if parsed, ok := parseYAML(decoded); ok {
		return parsed, nil
	}
	if parsed, ok := parseURIs(decoded); ok {
		return parsed, nil
	}
	return "", errors.New("订阅中没有可识别节点")
}

func (s *Service) downloadSubscription(ctx context.Context, subURL string) (string, int, error) {
	if !s.skipSSRFGuard {
		if err := netutil.ValidateSafeExternalURL(subURL); err != nil {
			return "", 0, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, subURL, nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("User-Agent", "clash-verge/v2.0.0")
	req.Header.Set("Accept", "*/*")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("无法下载订阅: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("订阅返回 HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return "", 0, err
	}
	if len(body) == 0 {
		return "", 0, errors.New("订阅返回空内容")
	}
	yamlText, err := DecodeSubscription(body)
	if err != nil {
		return "", 0, err
	}
	var doc struct {
		Proxies []any `yaml:"proxies"`
	}
	_ = yaml.Unmarshal([]byte(yamlText), &doc)
	return yamlText, len(doc.Proxies), nil
}

func isValidProviderName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	runeCount := len([]rune(name))
	if runeCount < 1 || runeCount > 64 {
		return false
	}
	return !illegalNameCharsRe.MatchString(name)
}

func safeProviderFilename(name string) string {
	ascii := nonSafeNameRe.ReplaceAllString(name, "-")
	ascii = strings.Trim(ascii, "-")
	if len(ascii) > 24 {
		ascii = ascii[:24]
	}
	// If the name is pure ASCII safe characters, keep it readable; otherwise append a short hash.
	if ascii != "" && ascii == name {
		return ascii + ".yaml"
	}
	sum := sha1.Sum([]byte(name))
	short := hex.EncodeToString(sum[:])[:8]
	if ascii != "" {
		return fmt.Sprintf("%s-%s.yaml", ascii, short)
	}
	return fmt.Sprintf("sub-%s.yaml", short)
}

func safeProviderName(rawURL string, existing map[string]any) string {
	host := "subscription"
	if parsed, err := url.Parse(rawURL); err == nil && parsed.Hostname() != "" {
		host = nonSafeNameRe.ReplaceAllString(parsed.Hostname(), "-")
		host = strings.Trim(host, "-")
	}
	if host == "" {
		host = "subscription"
	}
	if len(host) > 36 {
		host = host[:36]
	}
	candidate := host
	for i := 2; ; i++ {
		if _, exists := existing[candidate]; !exists {
			return candidate
		}
		candidate = fmt.Sprintf("%s-%d", host, i)
	}
}

func (s *Service) ListSubscriptions(ctx context.Context) []SubscriptionItem {
	s.mu.RLock()
	cfg := s.loadConfigLocked()
	st := s.loadStateLocked()
	providers := asMap(cfg["proxy-providers"])
	cachedCounts := map[string]int{}
	paths := map[string]string{}
	for name, raw := range providers {
		if name == FreeProviderName || name == ProxyPoolProviderName {
			continue
		}
		if p := asMap(raw); p != nil {
			cachedCounts[name] = len(s.cachedProxiesLocked(name, p))
			paths[name] = strVal(p["path"])
		}
	}
	s.mu.RUnlock()

	liveProviders, _ := s.client.GetProviders(ctx)

	names := make([]string, 0, len(cachedCounts))
	for name := range cachedCounts {
		names = append(names, name)
	}
	sort.Strings(names)

	out := make([]SubscriptionItem, 0, len(names))
	for _, name := range names {
		count := cachedCounts[name]
		if lp := asMap(liveProviders[name]); lp != nil {
			if proxies := asSlice(lp["proxies"]); proxies != nil {
				count = len(proxies)
			}
		}
		out = append(out, SubscriptionItem{
			Name:      name,
			URL:       st.SubscriptionURLs[name],
			NodeCount: count,
			Path:      paths[name],
		})
	}
	return out
}

func (s *Service) AddSubscription(ctx context.Context, rawURL, name string) (map[string]any, error) {
	subURL := strings.TrimSpace(rawURL)
	if !strings.HasPrefix(subURL, "http://") && !strings.HasPrefix(subURL, "https://") {
		return nil, errors.New("订阅地址必须以 http:// 或 https:// 开头")
	}
	content, count, err := s.downloadSubscription(ctx, subURL)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	cfg := s.loadConfigLocked()
	providers := asMap(cfg["proxy-providers"])
	if providers == nil {
		providers = map[string]any{}
		cfg["proxy-providers"] = providers
	}
	provName := strings.TrimSpace(name)
	if provName == "" {
		provName = safeProviderName(subURL, providers)
	}
	if !isValidProviderName(provName) {
		s.mu.Unlock()
		return nil, errors.New("订阅名称长度需在 1-64 字之间，且不能包含 / \\ : * ? \" < > | 等特殊字符")
	}
	if provName == FreeProviderName || provName == ProxyPoolProviderName {
		s.mu.Unlock()
		return nil, errors.New("订阅名称不能占用系统保留名称")
	}
	fileName := safeProviderFilename(provName)
	provFile := filepath.Join(s.cfg.ProvidersDir(), fileName)
	if err := os.MkdirAll(filepath.Dir(provFile), 0o755); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	if err := atomicWriteFile(provFile, []byte(content)); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	providers[provName] = map[string]any{
		"type": "file",
		"path": "./providers/" + fileName,
		"health-check": map[string]any{
			"enable":   true,
			"interval": 300,
			"url":      HealthCheckURL,
			"lazy":     false,
		},
	}
	st := s.loadStateLocked()
	st.SubscriptionURLs[provName] = subURL
	if err := s.saveStateLocked(st); err != nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("订阅状态写入失败: %w", err)
	}
	if err := s.saveConfigLocked(cfg); err != nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("订阅配置写入失败: %w", err)
	}
	s.mu.Unlock()

	applied, err := s.ApplyState(ctx, true)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"ok":         true,
		"name":       provName,
		"node_count": count,
		"reload_ok":  applied["reload_ok"],
	}, nil
}

func (s *Service) RefreshSubscriptions(ctx context.Context, names []string) map[string]any {
	s.mu.RLock()
	cfg := s.loadConfigLocked()
	st := s.loadStateLocked()
	providers := asMap(cfg["proxy-providers"])
	var targets []string
	if len(names) > 0 {
		targets = names
	} else {
		for name := range providers {
			if name != FreeProviderName && name != ProxyPoolProviderName {
				targets = append(targets, name)
			}
		}
		sort.Strings(targets)
	}
	s.mu.RUnlock()

	results := make([]map[string]any, 0, len(targets))
	okCount := 0
	for _, name := range targets {
		prov := asMap(providers[name])
		subURL := st.SubscriptionURLs[name]
		if prov == nil || subURL == "" {
			results = append(results, map[string]any{"name": name, "ok": false, "error": "缺少订阅地址"})
			continue
		}
		content, count, err := s.downloadSubscription(ctx, subURL)
		if err != nil {
			results = append(results, map[string]any{"name": name, "ok": false, "error": err.Error()})
			continue
		}
		s.mu.Lock()
		writeErr := atomicWriteFile(s.providerPathLocked(name, prov), []byte(content))
		s.mu.Unlock()
		if writeErr != nil {
			results = append(results, map[string]any{"name": name, "ok": false, "error": writeErr.Error()})
			continue
		}
		okCount++
		results = append(results, map[string]any{"name": name, "ok": true, "node_count": count})
	}
	applied, _ := s.ApplyState(ctx, true)
	reloadOK, _ := applied["reload_ok"].(bool)
	return map[string]any{
		"ok":           len(results) == 0 || okCount > 0,
		"reload_ok":    reloadOK,
		"total":        len(results),
		"ok_count":     okCount,
		"failed_count": len(results) - okCount,
		"results":      results,
	}
}

func (s *Service) DeleteSubscription(ctx context.Context, name string) (map[string]any, error) {
	if name == FreeProviderName || name == ProxyPoolProviderName {
		return nil, errors.New("系统节点源不能作为普通订阅删除")
	}
	s.mu.Lock()
	cfg := s.loadConfigLocked()
	providers := asMap(cfg["proxy-providers"])
	prov := asMap(providers[name])
	if prov == nil {
		s.mu.Unlock()
		return nil, errors.New("订阅不存在")
	}
	delete(providers, name)
	_ = os.Remove(s.providerPathLocked(name, prov))

	st := s.loadStateLocked()
	delete(st.SubscriptionURLs, name)
	s.pruneStaleReferencesLocked(&st, cfg)
	if err := s.saveStateLocked(st); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	if err := s.saveConfigLocked(cfg); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	s.mu.Unlock()

	applied, err := s.ApplyState(ctx, true)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "reload_ok": applied["reload_ok"]}, nil
}

// --- Manual Proxy Pool ---

func proxyNodeFromAddr(addr string) (map[string]any, error) {
	parsed, err := url.Parse(addr)
	if err != nil {
		return nil, errors.New("代理地址格式错误")
	}
	scheme := strings.ToLower(parsed.Scheme)
	port, err := strconv.Atoi(parsed.Port())
	if (scheme != "http" && scheme != "https" && scheme != "socks5" && scheme != "socks5h") ||
		parsed.Hostname() == "" || err != nil || port <= 0 {
		return nil, errors.New("仅支持 HTTP/HTTPS/SOCKS5 代理地址")
	}
	sum := sha1.Sum([]byte(addr))
	digest := hex.EncodeToString(sum[:])[:8]
	proxyType := "http"
	if strings.HasPrefix(scheme, "socks5") {
		proxyType = "socks5"
	}
	node := map[string]any{
		"name":   fmt.Sprintf("[代理池] %s:%d #%s", parsed.Hostname(), port, digest),
		"type":   proxyType,
		"server": parsed.Hostname(),
		"port":   port,
	}
	if parsed.User != nil {
		if u := parsed.User.Username(); u != "" {
			node["username"] = u
		}
		if p, ok := parsed.User.Password(); ok && p != "" {
			node["password"] = p
		}
	}
	if scheme == "https" {
		node["tls"] = true
		node["skip-cert-verify"] = false
	}
	if strings.HasPrefix(scheme, "socks5") {
		node["udp"] = true
	}
	return node, nil
}

func (s *Service) readProxyFileLocked() []string {
	data, err := os.ReadFile(s.cfg.ProxyListFile)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		raw := strings.TrimSpace(line)
		if raw == "" || strings.HasPrefix(raw, "#") {
			continue
		}
		norm := NormalizeProxyURL(raw)
		if norm != "" && !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	return out
}

func (s *Service) writeProxyFileLocked(values []string) error {
	if err := os.MkdirAll(filepath.Dir(s.cfg.ProxyListFile), 0o755); err != nil {
		return err
	}
	content := ""
	if len(values) > 0 {
		content = strings.Join(values, "\n") + "\n"
	}
	return atomicWriteFile(s.cfg.ProxyListFile, []byte(content))
}

func (s *Service) loadProxyHealthLocked() map[string]ProxyHealth {
	data, err := os.ReadFile(s.cfg.ProxyStateFile)
	if err != nil {
		return map[string]ProxyHealth{}
	}
	var out map[string]ProxyHealth
	if err := json.Unmarshal(data, &out); err != nil || out == nil {
		return map[string]ProxyHealth{}
	}
	return out
}

func (s *Service) saveProxyHealthLocked(state map[string]ProxyHealth) error {
	if err := os.MkdirAll(filepath.Dir(s.cfg.ProxyStateFile), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(s.cfg.ProxyStateFile, append(data, '\n'))
}

func (s *Service) SyncProxyPoolProvider(ctx context.Context, reload bool) (map[string]any, error) {
	s.mu.Lock()
	values := s.readProxyFileLocked()
	var nodes []map[string]any
	var invalid []string
	for _, addr := range values {
		node, err := proxyNodeFromAddr(addr)
		if err != nil {
			invalid = append(invalid, addr)
			continue
		}
		nodes = append(nodes, node)
	}
	provFile := filepath.Join(s.cfg.ProvidersDir(), ProxyPoolProviderName+".yaml")
	if err := os.MkdirAll(filepath.Dir(provFile), 0o755); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	yamlBytes, err := yaml.Marshal(map[string]any{"proxies": nodes})
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	if err := atomicWriteFile(provFile, yamlBytes); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	cfg := s.loadConfigLocked()
	providers := asMap(cfg["proxy-providers"])
	if providers == nil {
		providers = map[string]any{}
		cfg["proxy-providers"] = providers
	}
	if len(nodes) > 0 {
		providers[ProxyPoolProviderName] = map[string]any{
			"type": "file",
			"path": "./providers/" + ProxyPoolProviderName + ".yaml",
			"health-check": map[string]any{
				"enable":   true,
				"interval": 300,
				"url":      HealthCheckURL,
				"lazy":     false,
			},
		}
	} else {
		delete(providers, ProxyPoolProviderName)
	}
	if err := s.saveConfigLocked(cfg); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	s.mu.Unlock()

	applied, err := s.ApplyState(ctx, reload)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"ok":         true,
		"node_count": len(nodes),
		"invalid":    invalid,
		"reload_ok":  applied["reload_ok"],
	}, nil
}

func (s *Service) ListProxies() map[string]any {
	s.mu.RLock()
	values := s.readProxyFileLocked()
	health := s.loadProxyHealthLocked()
	s.mu.RUnlock()

	items := make([]ProxyHealth, 0, len(values))
	for _, addr := range values {
		item := health[addr]
		item.Addr = addr
		if node, err := proxyNodeFromAddr(addr); err == nil {
			item.Node = strVal(node["name"])
		}
		items = append(items, item)
	}
	return map[string]any{"proxies": items, "total": len(items)}
}

func (s *Service) AddProxies(ctx context.Context, text string) (map[string]any, error) {
	s.mu.Lock()
	current := s.readProxyFileLocked()
	existing := map[string]bool{}
	for _, v := range current {
		existing[v] = true
	}
	var added, invalid []string
	for _, part := range proxySplitRe.Split(text, -1) {
		raw := strings.TrimSpace(part)
		if raw == "" {
			continue
		}
		norm := NormalizeProxyURL(raw)
		if _, err := proxyNodeFromAddr(norm); err != nil {
			invalid = append(invalid, raw)
			continue
		}
		if !existing[norm] {
			existing[norm] = true
			current = append(current, norm)
			added = append(added, norm)
		}
	}
	if err := s.writeProxyFileLocked(current); err != nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("代理池写入失败: %w", err)
	}
	total := len(current)
	s.mu.Unlock()

	synced, err := s.SyncProxyPoolProvider(ctx, true)
	if err != nil {
		return nil, err
	}
	synced["added"] = added
	synced["invalid"] = invalid
	synced["total"] = total
	return synced, nil
}

func (s *Service) RemoveProxy(ctx context.Context, rawAddr string) (map[string]any, error) {
	norm := NormalizeProxyURL(rawAddr)
	s.mu.Lock()
	current := s.readProxyFileLocked()
	idx := -1
	for i, v := range current {
		if v == norm {
			idx = i
			break
		}
	}
	if idx < 0 {
		s.mu.Unlock()
		return nil, errors.New("代理不存在")
	}
	current = append(current[:idx], current[idx+1:]...)
	if err := s.writeProxyFileLocked(current); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	health := s.loadProxyHealthLocked()
	delete(health, norm)
	_ = s.saveProxyHealthLocked(health)
	total := len(current)
	s.mu.Unlock()

	_, _ = s.SyncProxyPoolProvider(ctx, true)
	return map[string]any{"ok": true, "total": total}, nil
}

func (s *Service) CheckProxies(ctx context.Context, addrs []string) map[string]any {
	var targets []string
	if len(addrs) > 0 {
		for _, a := range addrs {
			if n := NormalizeProxyURL(a); n != "" {
				targets = append(targets, n)
			}
		}
	} else {
		s.mu.RLock()
		targets = s.readProxyFileLocked()
		s.mu.RUnlock()
	}

	results := make([]ProxyHealth, len(targets))
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for i, addr := range targets {
		wg.Add(1)
		go func(idx int, proxyAddr string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[idx] = checkOneProxy(ctx, proxyAddr)
		}(i, addr)
	}
	wg.Wait()

	s.mu.Lock()
	health := s.loadProxyHealthLocked()
	okCount := 0
	for _, r := range results {
		health[r.Addr] = r
		if r.OK != nil && *r.OK {
			okCount++
		}
	}
	_ = s.saveProxyHealthLocked(health)
	s.mu.Unlock()

	return map[string]any{
		"ok":       true,
		"results":  results,
		"ok_count": okCount,
		"total":    len(results),
	}
}

func checkOneProxy(ctx context.Context, proxyAddr string) ProxyHealth {
	started := time.Now()
	item := ProxyHealth{
		Addr:      proxyAddr,
		CheckedAt: time.Now().Unix(),
	}
	client, err := httpClientViaProxy(proxyAddr, 12*time.Second)
	if err != nil {
		f := false
		item.OK = &f
		item.Error = err.Error()
		item.Delay = int(time.Since(started).Milliseconds())
		return item
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.ipify.org?format=json", nil)
	if err != nil {
		f := false
		item.OK = &f
		item.Error = err.Error()
		return item
	}
	resp, err := client.Do(req)
	item.Delay = int(time.Since(started).Milliseconds())
	if err != nil {
		f := false
		item.OK = &f
		item.Error = err.Error()
		return item
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		f := false
		item.OK = &f
		item.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		return item
	}
	var payload struct {
		IP string `json:"ip"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&payload); err == nil {
		item.IP = payload.IP
	}
	t := true
	item.OK = &t
	return item
}

func httpClientViaProxy(proxyAddr string, timeout time.Duration) (*http.Client, error) {
	parsed, err := url.Parse(proxyAddr)
	if err != nil {
		return nil, err
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	scheme := strings.ToLower(parsed.Scheme)
	switch scheme {
	case "http", "https":
		tr.Proxy = http.ProxyURL(parsed)
	case "socks5", "socks5h":
		var auth *proxy.Auth
		if parsed.User != nil {
			pwd, _ := parsed.User.Password()
			auth = &proxy.Auth{User: parsed.User.Username(), Password: pwd}
		}
		dialer, err := proxy.SOCKS5("tcp", parsed.Host, auth, &net.Dialer{Timeout: timeout})
		if err != nil {
			return nil, err
		}
		tr.Proxy = nil
		if ctxDialer, ok := dialer.(proxy.ContextDialer); ok {
			tr.DialContext = ctxDialer.DialContext
		} else {
			tr.DialContext = func(_ context.Context, network, addr string) (net.Conn, error) {
				return dialer.Dial(network, addr)
			}
		}
	default:
		return nil, fmt.Errorf("不支持的代理协议: %s", scheme)
	}
	return &http.Client{Transport: tr, Timeout: timeout}, nil
}

// --- Free Nodes ---

func (s *Service) GetFreeNodesStatus() FreeNodesStatus {
	s.mu.RLock()
	cfg := s.loadConfigLocked()
	st := s.loadStateLocked()
	prov := asMap(asMap(cfg["proxy-providers"])[FreeProviderName])
	count := 0
	if prov != nil {
		count = len(s.cachedProxiesLocked(FreeProviderName, prov))
	}
	s.mu.RUnlock()

	mode := st.FreeNodes.RegionMode
	if mode == "" {
		mode = "auto"
	}
	summary := st.FreeNodes.RegionSummary
	if summary == nil {
		summary = map[string]int{}
	}
	return FreeNodesStatus{
		Enabled:       prov != nil,
		NodeCount:     count,
		RegionMode:    mode,
		Region:        st.FreeNodes.Region,
		RegionSummary: summary,
		UpdatedAt:     st.FreeNodes.UpdatedAt,
		RegionOptions: freenodes.GetRegionOptions(),
	}
}

func (s *Service) FetchFreeNodes(ctx context.Context, maxNodes int, regionMode, region string) (map[string]any, error) {
	if maxNodes <= 0 {
		maxNodes = s.cfg.FreeNodesMax
	}
	fetched, err := freenodes.Fetch(ctx, freenodes.FetchOptions{
		MaxNodes:   maxNodes,
		RegionMode: regionMode,
		Region:     region,
	})
	if err != nil {
		return nil, err
	}
	yamlText, err := freenodes.ToClashYAML(fetched.Nodes)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	provFile := filepath.Join(s.cfg.ProvidersDir(), FreeProviderName+".yaml")
	if err := os.MkdirAll(filepath.Dir(provFile), 0o755); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	if err := atomicWriteFile(provFile, []byte(yamlText)); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	cfg := s.loadConfigLocked()
	providers := asMap(cfg["proxy-providers"])
	if providers == nil {
		providers = map[string]any{}
		cfg["proxy-providers"] = providers
	}
	providers[FreeProviderName] = map[string]any{
		"type": "file",
		"path": "./providers/" + FreeProviderName + ".yaml",
		"health-check": map[string]any{
			"enable":   true,
			"interval": 300,
			"url":      HealthCheckURL,
			"lazy":     false,
		},
	}
	if err := s.saveConfigLocked(cfg); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	st := s.loadStateLocked()
	st.FreeNodes = FreeNodesMeta{
		RegionMode:    fetched.RegionMode,
		Region:        fetched.Region,
		RegionSummary: fetched.RegionSummary,
		UpdatedAt:     time.Now().Unix(),
	}
	if err := s.saveStateLocked(st); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	s.mu.Unlock()

	applied, err := s.ApplyState(ctx, true)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"ok":             true,
		"node_count":     len(fetched.Nodes),
		"region_mode":    fetched.RegionMode,
		"region":         fetched.Region,
		"region_summary": fetched.RegionSummary,
		"reload_ok":      applied["reload_ok"],
	}, nil
}

func (s *Service) DeleteFreeNodes(ctx context.Context) (map[string]any, error) {
	s.mu.Lock()
	cfg := s.loadConfigLocked()
	providers := asMap(cfg["proxy-providers"])
	prov := asMap(providers[FreeProviderName])
	provPath := filepath.Join(s.cfg.ProvidersDir(), FreeProviderName+".yaml")
	if prov != nil {
		provPath = s.providerPathLocked(FreeProviderName, prov)
	}
	_, statErr := os.Stat(provPath)
	st := s.loadStateLocked()
	hadSource := prov != nil || statErr == nil || st.FreeNodes.UpdatedAt > 0
	if !hadSource {
		s.mu.Unlock()
		return nil, errors.New("当前没有已抓取的免费节点")
	}
	delete(providers, FreeProviderName)
	_ = os.Remove(provPath)

	removedGroups, removedBindings := s.pruneStaleReferencesLocked(&st, cfg)
	st.FreeNodes = FreeNodesMeta{RegionSummary: map[string]int{}}
	if err := s.saveStateLocked(st); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	if err := s.saveConfigLocked(cfg); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	s.mu.Unlock()

	applied, err := s.ApplyState(ctx, true)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"ok":               true,
		"reload_ok":        applied["reload_ok"],
		"removed_groups":   removedGroups,
		"removed_bindings": removedBindings,
	}, nil
}

func (s *Service) pruneStaleReferencesLocked(st *State, cfg map[string]any) (removedGroups []string, removedBindings []string) {
	valid := s.nodeNamesFromConfigLocked(cfg)
	for gName, nodes := range st.Groups {
		var kept []string
		for _, n := range nodes {
			if valid[n] {
				kept = append(kept, n)
			}
		}
		if len(kept) > 0 {
			st.Groups[gName] = kept
		} else {
			delete(st.Groups, gName)
			removedGroups = append(removedGroups, gName)
		}
	}
	if st.SelectedGroup != "" {
		if _, ok := st.Groups[st.SelectedGroup]; !ok {
			st.SelectedGroup = ""
		}
	}
	for p, b := range st.Bindings {
		if !valid[b.Node] {
			delete(st.Bindings, p)
			removedBindings = append(removedBindings, p)
		}
	}
	if st.SelectedNode != "" && !valid[st.SelectedNode] {
		st.SelectedNode = ""
	}
	return removedGroups, removedBindings
}
