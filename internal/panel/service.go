package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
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

	"gopkg.in/yaml.v3"

	"mihomo-proxy/internal/config"
	"mihomo-proxy/internal/mihomo"
	"mihomo-proxy/internal/netutil"
)

var illegalNameCharsRe = regexp.MustCompile(`[\\/:*?"<>|\x00-\x1f]`)

// Service manages Mihomo config, panel state, subscriptions, proxy pool, free nodes, groups, and Port-IP bindings.
type Service struct {
	cfg           config.Config
	client        *mihomo.Client
	supervisor    *mihomo.Supervisor
	logger        *slog.Logger
	httpClient    *http.Client
	skipSSRFGuard bool

	mu sync.RWMutex
}

func NewService(cfg config.Config, client *mihomo.Client, supervisor *mihomo.Supervisor, logger *slog.Logger) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{
		cfg:        cfg,
		client:     client,
		supervisor: supervisor,
		logger:     logger,
		httpClient: netutil.NewSafeHTTPClient(os.Getenv("SUBSCRIPTION_PROXY"), 35*time.Second),
	}
}

func (s *Service) Config() config.Config {
	return s.cfg
}

func (s *Service) Supervisor() *mihomo.Supervisor {
	return s.supervisor
}

func (s *Service) defaultMihomoConfig() map[string]any {
	controllerHost := "127.0.0.1"
	if !s.cfg.MihomoManaged && s.cfg.MihomoInternalHost != "" && s.cfg.MihomoInternalHost != "127.0.0.1" {
		controllerHost = "0.0.0.0"
	}
	return map[string]any{
		"mixed-port":          s.cfg.MihomoInternalPort,
		"allow-lan":           true,
		"bind-address":        s.mihomoMainBindAddress(),
		"mode":                "rule",
		"log-level":           "info",
		"ipv6":                false,
		"unified-delay":       true,
		"tcp-concurrent":      true,
		"external-controller": fmt.Sprintf("%s:%d", controllerHost, s.cfg.MihomoAPIPort),
		"secret":              s.cfg.MihomoSecret,
		"proxy-providers":     map[string]any{},
		"proxy-groups": []any{
			map[string]any{
				"name":           "PROXY",
				"type":           "load-balance",
				"strategy":       "round-robin",
				"proxies":        []string{"DIRECT"},
				"exclude-filter": ExcludeFilter,
			},
		},
		"listeners": []any{},
		"rules":     []string{"MATCH,PROXY"},
	}
}

func (s *Service) mihomoMainBindAddress() string {
	if s.cfg.MihomoManaged {
		return "127.0.0.1"
	}
	return "*"
}

func (s *Service) loadConfigLocked() map[string]any {
	data, err := os.ReadFile(s.cfg.MihomoConfigFile())
	if err != nil {
		return s.defaultMihomoConfig()
	}
	var raw map[string]any
	if err := yaml.Unmarshal(data, &raw); err != nil || raw == nil {
		return s.defaultMihomoConfig()
	}
	return raw
}

func (s *Service) saveConfigLocked(cfg map[string]any) error {
	path := s.cfg.MihomoConfigFile()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	out, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	return atomicWriteFile(path, out)
}

func (s *Service) loadStateLocked() State {
	st := defaultState()
	data, err := os.ReadFile(s.cfg.PanelStateFile())
	if err != nil {
		return st
	}
	if err := json.Unmarshal(data, &st); err != nil {
		s.logger.Warn("failed to parse panel_state.json; using defaults", "error", err)
		return defaultState()
	}
	if st.Groups == nil {
		st.Groups = map[string][]string{}
	}
	// Sanitize legacy path-based bindings (e.g. "ip1") to port-keyed entries.
	cleanBindings := map[string]BindingEntry{}
	for k, entry := range st.Bindings {
		port := entry.Port
		if port <= 0 {
			if parsed, err := strconv.Atoi(strings.TrimSpace(k)); err == nil {
				port = parsed
			}
		}
		if port < 1024 || port > 65535 || strings.TrimSpace(entry.Node) == "" {
			continue
		}
		entry.Port = port
		cleanBindings[strconv.Itoa(port)] = entry
	}
	st.Bindings = cleanBindings

	if st.SubscriptionURLs == nil {
		st.SubscriptionURLs = map[string]string{}
	}
	if st.FreeNodes.RegionSummary == nil {
		st.FreeNodes.RegionSummary = map[string]int{}
	}
	if st.Mode != "load_balance" && st.Mode != "select" && st.Mode != "binding" {
		st.Mode = "load_balance"
	}
	return st
}

func (s *Service) saveStateLocked(st State) error {
	path := s.cfg.PanelStateFile()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(path, append(data, '\n'))
}

func (s *Service) toBindingItem(entry BindingEntry) BindingItem {
	host := s.cfg.PublicProxyHost
	return BindingItem{
		Port:           entry.Port,
		Node:           entry.Node,
		Remark:         entry.Remark,
		Enabled:        entry.Enabled,
		HTTPProxy:      fmt.Sprintf("http://%s:%d", host, entry.Port),
		SocksProxy:     fmt.Sprintf("socks5h://%s:%d", host, entry.Port),
		ContainerProxy: fmt.Sprintf("http://mihomo-proxy:%d", entry.Port),
	}
}

func (s *Service) portRange() (int, int) {
	pMin, pMax := s.cfg.PortBindMin, s.cfg.PortBindMax
	if pMin < 1024 {
		pMin = 10001
	}
	if pMax < pMin || pMax > 65535 {
		pMax = pMin + 49
	}
	return pMin, pMax
}

func (s *Service) isReservedPort(port int) bool {
	return port == s.cfg.ListenPort || port == s.cfg.WebListenPort || port == s.cfg.MihomoInternalPort || port == s.cfg.MihomoAPIPort
}

func (s *Service) nextAvailablePortLocked(st State) int {
	pMin, pMax := s.portRange()
	used := map[int]bool{}
	for _, entry := range st.Bindings {
		used[entry.Port] = true
	}
	for port := pMin; port <= pMax; port++ {
		if !used[port] && !s.isReservedPort(port) {
			return port
		}
	}
	return 0
}

// NormalizeConfig repairs legacy Mihomo config fields before Mihomo starts.
func (s *Service) NormalizeConfig() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := os.MkdirAll(s.cfg.ProvidersDir(), 0o755); err != nil {
		return err
	}
	baseline := s.defaultMihomoConfig()
	cfg := s.loadConfigLocked()

	for _, key := range []string{
		"allow-lan", "mode", "log-level", "ipv6", "unified-delay", "tcp-concurrent",
	} {
		if _, ok := cfg[key]; !ok {
			cfg[key] = baseline[key]
		}
	}
	cfg["mixed-port"] = s.cfg.MihomoInternalPort
	cfg["bind-address"] = s.mihomoMainBindAddress()
	cfg["external-controller"] = baseline["external-controller"]
	if s.cfg.MihomoSecret != "" {
		cfg["secret"] = s.cfg.MihomoSecret
	} else if _, ok := cfg["secret"]; !ok {
		cfg["secret"] = ""
	}

	providers := asMap(cfg["proxy-providers"])
	for name, raw := range providers {
		p := asMap(raw)
		if p == nil {
			delete(providers, name)
			continue
		}
		delete(p, "header")
		if strVal(p["type"]) == "file" {
			delete(p, "url")
			delete(p, "interval")
			delete(p, "user-agent")
		}
		providers[name] = p
	}
	cfg["proxy-providers"] = providers

	// Strip legacy ROTATOR/PROXY/binding groups & listeners; ApplyState rebuilds them cleanly.
	var keptGroups []any
	for _, g := range asSlice(cfg["proxy-groups"]) {
		gm := asMap(g)
		if gm == nil {
			continue
		}
		name := strVal(gm["name"])
		if name == "ROTATOR" || name == "PROXY" || strings.HasPrefix(name, "API-BIND-") || strings.HasPrefix(name, "PORT-BIND-") {
			continue
		}
		keptGroups = append(keptGroups, gm)
	}
	cfg["proxy-groups"] = keptGroups
	cfg["rules"] = []string{"MATCH,PROXY"}

	var keptListeners []any
	for _, l := range asSlice(cfg["listeners"]) {
		lm := asMap(l)
		if lm == nil {
			continue
		}
		lname := strVal(lm["name"])
		if strings.HasPrefix(lname, "api-binding-") || strings.HasPrefix(lname, "port-binding-") {
			continue
		}
		keptListeners = append(keptListeners, lm)
	}
	cfg["listeners"] = keptListeners

	return s.saveConfigLocked(cfg)
}

func (s *Service) CurrentMode() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.loadStateLocked().Mode
}

func (s *Service) providerPathLocked(name string, provider map[string]any) string {
	raw := strVal(provider["path"])
	if raw == "" {
		raw = "./providers/" + name + ".yaml"
	}
	raw = strings.TrimPrefix(raw, "./")
	return filepath.Join(s.cfg.MihomoConfigDir, filepath.FromSlash(raw))
}

func (s *Service) cachedProxiesLocked(name string, provider map[string]any) []map[string]any {
	data, err := os.ReadFile(s.providerPathLocked(name, provider))
	if err != nil {
		return nil
	}
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil
	}
	rawList := asSlice(doc["proxies"])
	out := make([]map[string]any, 0, len(rawList))
	for _, item := range rawList {
		if m := asMap(item); m != nil {
			out = append(out, m)
		}
	}
	return out
}

func (s *Service) nodeNamesFromConfigLocked(cfg map[string]any) map[string]bool {
	names := map[string]bool{}
	for _, item := range asSlice(cfg["proxies"]) {
		if m := asMap(item); m != nil {
			if n := strings.TrimSpace(strVal(m["name"])); n != "" {
				names[n] = true
			}
		}
	}
	for provName, raw := range asMap(cfg["proxy-providers"]) {
		if prov := asMap(raw); prov != nil {
			for _, item := range s.cachedProxiesLocked(provName, prov) {
				if n := strings.TrimSpace(strVal(item["name"])); n != "" {
					names[n] = true
				}
			}
		}
	}
	return names
}

func (s *Service) ListNodes(ctx context.Context) []NodeItem {
	s.mu.RLock()
	cfg := s.loadConfigLocked()
	providers := asMap(cfg["proxy-providers"])
	localProxies := asSlice(cfg["proxies"])
	cachedByProvider := map[string][]map[string]any{}
	for provName, raw := range providers {
		if p := asMap(raw); p != nil {
			cachedByProvider[provName] = s.cachedProxiesLocked(provName, p)
		}
	}
	s.mu.RUnlock()

	liveProviders, _ := s.client.GetProviders(ctx)

	nodesByName := map[string]NodeItem{}
	for provName := range providers {
		var items []map[string]any
		source := "mihomo"
		if lp := asMap(liveProviders[provName]); lp != nil {
			if rawList := asSlice(lp["proxies"]); rawList != nil {
				for _, entry := range rawList {
					if m := asMap(entry); m != nil {
						items = append(items, m)
					}
				}
			}
		}
		if items == nil {
			items = cachedByProvider[provName]
			source = "cache"
		}
		for _, item := range items {
			name := strings.TrimSpace(strVal(item["name"]))
			if name == "" {
				continue
			}
			delay := extractHistoryDelay(item)
			alive := extractNodeAlive(item)
			status := "untested"
			if (alive != nil && *alive) || (delay != nil && *delay > 0) {
				status = "ok"
			} else if alive != nil && !*alive {
				status = "failed"
			}
			t := strVal(item["type"])
			if t == "" {
				t = "Unknown"
			}
			nodesByName[name] = NodeItem{
				Name:     name,
				Provider: provName,
				Type:     t,
				Alive:    alive,
				Delay:    delay,
				Status:   status,
				Source:   source,
			}
		}
	}

	for _, item := range localProxies {
		m := asMap(item)
		if m == nil {
			continue
		}
		name := strings.TrimSpace(strVal(m["name"]))
		if name == "" {
			continue
		}
		if _, exists := nodesByName[name]; !exists {
			t := strVal(m["type"])
			if t == "" {
				t = "Unknown"
			}
			nodesByName[name] = NodeItem{
				Name:     name,
				Provider: "local",
				Type:     t,
				Status:   "untested",
				Source:   "config",
			}
		}
	}

	list := make([]NodeItem, 0, len(nodesByName))
	for _, item := range nodesByName {
		list = append(list, item)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Provider != list[j].Provider {
			return list[i].Provider < list[j].Provider
		}
		return list[i].Name < list[j].Name
	})
	return list
}

// ApplyState materializes panel_state.json into mihomo/config.yaml and optionally reloads Mihomo.
func (s *Service) ApplyState(ctx context.Context, reload bool) (map[string]any, error) {
	nodeItems := s.ListNodes(ctx)

	s.mu.Lock()
	st := s.loadStateLocked()
	cfg := s.loadConfigLocked()

	names := make([]string, 0, len(nodeItems))
	nodeProvider := make(map[string]string, len(nodeItems))
	for _, item := range nodeItems {
		if item.Name == "" {
			continue
		}
		names = append(names, item.Name)
		if item.Provider == "" {
			nodeProvider[item.Name] = "local"
		} else {
			nodeProvider[item.Name] = item.Provider
		}
	}
	if len(names) == 0 {
		names = []string{"DIRECT"}
	}
	nameSet := make(map[string]bool, len(names))
	for _, n := range names {
		nameSet[n] = true
	}

	selected := strings.TrimSpace(st.SelectedNode)
	if !nameSet[selected] {
		selected = names[0]
		st.SelectedNode = selected
		_ = s.saveStateLocked(st)
	}

	groupName := strings.TrimSpace(st.SelectedGroup)
	var groupNodes []string
	if groupName != "" {
		for _, n := range st.Groups[groupName] {
			if nameSet[n] {
				groupNodes = append(groupNodes, n)
			}
		}
	}
	if len(groupNodes) == 0 {
		groupNodes = names
	}

	providersMap := asMap(cfg["proxy-providers"])
	providerNames := make([]string, 0, len(providersMap))
	for name := range providersMap {
		providerNames = append(providerNames, name)
	}
	sort.Strings(providerNames)

	var groupProviders []string
	if groupName == "" {
		groupProviders = providerNames
	} else {
		seenProv := map[string]bool{}
		for _, n := range groupNodes {
			p := nodeProvider[n]
			if p != "" && p != "local" && !seenProv[p] {
				seenProv[p] = true
				groupProviders = append(groupProviders, p)
			}
		}
	}

	var localNodes []string
	seenLocal := map[string]bool{}
	for _, n := range groupNodes {
		if p := nodeProvider[n]; (p == "" || p == "local") && !seenLocal[n] {
			seenLocal[n] = true
			localNodes = append(localNodes, n)
		}
	}
	if len(localNodes) == 0 && len(groupProviders) == 0 {
		localNodes = []string{"DIRECT"}
	}

	var providerFilter string
	if groupName != "" {
		var provNodes []string
		for _, n := range groupNodes {
			if p := nodeProvider[n]; p != "" && p != "local" {
				provNodes = append(provNodes, regexp.QuoteMeta(n))
			}
		}
		if len(provNodes) > 0 {
			providerFilter = "^(?:" + strings.Join(provNodes, "|") + ")$"
		}
	}

	mainGroup := map[string]any{
		"name": "PROXY",
		"type": "select",
	}
	if st.Mode == "load_balance" {
		mainGroup["type"] = "load-balance"
		mainGroup["strategy"] = "round-robin"
	}
	if len(localNodes) > 0 {
		mainGroup["proxies"] = localNodes
	}
	if len(groupProviders) > 0 {
		mainGroup["use"] = groupProviders
	}
	if providerFilter != "" {
		mainGroup["filter"] = providerFilter
	}
	mainGroup["exclude-filter"] = ExcludeFilter

	proxyGroups := []any{mainGroup}
	var listeners []any
	listenerHost := s.cfg.PortBindListenHost()

	var ports []int
	for _, b := range st.Bindings {
		ports = append(ports, b.Port)
	}
	sort.Ints(ports)

	for _, port := range ports {
		b := st.Bindings[strconv.Itoa(port)]
		if !b.Enabled || !nameSet[b.Node] || s.isReservedPort(b.Port) {
			continue
		}
		bindGroupName := fmt.Sprintf("PORT-BIND-%d", b.Port)
		source := nodeProvider[b.Node]
		bindGroup := map[string]any{
			"name": bindGroupName,
			"type": "select",
		}
		if source != "" && source != "local" {
			bindGroup["use"] = []string{source}
			bindGroup["filter"] = "^" + regexp.QuoteMeta(b.Node) + "$"
		} else {
			bindGroup["proxies"] = []string{b.Node}
		}
		proxyGroups = append(proxyGroups, bindGroup)
		listeners = append(listeners, map[string]any{
			"name":   fmt.Sprintf("port-binding-%d", b.Port),
			"type":   "mixed",
			"port":   b.Port,
			"listen": listenerHost,
			"proxy":  bindGroupName,
		})
	}

	cfg["mixed-port"] = s.cfg.MihomoInternalPort
	cfg["bind-address"] = s.mihomoMainBindAddress()
	cfg["proxy-groups"] = proxyGroups
	delete(cfg, "authentication")
	cfg["rules"] = []string{"MATCH,PROXY"}
	cfg["listeners"] = listeners

	if err := s.saveConfigLocked(cfg); err != nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("配置写入失败: %w", err)
	}
	summary := s.listBindingsSummaryLocked(st)
	mode := st.Mode
	s.mu.Unlock()

	res := map[string]any{
		"ok":       true,
		"mode":     mode,
		"node":     selected,
		"group":    groupName,
		"bindings": summary,
	}
	if reload {
		reloadErr := s.client.ReloadConfig(ctx, s.cfg.MihomoConfigFile())
		reloadOK := reloadErr == nil
		res["reload_ok"] = reloadOK
		if reloadErr != nil {
			s.logger.Warn("mihomo reload failed", "error", reloadErr)
		}
		if reloadOK && (mode == "select" || mode == "binding") && selected != "DIRECT" {
			res["select_ok"] = s.client.SelectProxy(ctx, "PROXY", selected) == nil
		}
	}
	return res, nil
}

func (s *Service) GatewayStatus(ctx context.Context) GatewayStatus {
	nodes := s.ListNodes(ctx)
	s.mu.RLock()
	st := s.loadStateLocked()
	summary := s.listBindingsSummaryLocked(st)
	s.mu.RUnlock()

	var procStatus mihomo.ProcessStatus
	if s.supervisor != nil {
		procStatus = s.supervisor.Status(ctx)
	}

	return GatewayStatus{
		OK:            true,
		Mode:          st.Mode,
		SelectedNode:  st.SelectedNode,
		SelectedGroup: st.SelectedGroup,
		NodeCount:     len(nodes),
		Nodes:         nodes,
		BindingCount:  summary.Total,
		Bindings:      summary.Bindings,
		PortMin:       summary.PortMin,
		PortMax:       summary.PortMax,
		NextPort:      summary.NextPort,
		ProxyAddress:  s.cfg.PublicProxyAddress(),
		AuthRequired:  s.cfg.AdminToken != "",
		Mihomo:        procStatus,
	}
}

func (s *Service) SetMode(ctx context.Context, mode, group string) (map[string]any, error) {
	if mode != "load_balance" && mode != "select" && mode != "binding" {
		return nil, errors.New("未知代理模式")
	}
	s.mu.Lock()
	st := s.loadStateLocked()
	st.Mode = mode
	if mode == "load_balance" {
		trimmed := strings.TrimSpace(group)
		if trimmed != "" {
			if _, ok := st.Groups[trimmed]; !ok {
				s.mu.Unlock()
				return nil, errors.New("节点组不存在，请先创建节点组")
			}
			st.SelectedGroup = trimmed
		} else {
			st.SelectedGroup = ""
		}
	} else {
		st.SelectedGroup = ""
	}
	if err := s.saveStateLocked(st); err != nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("模式保存失败: %w", err)
	}
	s.mu.Unlock()
	return s.ApplyState(ctx, true)
}

func (s *Service) SetSelectedNode(ctx context.Context, node string) (map[string]any, error) {
	node = strings.TrimSpace(node)
	nodes := s.ListNodes(ctx)
	found := false
	for _, n := range nodes {
		if n.Name == node {
			found = true
			break
		}
	}
	if !found {
		return nil, errors.New("节点不存在")
	}
	s.mu.Lock()
	st := s.loadStateLocked()
	st.SelectedNode = node
	st.Mode = "select"
	st.SelectedGroup = ""
	if err := s.saveStateLocked(st); err != nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("节点选择保存失败: %w", err)
	}
	s.mu.Unlock()
	return s.ApplyState(ctx, true)
}

func (s *Service) ListGroups() []GroupItem {
	s.mu.RLock()
	st := s.loadStateLocked()
	s.mu.RUnlock()

	names := make([]string, 0, len(st.Groups))
	for k := range st.Groups {
		names = append(names, k)
	}
	sort.Strings(names)
	out := make([]GroupItem, 0, len(names))
	for _, name := range names {
		nodes := st.Groups[name]
		out = append(out, GroupItem{Name: name, Nodes: nodes, NodeCount: len(nodes)})
	}
	return out
}

func (s *Service) SaveGroup(name string, nodes []string) (map[string]any, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("组名不能为空")
	}
	seen := map[string]bool{}
	var unique []string
	for _, n := range nodes {
		trimmed := strings.TrimSpace(n)
		if trimmed != "" && !seen[trimmed] {
			seen[trimmed] = true
			unique = append(unique, trimmed)
		}
	}
	if len(unique) == 0 {
		return nil, errors.New("节点组不能为空")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	valid := s.nodeNamesFromConfigLocked(s.loadConfigLocked())
	var missing []string
	for _, n := range unique {
		if !valid[n] {
			missing = append(missing, n)
		}
	}
	if len(missing) > 0 {
		if len(missing) > 5 {
			missing = missing[:5]
		}
		return nil, fmt.Errorf("以下节点不存在：%s", strings.Join(missing, ", "))
	}
	st := s.loadStateLocked()
	st.Groups[name] = unique
	if err := s.saveStateLocked(st); err != nil {
		return nil, fmt.Errorf("节点组保存失败: %w", err)
	}
	return map[string]any{"ok": true, "group": name, "node_count": len(unique)}, nil
}

func (s *Service) ApplyGroup(ctx context.Context, name string) (map[string]any, error) {
	name = strings.TrimSpace(name)
	s.mu.Lock()
	st := s.loadStateLocked()
	if _, ok := st.Groups[name]; !ok {
		s.mu.Unlock()
		return nil, errors.New("节点组不存在")
	}
	st.SelectedGroup = name
	st.Mode = "load_balance"
	if err := s.saveStateLocked(st); err != nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("节点组选择保存失败: %w", err)
	}
	s.mu.Unlock()
	return s.ApplyState(ctx, true)
}

func (s *Service) DeleteGroup(ctx context.Context, name string) (map[string]any, error) {
	s.mu.Lock()
	st := s.loadStateLocked()
	if _, ok := st.Groups[name]; !ok {
		s.mu.Unlock()
		return nil, errors.New("节点组不存在")
	}
	delete(st.Groups, name)
	if st.SelectedGroup == name {
		st.SelectedGroup = ""
	}
	if err := s.saveStateLocked(st); err != nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("节点组删除失败: %w", err)
	}
	s.mu.Unlock()
	res, err := s.ApplyState(ctx, true)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "reload_ok": res["reload_ok"]}, nil
}

func (s *Service) listBindingsSummaryLocked(st State) BindingsSummary {
	pMin, pMax := s.portRange()
	ports := make([]int, 0, len(st.Bindings))
	for _, entry := range st.Bindings {
		ports = append(ports, entry.Port)
	}
	sort.Ints(ports)
	items := make([]BindingItem, 0, len(ports))
	for _, p := range ports {
		items = append(items, s.toBindingItem(st.Bindings[strconv.Itoa(p)]))
	}
	return BindingsSummary{
		Bindings: items,
		Total:    len(items),
		PortMin:  pMin,
		PortMax:  pMax,
		NextPort: s.nextAvailablePortLocked(st),
	}
}

func (s *Service) ListBindings() BindingsSummary {
	s.mu.RLock()
	st := s.loadStateLocked()
	summary := s.listBindingsSummaryLocked(st)
	s.mu.RUnlock()
	return summary
}

// SaveBinding creates or updates a Port-IP binding. If port <= 0, the next free port in [PortMin, PortMax] is assigned.
func (s *Service) SaveBinding(ctx context.Context, port int, node, remark string, enabled bool) (map[string]any, error) {
	node = strings.TrimSpace(node)
	nodes := s.ListNodes(ctx)
	found := false
	for _, n := range nodes {
		if n.Name == node {
			found = true
			break
		}
	}
	if !found {
		return nil, errors.New("节点不存在，请先从节点列表选择节点")
	}

	s.mu.Lock()
	st := s.loadStateLocked()
	pMin, pMax := s.portRange()
	if port <= 0 {
		port = s.nextAvailablePortLocked(st)
		if port <= 0 {
			s.mu.Unlock()
			return nil, fmt.Errorf("端口段 %d-%d 已全部占满，请删除闲置绑定或扩大 PORT_BIND_MAX", pMin, pMax)
		}
	}
	if port < pMin || port > pMax {
		s.mu.Unlock()
		return nil, fmt.Errorf("端口必须在 %d-%d 范围内（可通过 PORT_BIND_MIN / PORT_BIND_MAX 调整）", pMin, pMax)
	}
	if s.isReservedPort(port) {
		s.mu.Unlock()
		return nil, fmt.Errorf("端口 %d 与系统保留端口冲突", port)
	}

	st.Bindings[strconv.Itoa(port)] = BindingEntry{
		Port:      port,
		Node:      node,
		Remark:    strings.TrimSpace(remark),
		Enabled:   enabled,
		UpdatedAt: time.Now().Unix(),
	}
	if err := s.saveStateLocked(st); err != nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("端口绑定保存失败: %w", err)
	}
	s.mu.Unlock()

	res, err := s.ApplyState(ctx, true)
	if err != nil {
		return nil, err
	}
	res["port"] = port
	return res, nil
}

func (s *Service) DeleteBinding(ctx context.Context, port int) (map[string]any, error) {
	key := strconv.Itoa(port)
	s.mu.Lock()
	st := s.loadStateLocked()
	if _, ok := st.Bindings[key]; !ok {
		s.mu.Unlock()
		return nil, errors.New("该端口绑定不存在")
	}
	delete(st.Bindings, key)
	if err := s.saveStateLocked(st); err != nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("端口绑定删除失败: %w", err)
	}
	s.mu.Unlock()
	return s.ApplyState(ctx, true)
}

// TestBindingEgress sends an HTTP probe through the bound Mihomo mixed port to verify its live egress IP.
func (s *Service) TestBindingEgress(ctx context.Context, port int) BindingTestResult {
	s.mu.RLock()
	st := s.loadStateLocked()
	entry, ok := st.Bindings[strconv.Itoa(port)]
	s.mu.RUnlock()

	if !ok || !entry.Enabled {
		return BindingTestResult{OK: false, Port: port, Error: "端口绑定不存在或未启用"}
	}

	started := time.Now()
	proxyAddr := fmt.Sprintf("http://%s", net.JoinHostPort(s.cfg.MihomoInternalHost, strconv.Itoa(port)))
	pu, err := url.Parse(proxyAddr)
	if err != nil {
		return BindingTestResult{OK: false, Port: port, Node: entry.Node, Error: err.Error()}
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyURL(pu)
	client := &http.Client{Transport: tr, Timeout: 15 * time.Second}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.ipify.org?format=json", nil)
	if err != nil {
		return BindingTestResult{OK: false, Port: port, Node: entry.Node, Error: err.Error()}
	}
	resp, err := client.Do(req)
	delayMs := int(time.Since(started).Milliseconds())
	if err != nil {
		return BindingTestResult{OK: false, Port: port, Node: entry.Node, Delay: delayMs, Error: err.Error()}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return BindingTestResult{OK: false, Port: port, Node: entry.Node, Delay: delayMs, Error: fmt.Sprintf("HTTP %d", resp.StatusCode)}
	}
	var payload struct {
		IP string `json:"ip"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&payload); err != nil || payload.IP == "" {
		return BindingTestResult{OK: false, Port: port, Node: entry.Node, Delay: delayMs, Error: "未能解析出口 IP"}
	}
	return BindingTestResult{
		OK:    true,
		Port:  port,
		Node:  entry.Node,
		IP:    payload.IP,
		Delay: delayMs,
	}
}

func (s *Service) TestNodesDelay(ctx context.Context, requested []string) DelayTestResult {
	allNodes := s.ListNodes(ctx)
	byName := make(map[string]NodeItem, len(allNodes))
	for _, item := range allNodes {
		byName[item.Name] = item
	}

	var names []string
	seen := map[string]bool{}
	if len(requested) > 0 {
		for _, n := range requested {
			trimmed := strings.TrimSpace(n)
			if trimmed != "" && !seen[trimmed] {
				seen[trimmed] = true
				names = append(names, trimmed)
			}
		}
	} else {
		for _, item := range allNodes {
			if item.Name != "" && !seen[item.Name] {
				seen[item.Name] = true
				names = append(names, item.Name)
			}
		}
	}
	if len(names) == 0 {
		return DelayTestResult{
			OK:      true,
			Results: map[string]int{},
			Errors:  map[string]string{},
			Message: "暂无可测试节点",
		}
	}

	type probeOut struct {
		name  string
		delay int
		err   string
	}
	sem := make(chan struct{}, 24)
	ch := make(chan probeOut, len(names))
	var wg sync.WaitGroup
	for _, name := range names {
		wg.Add(1)
		go func(nodeName string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			provider := byName[nodeName].Provider
			delay, err := s.client.ProbeNodeDelay(ctx, provider, nodeName, HealthCheckURL, s.cfg.LatencyTimeoutMs)
			errMsg := ""
			if err != nil {
				errMsg = err.Error()
			}
			ch <- probeOut{name: nodeName, delay: delay, err: errMsg}
		}(name)
	}
	wg.Wait()
	close(ch)

	results := make(map[string]int, len(names))
	errs := map[string]string{}
	for item := range ch {
		results[item.name] = item.delay
		if item.err != "" {
			errs[item.name] = item.err
		}
	}
	healthy := 0
	for _, n := range names {
		if results[n] > 0 {
			healthy++
		}
	}
	failed := len(names) - healthy
	return DelayTestResult{
		OK:      healthy > 0 || failed == 0,
		Results: results,
		Healthy: healthy,
		Failed:  failed,
		Errors:  errs,
		Message: fmt.Sprintf("延迟测试完成：成功 %d，失败 %d", healthy, failed),
	}
}

func (s *Service) WarmupProviderHealthchecks(ctx context.Context) {
	s.mu.RLock()
	cfg := s.loadConfigLocked()
	providers := asMap(cfg["proxy-providers"])
	pending := map[string]bool{}
	for name := range providers {
		pending[name] = true
	}
	s.mu.RUnlock()

	if len(pending) == 0 {
		return
	}
	for i := 0; i < 30 && len(pending) > 0; i++ {
		if ctx.Err() != nil {
			return
		}
		live, err := s.client.GetProviders(ctx)
		if err == nil {
			for name := range pending {
				if _, ok := live[name]; ok {
					if err := s.client.ProviderHealthcheck(ctx, name); err == nil {
						delete(pending, name)
					}
				}
			}
		}
		if len(pending) == 0 {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

func extractHistoryDelay(node map[string]any) *int {
	latest := func(raw any) *int {
		list := asSlice(raw)
		for i := len(list) - 1; i >= 0; i-- {
			if m := asMap(list[i]); m != nil {
				if d := intVal(m["delay"]); d > 0 {
					return &d
				}
			}
		}
		return nil
	}
	if d := latest(node["history"]); d != nil {
		return d
	}
	if extra := asMap(node["extra"]); extra != nil {
		for _, v := range extra {
			if m := asMap(v); m != nil {
				if d := latest(m["history"]); d != nil {
					return d
				}
				if d := intVal(m["delay"]); d > 0 {
					return &d
				}
			}
		}
	}
	if d := intVal(node["delay"]); d > 0 {
		return &d
	}
	return nil
}

func extractNodeAlive(node map[string]any) *bool {
	if b, ok := node["alive"].(bool); ok {
		return &b
	}
	if extra := asMap(node["extra"]); extra != nil {
		found := false
		anyAlive := false
		for _, v := range extra {
			if m := asMap(v); m != nil {
				if b, ok := m["alive"].(bool); ok {
					found = true
					if b {
						anyAlive = true
					}
				}
			}
		}
		if found {
			return &anyAlive
		}
	}
	return nil
}

func atomicWriteFile(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func asMap(v any) map[string]any {
	if v == nil {
		return nil
	}
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func asSlice(v any) []any {
	if v == nil {
		return nil
	}
	switch t := v.(type) {
	case []any:
		return t
	case []map[string]any:
		out := make([]any, len(t))
		for i, item := range t {
			out[i] = item
		}
		return out
	default:
		return nil
	}
}

func strVal(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case int:
		return strconv.Itoa(t)
	case float64:
		return strconv.FormatInt(int64(t), 10)
	default:
		return ""
	}
}

func intVal(v any) int {
	switch t := v.(type) {
	case int:
		return t
	case int64:
		return int(t)
	case float64:
		return int(t)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(t))
		return n
	default:
		return 0
	}
}
