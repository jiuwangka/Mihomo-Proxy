package freenodes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"mihomo-proxy/internal/netutil"
)

const (
	DefaultURL       = "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/light.txt"
	MirrorURL        = "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/light.txt"
	AllURL           = "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/all.txt"
	MirrorAllURL     = "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/all.txt"
	DefaultUserAgent = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)

type RegionOption struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

var CountryOptions = []RegionOption{
	{Value: "all", Label: "全部国家/地区"},
	{Value: "at", Label: "🇦🇹 AT Austria"},
	{Value: "au", Label: "🇦🇺 AU Australia"},
	{Value: "bg", Label: "🇧🇬 BG Bulgaria"},
	{Value: "br", Label: "🇧🇷 BR Brazil"},
	{Value: "ca", Label: "🇨🇦 CA Canada"},
	{Value: "ch", Label: "🇨🇭 CH Switzerland"},
	{Value: "cz", Label: "🇨🇿 CZ Czech Republic"},
	{Value: "de", Label: "🇩🇪 DE Germany"},
	{Value: "es", Label: "🇪🇸 ES Spain"},
	{Value: "fi", Label: "🇫🇮 FI Finland"},
	{Value: "fr", Label: "🇫🇷 FR France"},
	{Value: "gb", Label: "🇬🇧 GB United Kingdom"},
	{Value: "hk", Label: "🇭🇰 HK Hong Kong"},
	{Value: "hu", Label: "🇭🇺 HU Hungary"},
	{Value: "id", Label: "🇮🇩 ID Indonesia"},
	{Value: "il", Label: "🇮🇱 IL Israel"},
	{Value: "in", Label: "🇮🇳 IN India"},
	{Value: "ir", Label: "🇮🇷 IR Iran"},
	{Value: "it", Label: "🇮🇹 IT Italy"},
	{Value: "jp", Label: "🇯🇵 JP Japan"},
	{Value: "kr", Label: "🇰🇷 KR South Korea"},
	{Value: "kz", Label: "🇰🇿 KZ Kazakhstan"},
	{Value: "lt", Label: "🇱🇹 LT Lithuania"},
	{Value: "md", Label: "🇲🇩 MD Moldova"},
	{Value: "nl", Label: "🇳🇱 NL Netherlands"},
	{Value: "pl", Label: "🇵🇱 PL Poland"},
	{Value: "pt", Label: "🇵🇹 PT Portugal"},
	{Value: "rs", Label: "🇷🇸 RS Serbia"},
	{Value: "ru", Label: "🇷🇺 RU Russia"},
	{Value: "se", Label: "🇸🇪 SE Sweden"},
	{Value: "sg", Label: "🇸🇬 SG Singapore"},
	{Value: "si", Label: "🇸🇮 SI Slovenia"},
	{Value: "tr", Label: "🇹🇷 TR Turkey"},
	{Value: "ua", Label: "🇺🇦 UA Ukraine"},
	{Value: "us", Label: "🇺🇸 US United States"},
	{Value: "vn", Label: "🇻🇳 VN Vietnam"},
}

var countryAliases = map[string]string{
	"hong-kong":     "hk",
	"north-america": "us",
	"south-america": "br",
	"europe":        "de",
	"asia":          "jp",
	"oceania":       "au",
	"africa":        "all",
	"middle-east":   "il",
}

var regionOrder = []string{
	"hong-kong", "north-america", "south-america", "europe",
	"asia", "oceania", "africa", "middle-east",
}

var regionKeywords = map[string][]string{
	"hong-kong":     {"🇭🇰", "hong kong", "hongkong", "hong_kong", "hkg", "hk-", "hk ", " hk", "香港"},
	"north-america": {"🇺🇸", "🇨🇦", "🇲🇽", "united states", "usa", "us-", " america", "canada", "mexico", "美国", "加拿大", "墨西哥"},
	"south-america": {"🇧🇷", "🇦🇷", "🇨🇱", "🇨🇴", "brazil", "argentina", "chile", "colombia", "巴西", "阿根廷", "智利", "哥伦比亚"},
	"europe":        {"🇬🇧", "🇩🇪", "🇫🇷", "🇳🇱", "🇮🇹", "🇪🇸", "🇸🇪", "🇨🇭", "🇷🇺", "europe", "uk", "london", "germany", "france", "netherlands", "russia", "英国", "德国", "法国", "荷兰", "欧洲", "俄罗斯"},
	"asia":          {"🇨🇳", "🇯🇵", "🇰🇷", "🇸🇬", "🇹🇼", "🇮🇳", "🇮🇩", "🇹🇭", "🇻🇳", "🇲🇾", "asia", "japan", "tokyo", "korea", "singapore", "taiwan", "india", "中国", "日本", "韩国", "新加坡", "台湾", "印度", "亚洲"},
	"oceania":       {"🇦🇺", "🇳🇿", "australia", "sydney", "melbourne", "new zealand", "澳大利亚", "澳洲", "新西兰", "大洋洲"},
	"africa":        {"🇿🇦", "🇪🇬", "🇳🇬", "africa", "south africa", "egypt", "nigeria", "南非", "埃及", "尼日利亚", "非洲"},
	"middle-east":   {"🇦🇪", "🇸🇦", "🇮🇱", "🇹🇷", "middle east", "dubai", "uae", "saudi", "israel", "turkey", "中东", "迪拜", "阿联酋", "沙特", "以色列", "土耳其"},
}

func GetRegionOptions() []RegionOption {
	out := make([]RegionOption, len(CountryOptions))
	copy(out, CountryOptions)
	return out
}

func NormalizeCountryCode(region string) string {
	v := strings.ToLower(strings.TrimSpace(region))
	if alias, ok := countryAliases[v]; ok {
		return alias
	}
	return v
}

func isCountryCode(code string) bool {
	if code == "" || code == "all" {
		return false
	}
	for _, opt := range CountryOptions {
		if opt.Value == code {
			return true
		}
	}
	return false
}

func isValidRegionOption(code string) bool {
	for _, opt := range CountryOptions {
		if opt.Value == code {
			return true
		}
	}
	return false
}

// InferRegion infers a macro region from node metadata for auto-balanced sampling.
func InferRegion(value string) string {
	text := strings.ToLower(value)
	if unesc, err := url.QueryUnescape(text); err == nil {
		text = unesc
	}
	for _, kw := range regionKeywords["hong-kong"] {
		if strings.Contains(text, kw) {
			return "hong-kong"
		}
	}
	for _, r := range regionOrder {
		if r == "hong-kong" {
			continue
		}
		for _, kw := range regionKeywords[r] {
			if strings.Contains(text, kw) {
				return r
			}
		}
	}
	return "unknown"
}

func SummarizeRegions(nodes []Node) map[string]int {
	summary := map[string]int{}
	for _, n := range nodes {
		r := asString(n["region"])
		if r == "" {
			r = "unknown"
		}
		summary[r]++
	}
	return summary
}

// SelectNodesByRegion applies either round-robin regional balancing ("auto") or country filtering ("manual").
func SelectNodesByRegion(nodes []Node, maxNodes int, regionMode, region string) ([]Node, error) {
	mode := strings.ToLower(strings.TrimSpace(regionMode))
	if mode == "" {
		mode = "auto"
	}
	requested := NormalizeCountryCode(region)
	if mode != "auto" && mode != "manual" {
		return nil, errors.New("地域模式必须为 auto 或 manual")
	}
	if mode == "manual" && !isValidRegionOption(requested) {
		return nil, errors.New("请选择有效的国家/地区")
	}
	if maxNodes <= 0 {
		maxNodes = 50
	}

	if mode == "manual" {
		if requested == "all" {
			if len(nodes) > maxNodes {
				return nodes[:maxNodes], nil
			}
			return nodes, nil
		}
		var filtered []Node
		for _, n := range nodes {
			if asString(n["region"]) == requested {
				filtered = append(filtered, n)
				if len(filtered) >= maxNodes {
					break
				}
			}
		}
		return filtered, nil
	}

	buckets := map[string][]Node{}
	for _, n := range nodes {
		r := asString(n["region"])
		if r == "" {
			r = "unknown"
		}
		buckets[r] = append(buckets[r], n)
	}
	var selected []Node
	var known []string
	for _, r := range regionOrder {
		if len(buckets[r]) > 0 {
			known = append(known, r)
		}
	}
	for len(known) > 0 && len(selected) < maxNodes {
		var next []string
		for _, r := range known {
			if len(buckets[r]) > 0 && len(selected) < maxNodes {
				selected = append(selected, buckets[r][0])
				buckets[r] = buckets[r][1:]
			}
			if len(buckets[r]) > 0 {
				next = append(next, r)
			}
		}
		known = next
	}
	for _, n := range buckets["unknown"] {
		if len(selected) >= maxNodes {
			break
		}
		selected = append(selected, n)
	}
	return selected, nil
}

// ParseFreeNodeText decodes, validates, deduplicates, and disambiguates node names.
func ParseFreeNodeText(text string) []Node {
	var parsed []Node
	for _, line := range DecodeSubscriptionLines(text) {
		node := ParseURI(line)
		if node != nil && IsRoutableServer(asString(node["server"])) {
			node["region"] = InferRegion(fmt.Sprintf("%s %s %s", asString(node["name"]), asString(node["server"]), line))
			parsed = append(parsed, node)
		}
	}
	seen := map[string]struct{}{}
	unique := make([]Node, 0, len(parsed))
	for _, n := range parsed {
		key := canonicalNodeIdentity(n)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		unique = append(unique, n)
	}
	counts := map[string]int{}
	for _, n := range unique {
		base := firstNonEmpty(asString(n["name"]), "免费节点")
		counts[base]++
		if counts[base] > 1 {
			n["name"] = fmt.Sprintf("%s #%d", base, counts[base])
		}
	}
	return unique
}

func canonicalNodeIdentity(n Node) string {
	keys := make([]string, 0, len(n))
	for k := range n {
		if k == "name" || k == "region" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	canonical := make(map[string]any, len(keys))
	for _, k := range keys {
		canonical[k] = n[k]
	}
	b, _ := json.Marshal(canonical)
	return string(b)
}

type FetchOptions struct {
	URL        string
	MaxNodes   int
	RegionMode string
	Region     string
	ProxyURL   string
	FetchFunc  func(ctx context.Context, rawURL string) (string, error)
}

type FetchResult struct {
	Nodes         []Node
	RegionMode    string
	Region        string
	RegionSummary map[string]int
}

// Fetch downloads and filters free nodes from ConfigForge-V2Ray (or a custom URL).
func Fetch(ctx context.Context, opts FetchOptions) (*FetchResult, error) {
	mode := strings.ToLower(strings.TrimSpace(opts.RegionMode))
	if mode == "" {
		mode = "auto"
	}
	if mode != "auto" && mode != "manual" {
		return nil, errors.New("地域模式必须为 auto 或 manual")
	}
	maxNodes := opts.MaxNodes
	if maxNodes <= 0 {
		maxNodes = 50
	}
	requested := NormalizeCountryCode(opts.Region)

	var sources []string
	directCountry := false
	switch {
	case opts.URL != "" && opts.URL != DefaultURL:
		sources = []string{opts.URL}
	case mode == "manual" && isCountryCode(requested):
		sources = []string{
			fmt.Sprintf("https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/%s/all.txt", requested),
			fmt.Sprintf("https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/%s/all.txt", requested),
		}
		directCountry = true
	case mode == "manual" && requested == "all":
		sources = []string{AllURL, MirrorAllURL}
		directCountry = true
	case mode == "manual":
		return nil, errors.New("请选择有效的国家/地区")
	default:
		sources = []string{DefaultURL, MirrorURL}
	}

	fetcher := opts.FetchFunc
	if fetcher == nil {
		proxyAddr := strings.TrimSpace(opts.ProxyURL)
		if proxyAddr == "" {
			proxyAddr = firstNonEmpty(os.Getenv("FREE_NODES_PROXY"), os.Getenv("CUSTOM_OUTBOUND_PROXY"))
		}
		fetcher = func(ctx context.Context, rawURL string) (string, error) {
			return fetchTextHTTP(ctx, rawURL, proxyAddr)
		}
	}

	var lastErr error
	for _, src := range sources {
		text, err := fetcher(ctx, src)
		if err != nil {
			lastErr = err
			continue
		}
		if strings.TrimSpace(text) == "" {
			continue
		}
		nodes := ParseFreeNodeText(text)
		if directCountry {
			for _, n := range nodes {
				n["region"] = requested
			}
			if len(nodes) > maxNodes {
				nodes = nodes[:maxNodes]
			}
			if len(nodes) > 0 {
				return &FetchResult{
					Nodes:         nodes,
					RegionMode:    mode,
					Region:        requested,
					RegionSummary: SummarizeRegions(nodes),
				}, nil
			}
			continue
		}
		selected, err := SelectNodesByRegion(nodes, maxNodes, "auto", "")
		if err != nil {
			return nil, err
		}
		if len(selected) > 0 {
			return &FetchResult{
				Nodes:         selected,
				RegionMode:    mode,
				Region:        "",
				RegionSummary: SummarizeRegions(selected),
			}, nil
		}
	}
	if lastErr != nil {
		return nil, fmt.Errorf("未获取到有效免费节点: %w", lastErr)
	}
	return nil, errors.New("未获取到任何符合地域筛选条件的可用节点")
}

func fetchTextHTTP(ctx context.Context, rawURL, proxyAddr string) (string, error) {
	tryFetch := func(p string) (string, error) {
		client := netutil.NewHTTPClient(p, 25*time.Second)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("User-Agent", DefaultUserAgent)
		req.Header.Set("Accept", "text/plain,*/*")
		resp, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		if err != nil {
			return "", err
		}
		return string(data), nil
	}

	if proxyAddr != "" {
		if text, err := tryFetch(proxyAddr); err == nil && strings.TrimSpace(text) != "" {
			return text, nil
		}
	}
	return tryFetch("")
}
