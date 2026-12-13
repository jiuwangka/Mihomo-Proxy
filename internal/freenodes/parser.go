package freenodes

import (
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Node is a Mihomo proxy map plus an internal "region" metadata key stripped during YAML export.
type Node map[string]any

// IsRoutableServer rejects localhost and non-global literal IP addresses.
func IsRoutableServer(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(host), "[]"), "."))
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return false
	}
	addr, err := netip.ParseAddr(h)
	if err != nil {
		// Domain name.
		return true
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	// Reject CGNAT 100.64.0.0/10 as non-globally routable.
	cgnat := netip.MustParsePrefix("100.64.0.0/10")
	if cgnat.Contains(addr) {
		return false
	}
	return addr.IsGlobalUnicast()
}

// DecodeSubscriptionLines accepts either plaintext URI lists or base64-wrapped URI lists.
func DecodeSubscriptionLines(text string) []string {
	lines := splitNonCommentLines(text)
	for _, line := range lines {
		if hasProxyScheme(line) {
			return lines
		}
	}
	compact := strings.Join(lines, "")
	if compact == "" {
		return nil
	}
	decoded, err := decodeBase64Flexible(compact)
	if err != nil {
		return lines
	}
	decodedLines := splitNonCommentLines(decoded)
	if len(decodedLines) > 0 {
		return decodedLines
	}
	return lines
}

// ParseURI parses a single vless/vmess/trojan/ss/hysteria2/hy2/anytls URI into a Mihomo proxy map.
func ParseURI(uri string) Node {
	u := strings.TrimSpace(uri)
	lower := strings.ToLower(u)
	switch {
	case strings.HasPrefix(lower, "hysteria2://"), strings.HasPrefix(lower, "hy2://"):
		return ParseHysteria2(u)
	case strings.HasPrefix(lower, "anytls://"):
		return ParseAnyTLS(u)
	case strings.HasPrefix(lower, "vless://"):
		return ParseVLESS(u)
	case strings.HasPrefix(lower, "trojan://"):
		return ParseTrojan(u)
	case strings.HasPrefix(lower, "vmess://"):
		return ParseVMess(u)
	case strings.HasPrefix(lower, "ss://"):
		return ParseSS(u)
	default:
		return nil
	}
}

func ParseVLESS(raw string) Node {
	parsed, err := url.Parse(raw)
	if err != nil || strings.ToLower(parsed.Scheme) != "vless" {
		return nil
	}
	host := parsed.Hostname()
	port, err := strconv.Atoi(parsed.Port())
	if host == "" || err != nil || port <= 0 {
		return nil
	}
	uuid := ""
	if parsed.User != nil {
		uuid = strings.TrimSpace(parsed.User.Username())
	}
	if uuid == "" {
		return nil
	}
	q := parsed.Query()
	node := Node{
		"name":   nodeName(parsed.Fragment),
		"type":   "vless",
		"server": host,
		"port":   port,
		"uuid":   uuid,
	}
	security := strings.ToLower(queryValue(q, "none", "security"))
	if security == "tls" || security == "reality" {
		node["tls"] = true
	}
	servername := queryValue(q, "", "sni", "servername")
	if servername != "" {
		node["servername"] = servername
	}
	if fp := queryValue(q, "", "fp", "fingerprint"); fp != "" {
		node["client-fingerprint"] = fp
	}
	if flow := queryValue(q, "", "flow"); flow != "" {
		node["flow"] = flow
	}
	if truthy(queryValue(q, "", "insecure", "allowInsecure")) {
		node["skip-cert-verify"] = true
	}
	if alpn := splitCSV(queryValue(q, "", "alpn")); len(alpn) > 0 {
		node["alpn"] = alpn
	}
	if pe := queryValue(q, "", "packetEncoding", "packet-encoding"); pe != "" && strings.ToLower(pe) != "none" && strings.ToLower(pe) != "false" {
		node["packet-encoding"] = pe
	}

	network := strings.ToLower(queryValue(q, "tcp", "type"))
	if network != "" && network != "tcp" {
		node["network"] = network
	}
	switch network {
	case "ws":
		path := queryValue(q, "/", "path")
		if path == "" {
			path = "/"
		}
		wsHost := queryValue(q, firstNonEmpty(servername, host), "host")
		wsOpts := map[string]any{"path": path}
		if wsHost != "" {
			wsOpts["headers"] = map[string]string{"Host": wsHost}
		}
		if ed := queryValue(q, "", "ed"); ed != "" {
			if n, err := strconv.Atoi(ed); err == nil && n >= 0 {
				wsOpts["max-early-data"] = n
			}
		}
		if eh := queryValue(q, "", "eh"); eh != "" {
			wsOpts["early-data-header-name"] = eh
		}
		node["ws-opts"] = wsOpts
	case "grpc":
		if sn := queryValue(q, "", "serviceName", "service-name"); sn != "" {
			node["grpc-opts"] = map[string]any{"grpc-service-name": sn}
		}
	case "http", "h2":
		httpOpts := map[string]any{}
		if p := queryValue(q, "", "path"); p != "" {
			httpOpts["path"] = []string{p}
		}
		if h := queryValue(q, "", "host"); h != "" {
			httpOpts["headers"] = map[string][]string{"Host": {h}}
		}
		if len(httpOpts) > 0 {
			node["http-opts"] = httpOpts
		}
	}

	if security == "reality" {
		realityOpts := map[string]any{}
		if pbk := queryValue(q, "", "pbk", "public-key"); pbk != "" {
			realityOpts["public-key"] = pbk
		}
		if sid := queryValue(q, "", "sid", "short-id"); sid != "" {
			realityOpts["short-id"] = sid
		}
		if len(realityOpts) > 0 {
			node["reality-opts"] = realityOpts
		}
	}
	return node
}

func ParseTrojan(raw string) Node {
	parsed, err := url.Parse(raw)
	if err != nil || strings.ToLower(parsed.Scheme) != "trojan" {
		return nil
	}
	host := parsed.Hostname()
	port, err := strconv.Atoi(parsed.Port())
	if host == "" || err != nil || port <= 0 {
		return nil
	}
	password := ""
	if parsed.User != nil {
		password = strings.TrimSpace(parsed.User.Username())
	}
	if password == "" {
		return nil
	}
	q := parsed.Query()
	node := Node{
		"name":     nodeName(parsed.Fragment),
		"type":     "trojan",
		"server":   host,
		"port":     port,
		"password": password,
	}
	if strings.ToLower(queryValue(q, "tls", "security")) != "none" {
		node["tls"] = true
	}
	servername := queryValue(q, "", "sni", "servername")
	if servername != "" {
		node["servername"] = servername
	}
	if fp := queryValue(q, "", "fp", "fingerprint"); fp != "" {
		node["client-fingerprint"] = fp
	}
	if truthy(queryValue(q, "", "insecure", "allowInsecure")) {
		node["skip-cert-verify"] = true
	}
	if alpn := splitCSV(queryValue(q, "", "alpn")); len(alpn) > 0 {
		node["alpn"] = alpn
	}

	network := strings.ToLower(queryValue(q, "tcp", "type"))
	if network != "" && network != "tcp" {
		node["network"] = network
	}
	switch network {
	case "ws":
		path := queryValue(q, "/", "path")
		if path == "" {
			path = "/"
		}
		wsHost := queryValue(q, firstNonEmpty(servername, host), "host")
		wsOpts := map[string]any{"path": path}
		if wsHost != "" {
			wsOpts["headers"] = map[string]string{"Host": wsHost}
		}
		if ed := queryValue(q, "", "ed"); ed != "" {
			if n, err := strconv.Atoi(ed); err == nil && n >= 0 {
				wsOpts["max-early-data"] = n
			}
		}
		if eh := queryValue(q, "", "eh"); eh != "" {
			wsOpts["early-data-header-name"] = eh
		}
		node["ws-opts"] = wsOpts
	case "grpc":
		if sn := queryValue(q, "", "serviceName", "service-name"); sn != "" {
			node["grpc-opts"] = map[string]any{"grpc-service-name": sn}
		}
	}
	return node
}

func ParseSS(raw string) Node {
	if len(raw) <= 5 || !strings.EqualFold(raw[:5], "ss://") {
		return nil
	}
	body := raw[5:]
	mainPart, fragment, _ := strings.Cut(body, "#")
	endpoint, queryText, hasQuery := strings.Cut(mainPart, "?")
	q := url.Values{}
	if hasQuery {
		if parsedQ, err := url.ParseQuery(queryText); err == nil {
			q = parsedQ
		}
	}

	var userinfo, hostport string
	if idx := strings.LastIndex(endpoint, "@"); idx >= 0 {
		userinfo = endpoint[:idx]
		hostport = endpoint[idx+1:]
		if decoded, err := url.QueryUnescape(userinfo); err == nil {
			userinfo = decoded
		}
		if !strings.Contains(userinfo, ":") {
			if decoded, err := decodeBase64Flexible(userinfo); err == nil {
				userinfo = decoded
			}
		}
	} else {
		decoded, err := decodeBase64Flexible(endpoint)
		if err != nil {
			return nil
		}
		idx := strings.LastIndex(decoded, "@")
		if idx < 0 {
			return nil
		}
		userinfo = decoded[:idx]
		hostport = decoded[idx+1:]
	}

	method, password, ok := strings.Cut(userinfo, ":")
	if !ok || method == "" || password == "" {
		return nil
	}
	colonIdx := strings.LastIndex(hostport, ":")
	if colonIdx <= 0 {
		return nil
	}
	host := strings.Trim(hostport[:colonIdx], "[]")
	port, err := strconv.Atoi(hostport[colonIdx+1:])
	if host == "" || err != nil || port <= 0 {
		return nil
	}
	if unescPwd, err := url.QueryUnescape(password); err == nil {
		password = unescPwd
	}
	if unescFrag, err := url.QueryUnescape(fragment); err == nil {
		fragment = unescFrag
	}

	node := Node{
		"name":     nodeName(fragment),
		"type":     "ss",
		"server":   host,
		"port":     port,
		"cipher":   method,
		"password": password,
	}

	if pluginSpec := queryValue(q, "", "plugin"); pluginSpec != "" {
		rawParts := strings.Split(pluginSpec, ";")
		var parts []string
		for _, p := range rawParts {
			if p == "" {
				continue
			}
			if u, err := url.QueryUnescape(p); err == nil {
				p = u
			}
			parts = append(parts, p)
		}
		if len(parts) > 0 {
			pluginName := parts[0]
			pluginArgs := map[string]string{}
			flags := map[string]bool{}
			for _, p := range parts[1:] {
				if k, v, hasEq := strings.Cut(p, "="); hasEq {
					pluginArgs[k] = v
				} else {
					flags[p] = true
				}
			}
			if pluginName == "v2ray-plugin" || pluginName == "obfs-local" {
				node["plugin"] = pluginName
				opts := map[string]any{}
				if pluginName == "v2ray-plugin" {
					opts["mode"] = firstNonEmpty(pluginArgs["mode"], "websocket")
					if h := pluginArgs["host"]; h != "" {
						opts["host"] = h
					}
					if p := pluginArgs["path"]; p != "" {
						opts["path"] = p
					}
					if flags["tls"] {
						opts["tls"] = true
					}
				} else {
					if m := pluginArgs["obfs"]; m != "" {
						opts["mode"] = m
					}
					if h := pluginArgs["obfs-host"]; h != "" {
						opts["host"] = h
					}
				}
				if len(opts) > 0 {
					node["plugin-opts"] = opts
				}
			}
		}
	}
	return node
}

func ParseVMess(raw string) Node {
	if len(raw) <= 8 || !strings.EqualFold(raw[:8], "vmess://") {
		return nil
	}
	encoded, _, _ := strings.Cut(raw[8:], "#")
	decoded, err := decodeBase64Flexible(strings.TrimSpace(encoded))
	if err != nil {
		return nil
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(decoded), &payload); err != nil {
		return nil
	}
	host := strings.TrimSpace(asString(payload["add"]))
	port := asInt(payload["port"])
	uuid := strings.TrimSpace(asString(payload["id"]))
	if host == "" || port <= 0 || uuid == "" {
		return nil
	}
	cipher := strings.TrimSpace(asString(payload["scy"]))
	if cipher == "" {
		cipher = "auto"
	}
	node := Node{
		"name":    nodeName(asString(payload["ps"])),
		"type":    "vmess",
		"server":  host,
		"port":    port,
		"uuid":    uuid,
		"alterId": asInt(payload["aid"]),
		"cipher":  cipher,
	}
	network := firstNonEmpty(strings.TrimSpace(asString(payload["net"])), "tcp")
	if network != "tcp" {
		node["network"] = network
	}
	tlsMode := strings.ToLower(strings.TrimSpace(asString(payload["tls"])))
	if tlsMode == "tls" || tlsMode == "reality" {
		node["tls"] = true
	}
	servername := firstNonEmpty(strings.TrimSpace(asString(payload["sni"])), strings.TrimSpace(asString(payload["host"])))
	if servername != "" && node["tls"] == true {
		node["servername"] = servername
	}
	switch network {
	case "ws":
		wsPath := firstNonEmpty(strings.TrimSpace(asString(payload["path"])), "/")
		wsHost := firstNonEmpty(strings.TrimSpace(asString(payload["host"])), host)
		node["ws-opts"] = map[string]any{
			"path":    wsPath,
			"headers": map[string]string{"Host": wsHost},
		}
	case "grpc":
		sn := firstNonEmpty(strings.TrimSpace(asString(payload["path"])), strings.TrimSpace(asString(payload["serviceName"])))
		if sn != "" {
			node["grpc-opts"] = map[string]any{"grpc-service-name": sn}
		}
	}
	return node
}

func ParseHysteria2(raw string) Node {
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "hysteria2" && scheme != "hy2" {
		return nil
	}
	host := parsed.Hostname()
	port, err := strconv.Atoi(parsed.Port())
	if host == "" || err != nil || port <= 0 {
		return nil
	}
	password := ""
	if parsed.User != nil {
		password = parsed.User.Username()
	}
	if password == "" {
		return nil
	}
	q := parsed.Query()
	node := Node{
		"name":     nodeName(parsed.Fragment),
		"type":     "hysteria2",
		"server":   host,
		"port":     port,
		"password": password,
	}
	if sni := queryValue(q, "", "sni", "servername"); sni != "" {
		node["sni"] = sni
	}
	if truthy(queryValue(q, "", "insecure")) {
		node["skip-cert-verify"] = true
	}
	if obfs := queryValue(q, "", "obfs"); obfs != "" {
		node["obfs"] = obfs
		if obfsPwd := queryValue(q, "", "obfs-password"); obfsPwd != "" {
			node["obfs-password"] = obfsPwd
		}
	}
	return node
}

func ParseAnyTLS(raw string) Node {
	parsed, err := url.Parse(raw)
	if err != nil || strings.ToLower(parsed.Scheme) != "anytls" {
		return nil
	}
	host := parsed.Hostname()
	port, err := strconv.Atoi(parsed.Port())
	if host == "" || err != nil || port <= 0 {
		return nil
	}
	password := ""
	if parsed.User != nil {
		password = parsed.User.Username()
	}
	if password == "" {
		return nil
	}
	q := parsed.Query()
	node := Node{
		"name":     nodeName(parsed.Fragment),
		"type":     "anytls",
		"server":   host,
		"port":     port,
		"password": password,
	}
	if sni := queryValue(q, "", "sni", "servername"); sni != "" {
		node["servername"] = sni
	}
	if truthy(queryValue(q, "", "insecure")) {
		node["skip-cert-verify"] = true
	}
	if truthy(queryValue(q, "", "udp")) {
		node["udp"] = true
	}
	return node
}

// ToClashYAML serializes proxy nodes into a Clash/Mihomo provider YAML document.
func ToClashYAML(nodes []Node) (string, error) {
	cleaned := make([]map[string]any, 0, len(nodes))
	for _, n := range nodes {
		item := make(map[string]any, len(n))
		for k, v := range n {
			if k == "region" {
				continue
			}
			item[k] = v
		}
		cleaned = append(cleaned, item)
	}
	out, err := yaml.Marshal(map[string]any{"proxies": cleaned})
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func nodeName(frag string) string {
	name := strings.TrimSpace(frag)
	if name != "" {
		if unesc, err := url.QueryUnescape(name); err == nil {
			name = strings.TrimSpace(unesc)
		}
		if name != "" {
			return "免费-" + name
		}
	}
	return "免费节点"
}

func queryValue(q url.Values, def string, keys ...string) string {
	for _, k := range keys {
		if vals, ok := q[k]; ok && len(vals) > 0 {
			return vals[0]
		}
	}
	return def
}

func truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func splitCSV(v string) []string {
	var out []string
	for _, part := range strings.Split(v, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func splitNonCommentLines(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		out = append(out, trimmed)
	}
	return out
}

func hasProxyScheme(line string) bool {
	l := strings.ToLower(line)
	for _, prefix := range []string{"vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://", "anytls://"} {
		if strings.HasPrefix(l, prefix) {
			return true
		}
	}
	return false
}

func decodeBase64Flexible(s string) (string, error) {
	compact := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, s)
	if mod := len(compact) % 4; mod != 0 {
		compact += strings.Repeat("=", 4-mod)
	}
	if b, err := base64.StdEncoding.DecodeString(compact); err == nil {
		return string(b), nil
	}
	b, err := base64.URLEncoding.DecodeString(compact)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func asString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case float64:
		return strconv.FormatInt(int64(t), 10)
	case int:
		return strconv.Itoa(t)
	default:
		return ""
	}
}

func asInt(v any) int {
	switch t := v.(type) {
	case int:
		return t
	case float64:
		return int(t)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(t))
		return n
	default:
		return 0
	}
}
