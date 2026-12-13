package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Config holds runtime settings for the single-binary Go gateway and its managed Mihomo process.
type Config struct {
	ListenHost string
	ListenPort int

	WebListenHost string
	WebListenPort int

	PublicProxyHost string
	PublicProxyPort int

	PortBindMin int
	PortBindMax int

	MihomoBin          string
	MihomoManaged      bool
	MihomoConfigDir    string
	MihomoInternalHost string
	MihomoInternalPort int
	MihomoAPIPort      int
	MihomoAPIURL       string
	MihomoSecret       string

	DataDir        string
	ProxyListFile  string
	ProxyStateFile string

	AdminToken       string
	AdminUser        string
	AdminPass        string
	TOTPIssuer       string
	SessionTTLHours  int
	TrustProxy       bool
	CORSAllowOrigins []string
	FreeNodesMax     int
	LatencyTimeoutMs int
	LogLevel         string
}

// Load reads configuration from environment variables with Linux-VPS-friendly defaults.
func Load() Config {
	listenHost := firstEnv("LISTEN_HOST", "GATEWAY_HOST", "127.0.0.1")
	listenPort := envInt("LISTEN_PORT", envInt("GATEWAY_PORT", 7890))

	webListenHost := firstEnv("WEB_LISTEN_HOST", "", listenHost)
	webListenPort := envInt("WEB_LISTEN_PORT", 17890)

	publicHost := strings.TrimSpace(os.Getenv("PUBLIC_PROXY_HOST"))
	if publicHost == "" {
		if listenHost == "0.0.0.0" || listenHost == "::" || listenHost == "" {
			publicHost = "127.0.0.1"
		} else {
			publicHost = listenHost
		}
	}
	publicPort := envInt("PUBLIC_PROXY_PORT", listenPort)

	portBindMin := envInt("PORT_BIND_MIN", 10001)
	portBindMax := envInt("PORT_BIND_MAX", 10050)
	if portBindMin < 1024 {
		portBindMin = 10001
	}
	if portBindMax < portBindMin || portBindMax > 65535 {
		portBindMax = max(portBindMin+49, 10050)
	}

	mihomoBin := strings.TrimSpace(os.Getenv("MIHOMO_BIN"))
	managed := true
	switch strings.ToLower(mihomoBin) {
	case "none", "disabled", "external", "false":
		managed = false
		mihomoBin = ""
	case "":
		mihomoBin = "mihomo"
	}

	mihomoConfigDir := firstEnv("MIHOMO_CONFIG_DIR", "", "./mihomo")
	if abs, err := filepath.Abs(mihomoConfigDir); err == nil {
		mihomoConfigDir = abs
	}

	mihomoInternalHost := firstEnv("MIHOMO_INTERNAL_HOST", "MIHOMO_HOST", "127.0.0.1")
	mihomoInternalPort := envInt("MIHOMO_INTERNAL_PORT", 27890)
	// Prevent accidental conflict if a legacy env still sets MIHOMO_INTERNAL_PORT == WEB_LISTEN_PORT.
	if mihomoInternalPort == webListenPort {
		mihomoInternalPort = 27890
	}
	mihomoAPIPort := envInt("MIHOMO_API_PORT", 19090)

	mihomoAPIURL := strings.TrimRight(strings.TrimSpace(os.Getenv("MIHOMO_API_URL")), "/")
	if mihomoAPIURL == "" {
		mihomoAPIURL = fmt.Sprintf("http://%s:%d", mihomoInternalHost, mihomoAPIPort)
	}

	dataDir := firstEnv("DATA_DIR", "", "./data")
	if abs, err := filepath.Abs(dataDir); err == nil {
		dataDir = abs
	}
	proxyListFile := strings.TrimSpace(os.Getenv("PROXY_LIST_FILE"))
	if proxyListFile == "" {
		proxyListFile = filepath.Join(dataDir, "proxies.txt")
	}
	proxyStateFile := strings.TrimSpace(os.Getenv("PROXY_STATE_FILE"))
	if proxyStateFile == "" {
		proxyStateFile = filepath.Join(dataDir, "proxy_pool_state.json")
	}

	// Default CORS to same-origin only (empty list). Explicit origins must be opt-in.
	corsRaw := strings.TrimSpace(os.Getenv("CORS_ALLOW_ORIGINS"))
	var corsOrigins []string
	for _, item := range strings.Split(corsRaw, ",") {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			corsOrigins = append(corsOrigins, trimmed)
		}
	}

	mihomoSecret := strings.TrimSpace(os.Getenv("MIHOMO_SECRET"))
	if mihomoSecret == "" && managed {
		buf := make([]byte, 16)
		if _, err := rand.Read(buf); err == nil {
			mihomoSecret = hex.EncodeToString(buf)
		}
	}

	freeMax := envInt("FREE_NODES_MAX", 50)
	if freeMax < 1 {
		freeMax = 50
	}
	latencyTimeout := envInt("PANEL_LATENCY_TIMEOUT", 15000)
	if latencyTimeout < 1000 {
		latencyTimeout = 1000
	}
	sessionTTL := envInt("SESSION_TTL_HOURS", 168)
	if sessionTTL < 1 {
		sessionTTL = 168
	}
	trustProxy := true
	if rawTrust := strings.TrimSpace(strings.ToLower(os.Getenv("TRUST_PROXY"))); rawTrust == "0" || rawTrust == "false" || rawTrust == "no" {
		trustProxy = false
	}

	return Config{
		ListenHost:         listenHost,
		ListenPort:         listenPort,
		WebListenHost:      webListenHost,
		WebListenPort:      webListenPort,
		PublicProxyHost:    publicHost,
		PublicProxyPort:    publicPort,
		PortBindMin:        portBindMin,
		PortBindMax:        portBindMax,
		MihomoBin:          mihomoBin,
		MihomoManaged:      managed,
		MihomoConfigDir:    mihomoConfigDir,
		MihomoInternalHost: mihomoInternalHost,
		MihomoInternalPort: mihomoInternalPort,
		MihomoAPIPort:      mihomoAPIPort,
		MihomoAPIURL:       mihomoAPIURL,
		MihomoSecret:       mihomoSecret,
		DataDir:            dataDir,
		ProxyListFile:      proxyListFile,
		ProxyStateFile:     proxyStateFile,
		AdminToken:         strings.TrimSpace(os.Getenv("ADMIN_TOKEN")),
		AdminUser:          strings.TrimSpace(os.Getenv("ADMIN_USER")),
		AdminPass:          os.Getenv("ADMIN_PASS"),
		TOTPIssuer:         firstEnv("TOTP_ISSUER", "", "mihomo-proxy"),
		SessionTTLHours:    sessionTTL,
		TrustProxy:         trustProxy,
		CORSAllowOrigins:   corsOrigins,
		FreeNodesMax:       freeMax,
		LatencyTimeoutMs:   latencyTimeout,
		LogLevel:           strings.ToUpper(firstEnv("LOG_LEVEL", "", "INFO")),
	}
}

func (c Config) ListenAddr() string {
	return fmt.Sprintf("%s:%d", c.ListenHost, c.ListenPort)
}

func (c Config) WebListenAddr() string {
	return fmt.Sprintf("%s:%d", c.WebListenHost, c.WebListenPort)
}

func (c Config) AuthFile() string {
	return filepath.Join(c.DataDir, "auth.json")
}

func (c Config) PublicProxyAddress() string {
	if explicit := strings.TrimSpace(os.Getenv("PUBLIC_PROXY_ADDRESS")); explicit != "" {
		return strings.TrimRight(explicit, "/")
	}
	return fmt.Sprintf("http://%s:%d", c.PublicProxyHost, c.PublicProxyPort)
}

// PortBindListenHost returns the IP address that Port-IP Mihomo listeners bind to.
// In Docker (LISTEN_HOST=0.0.0.0), listeners bind 0.0.0.0 so host port publishing and sibling containers reach them.
// On bare-metal VPS (LISTEN_HOST=127.0.0.1), listeners stay bound to 127.0.0.1.
func (c Config) PortBindListenHost() string {
	h := strings.TrimSpace(c.ListenHost)
	if h == "" || h == "*" {
		return "0.0.0.0"
	}
	return h
}

func (c Config) MihomoConfigFile() string {
	return filepath.Join(c.MihomoConfigDir, "config.yaml")
}

func (c Config) PanelStateFile() string {
	return filepath.Join(c.MihomoConfigDir, "panel_state.json")
}

func (c Config) ProvidersDir() string {
	return filepath.Join(c.MihomoConfigDir, "providers")
}

func firstEnv(primary, fallback, def string) string {
	if primary != "" {
		if v := strings.TrimSpace(os.Getenv(primary)); v != "" {
			return v
		}
	}
	if fallback != "" {
		if v := strings.TrimSpace(os.Getenv(fallback)); v != "" {
			return v
		}
	}
	return def
}

func envInt(key string, def int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	return v
}
