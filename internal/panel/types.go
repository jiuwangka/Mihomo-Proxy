package panel

import (
	"mihomo-proxy/internal/freenodes"
	"mihomo-proxy/internal/mihomo"
	"strings"
)

const (
	FreeProviderName      = "free"
	ProxyPoolProviderName = "proxy-pool"
	HealthCheckURL        = "https://www.gstatic.com/generate_204"
	ExcludeFilter         = "(?i)剩余流量|剩余|重置|套餐到期|到期|过期|欠费|流量提醒|距离下次|官网|客服|邮箱|联系|公告|通知|群组|订阅更新|刷新订阅|连接不上|无法连接"
)

type State struct {
	Mode             string                  `json:"mode"`
	SelectedNode     string                  `json:"selected_node,omitempty"`
	SelectedGroup    string                  `json:"selected_group,omitempty"`
	Groups           map[string][]string     `json:"groups"`
	Bindings         map[string]BindingEntry `json:"bindings"` // keyed by decimal port string, e.g. "10001"
	SubscriptionURLs map[string]string       `json:"subscription_urls"`
	FreeNodes        FreeNodesMeta           `json:"free_nodes"`
}

type BindingEntry struct {
	Port      int    `json:"port"`
	Node      string `json:"node"`
	Remark    string `json:"remark,omitempty"`
	Enabled   bool   `json:"enabled"`
	UpdatedAt int64  `json:"updated_at"`
}

type FreeNodesMeta struct {
	RegionMode    string         `json:"region_mode,omitempty"`
	Region        string         `json:"region,omitempty"`
	RegionSummary map[string]int `json:"region_summary,omitempty"`
	UpdatedAt     int64          `json:"updated_at,omitempty"`
}

type NodeItem struct {
	Name     string `json:"name"`
	Provider string `json:"provider"`
	Type     string `json:"type"`
	Alive    *bool  `json:"alive"`
	Delay    *int   `json:"delay"`
	Status   string `json:"status"`
	Source   string `json:"source"`
}

type GroupItem struct {
	Name      string   `json:"name"`
	Nodes     []string `json:"nodes"`
	NodeCount int      `json:"node_count"`
}

type BindingItem struct {
	Port           int    `json:"port"`
	Node           string `json:"node"`
	Remark         string `json:"remark,omitempty"`
	Enabled        bool   `json:"enabled"`
	HTTPProxy      string `json:"http_proxy"`
	SocksProxy     string `json:"socks_proxy"`
	ContainerProxy string `json:"container_proxy"`
}

type BindingsSummary struct {
	Bindings []BindingItem `json:"bindings"`
	Total    int           `json:"total"`
	PortMin  int           `json:"port_min"`
	PortMax  int           `json:"port_max"`
	NextPort int           `json:"next_port"`
}

type BindingTestResult struct {
	OK    bool   `json:"ok"`
	Port  int    `json:"port"`
	Node  string `json:"node"`
	IP    string `json:"ip,omitempty"`
	Delay int    `json:"delay"`
	Error string `json:"error,omitempty"`
}

type SubscriptionItem struct {
	Name      string `json:"name"`
	URL       string `json:"url"`
	NodeCount int    `json:"node_count"`
	Path      string `json:"path"`
}

type ProxyHealth struct {
	Addr      string `json:"addr"`
	Node      string `json:"node,omitempty"`
	OK        *bool  `json:"ok,omitempty"`
	IP        string `json:"ip,omitempty"`
	Delay     int    `json:"delay,omitempty"`
	Error     string `json:"error,omitempty"`
	CheckedAt int64  `json:"checked_at,omitempty"`
}

type FreeNodesStatus struct {
	Enabled       bool                     `json:"enabled"`
	NodeCount     int                      `json:"node_count"`
	RegionMode    string                   `json:"region_mode"`
	Region        string                   `json:"region,omitempty"`
	RegionSummary map[string]int           `json:"region_summary"`
	UpdatedAt     int64                    `json:"updated_at,omitempty"`
	RegionOptions []freenodes.RegionOption `json:"region_options"`
}

type GatewayStatus struct {
	OK            bool                 `json:"ok"`
	Mode          string               `json:"mode"`
	SelectedNode  string               `json:"selected_node,omitempty"`
	SelectedGroup string               `json:"selected_group,omitempty"`
	NodeCount     int                  `json:"node_count"`
	Nodes         []NodeItem           `json:"nodes"`
	BindingCount  int                  `json:"binding_count"`
	Bindings      []BindingItem        `json:"bindings"`
	PortMin       int                  `json:"port_min"`
	PortMax       int                  `json:"port_max"`
	NextPort      int                  `json:"next_port"`
	ProxyAddress  string               `json:"proxy_address"`
	AuthRequired  bool                 `json:"auth_required"`
	Mihomo        mihomo.ProcessStatus `json:"mihomo"`
}

type DelayTestResult struct {
	OK      bool              `json:"ok"`
	Results map[string]int    `json:"results"`
	Healthy int               `json:"healthy"`
	Failed  int               `json:"failed"`
	Errors  map[string]string `json:"errors"`
	Message string            `json:"message"`
}

// NormalizeProxyURL canonicalizes socks5:// to socks5h:// for remote DNS resolution.
func NormalizeProxyURL(value string) string {
	addr := strings.TrimSpace(value)
	if len(addr) >= len("socks5://") && strings.EqualFold(addr[:len("socks5://")], "socks5://") {
		return "socks5h://" + addr[len("socks5://"):]
	}
	return addr
}

func defaultState() State {
	return State{
		Mode:             "load_balance",
		Groups:           map[string][]string{},
		Bindings:         map[string]BindingEntry{},
		SubscriptionURLs: map[string]string{},
		FreeNodes:        FreeNodesMeta{RegionSummary: map[string]int{}},
	}
}
