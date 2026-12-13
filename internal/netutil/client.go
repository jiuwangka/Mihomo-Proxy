package netutil

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

var (
	fakeIPPrefix      = netip.MustParsePrefix("198.18.0.0/15")
	alibabaMetaAddr   = netip.MustParseAddr("100.100.100.200")
	fallbackDNS       = []string{"1.1.1.1:53", "223.5.5.5:53", "8.8.8.8:53"}
)

// IsBlockedSSRFIP returns true for loopback, link-local / cloud metadata, and unspecified IPs.
func IsBlockedSSRFIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	return addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsUnspecified() ||
		addr.IsMulticast() ||
		addr == alibabaMetaAddr
}

// ValidateSafeExternalURL blocks SSRF against localhost, loopback, link-local, and cloud metadata endpoints.
func ValidateSafeExternalURL(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("无效订阅 URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return errors.New("订阅地址仅支持 http 或 https 协议")
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return errors.New("订阅地址缺少主机名")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || host == "metadata.google.internal" {
		return fmt.Errorf("出于安全限制，禁止访问本机或元数据地址 %q", host)
	}
	if ip := net.ParseIP(host); ip != nil && IsBlockedSSRFIP(ip) {
		return fmt.Errorf("出于安全限制，禁止访问环回或云元数据 IP %q", host)
	}
	return nil
}

// IsFakeIP returns true for loopback or RFC 2544 benchmark ranges commonly used by local proxy Fake-IP engines.
func IsFakeIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	return addr.IsLoopback() || fakeIPPrefix.Contains(addr)
}

// NewDialContext returns a DialContext that bypasses host Fake-IP DNS poisoning (e.g. 127.89.x.x / 198.18.x.x)
// by automatically re-resolving public hostnames against public DNS servers.
func NewDialContext(timeout time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return newDialContext(timeout, false)
}

func newDialContext(timeout time.Duration, blockSSRF bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return dialer.DialContext(ctx, network, addr)
		}
		if ip := net.ParseIP(host); ip != nil {
			if blockSSRF && IsBlockedSSRFIP(ip) {
				return nil, fmt.Errorf("出于安全限制，禁止连接目标 IP %s", ip.String())
			}
			return dialer.DialContext(ctx, network, addr)
		}
		if strings.EqualFold(host, "localhost") {
			if blockSSRF {
				return nil, errors.New("出于安全限制，禁止连接 localhost")
			}
			return dialer.DialContext(ctx, network, addr)
		}

		ips, lookupErr := net.DefaultResolver.LookupIP(ctx, "ip4", host)
		if lookupErr == nil && len(ips) > 0 && !allFakeIPs(ips) {
			var blocked bool
			for _, ip := range ips {
				if IsFakeIP(ip) {
					continue
				}
				if blockSSRF && IsBlockedSSRFIP(ip) {
					blocked = true
					continue
				}
				if conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port)); err == nil {
					return conn, nil
				}
			}
			if blocked {
				return nil, fmt.Errorf("目标域名 %s 解析为受限内网/元数据 IP，已拦截", host)
			}
		}

		// System DNS returned Fake-IPs or failed: resolve via public DNS servers directly.
		if resolved := lookupPublicDNS(ctx, host); len(resolved) > 0 {
			var lastErr error
			for _, ipStr := range resolved {
				if blockSSRF {
					if ip := net.ParseIP(ipStr); IsBlockedSSRFIP(ip) {
						lastErr = fmt.Errorf("目标域名 %s 解析为受限 IP %s，已拦截", host, ipStr)
						continue
					}
				}
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ipStr, port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			if lastErr != nil {
				return nil, lastErr
			}
		}
		if blockSSRF {
			return nil, fmt.Errorf("无法安全解析外部主机 %s", host)
		}
		return dialer.DialContext(ctx, network, addr)
	}
}

func allFakeIPs(ips []net.IP) bool {
	for _, ip := range ips {
		if !IsFakeIP(ip) {
			return false
		}
	}
	return true
}

func lookupPublicDNS(ctx context.Context, host string) []string {
	for _, dnsServer := range fallbackDNS {
		resolver := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				d := &net.Dialer{Timeout: 4 * time.Second}
				return d.DialContext(ctx, "udp", dnsServer)
			},
		}
		subCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		ips, err := resolver.LookupIP(subCtx, "ip4", host)
		cancel()
		if err != nil || len(ips) == 0 {
			continue
		}
		var out []string
		for _, ip := range ips {
			if !IsFakeIP(ip) {
				out = append(out, ip.String())
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return nil
}

// NewHTTPClient creates an HTTP client with optional HTTP/SOCKS5 proxy and anti-Fake-IP direct dialing.
func NewHTTPClient(proxyAddr string, timeout time.Duration) *http.Client {
	return newHTTPClient(proxyAddr, timeout, false)
}

// NewSafeHTTPClient creates an HTTP client that blocks SSRF against loopback and cloud metadata endpoints,
// including across HTTP redirects and DNS rebinding.
func NewSafeHTTPClient(proxyAddr string, timeout time.Duration) *http.Client {
	return newHTTPClient(proxyAddr, timeout, true)
}

func newHTTPClient(proxyAddr string, timeout time.Duration, blockSSRF bool) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = newDialContext(15*time.Second, blockSSRF)

	trimmed := strings.TrimSpace(proxyAddr)
	if trimmed != "" {
		if parsed, err := url.Parse(trimmed); err == nil {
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
				if dialer, err := proxy.SOCKS5("tcp", parsed.Host, auth, &net.Dialer{Timeout: timeout}); err == nil {
					tr.Proxy = nil
					if ctxDialer, ok := dialer.(proxy.ContextDialer); ok {
						tr.DialContext = ctxDialer.DialContext
					} else {
						tr.DialContext = func(_ context.Context, network, addr string) (net.Conn, error) {
							return dialer.Dial(network, addr)
						}
					}
				}
			}
		}
	}

	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}
	if blockSSRF {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("订阅重定向次数过多")
			}
			return ValidateSafeExternalURL(req.URL.String())
		}
	}
	return client
}
