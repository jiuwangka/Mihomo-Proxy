package mihomo

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const DefaultUserAgent = "mihomo-proxy/3.0"

// Client talks to Mihomo's external-controller REST API.
type Client struct {
	baseURL string
	secret  string
	http    *http.Client
}

func NewClient(baseURL, secret string) *Client {
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		secret:  strings.TrimSpace(secret),
		http:    &http.Client{Timeout: 25 * time.Second},
	}
}

func (c *Client) BaseURL() string {
	return c.baseURL
}

func (c *Client) do(ctx context.Context, method, path string, body any, timeout time.Duration) (int, []byte, error) {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		reader = bytes.NewReader(b)
	}
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", DefaultUserAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.secret != "" {
		req.Header.Set("Authorization", "Bearer "+c.secret)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return resp.StatusCode, data, err
}

func (c *Client) Version(ctx context.Context) (string, error) {
	status, data, err := c.do(ctx, http.MethodGet, "/version", nil, 5*time.Second)
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("mihomo /version HTTP %d", status)
	}
	var payload struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return "", err
	}
	return payload.Version, nil
}

func (c *Client) ReloadConfig(ctx context.Context, configPath string) error {
	status, data, err := c.do(ctx, http.MethodPut, "/configs?force=true", map[string]string{
		"path": configPath,
	}, 25*time.Second)
	if err != nil {
		return err
	}
	if status != http.StatusOK && status != http.StatusNoContent {
		return fmt.Errorf("mihomo reload HTTP %d: %s", status, strings.TrimSpace(string(data)))
	}
	return nil
}

func (c *Client) SelectProxy(ctx context.Context, group, node string) error {
	path := "/proxies/" + url.PathEscape(group)
	status, data, err := c.do(ctx, http.MethodPut, path, map[string]string{"name": node}, 15*time.Second)
	if err != nil {
		return err
	}
	if status != http.StatusOK && status != http.StatusNoContent {
		return fmt.Errorf("mihomo select HTTP %d: %s", status, strings.TrimSpace(string(data)))
	}
	return nil
}

func (c *Client) GetProviders(ctx context.Context) (map[string]any, error) {
	status, data, err := c.do(ctx, http.MethodGet, "/providers/proxies", nil, 10*time.Second)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("mihomo /providers/proxies HTTP %d", status)
	}
	var payload struct {
		Providers map[string]any `json:"providers"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, err
	}
	if payload.Providers == nil {
		return map[string]any{}, nil
	}
	return payload.Providers, nil
}

func (c *Client) ProviderHealthcheck(ctx context.Context, provider string) error {
	path := "/providers/proxies/" + url.PathEscape(provider) + "/healthcheck"
	status, _, err := c.do(ctx, http.MethodGet, path, nil, 20*time.Second)
	if err != nil {
		return err
	}
	if status != http.StatusOK && status != http.StatusNoContent {
		return fmt.Errorf("healthcheck HTTP %d", status)
	}
	return nil
}

func (c *Client) ProbeNodeDelay(ctx context.Context, provider, nodeName, checkURL string, timeoutMs int) (int, error) {
	q := url.Values{}
	q.Set("url", checkURL)
	q.Set("timeout", strconv.Itoa(timeoutMs))

	var path string
	if provider != "" && provider != "local" {
		path = "/providers/proxies/" + url.PathEscape(provider) + "/" + url.PathEscape(nodeName) + "/healthcheck?" + q.Encode()
	} else {
		path = "/proxies/" + url.PathEscape(nodeName) + "/delay?" + q.Encode()
	}

	httpTimeout := time.Duration(timeoutMs)*time.Millisecond + 5*time.Second
	status, data, err := c.do(ctx, http.MethodGet, path, nil, httpTimeout)
	if err != nil {
		return -1, err
	}
	if status != http.StatusOK {
		snippet := strings.TrimSpace(string(data))
		if len(snippet) > 160 {
			snippet = snippet[:160]
		}
		return -1, fmt.Errorf("HTTP %d: %s", status, snippet)
	}
	var payload struct {
		Delay int `json:"delay"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return -1, err
	}
	if payload.Delay <= 0 {
		return -1, fmt.Errorf("Mihomo 返回 delay=0，节点不可用或超时")
	}
	return payload.Delay, nil
}
