// Package controller implements Mihomo REST controller integration, hysteresis hot-switching, and fail-closed guards.
package controller

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jeblove/egress_guard/internal/common"
)

// ProxyInfo describes a proxy or proxy-group returned by Mihomo GET /proxies/<name>.
type ProxyInfo struct {
	Name string   `json:"name"`
	Type string   `json:"type"`
	Now  string   `json:"now"`
	All  []string `json:"all"`
}

// ConnectionMetadata holds optional connection metadata fields from Mihomo /connections.
type ConnectionMetadata struct {
	Network         string `json:"network"`
	Host            string `json:"host"`
	DestinationIP   string `json:"destinationIP"`
	DestinationPort string `json:"destinationPort"`
}

// ConnectionInfo represents an active connection entry from Mihomo GET /connections.
type ConnectionInfo struct {
	ID       string             `json:"id"`
	Chains   []string           `json:"chains"`
	Metadata ConnectionMetadata `json:"metadata"`
}

// RuleInfo represents a routing rule entry from Mihomo GET /rules.
type RuleInfo struct {
	Type    string `json:"type"`
	Payload string `json:"payload"`
	Proxy   string `json:"proxy"`
}

// Client abstracts Mihomo REST API operations for production and test usage.
type Client interface {
	GetProxy(name string) (*ProxyInfo, error)
	SelectProxy(groupName, proxyName string) error
	GetConnections() ([]ConnectionInfo, error)
	CloseConnection(id string) error
	RefreshProvider(providerName string) error
	GetRules() ([]RuleInfo, error)
}

// HTTPClient talks directly to a Mihomo external-controller HTTP endpoint.
type HTTPClient struct {
	baseURL    string
	secret     string
	httpClient *http.Client
}

// NewHTTPClient creates a direct HTTPClient targeting baseURL with optional Bearer secret.
func NewHTTPClient(baseURL, secret string, timeout time.Duration) *HTTPClient {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &HTTPClient{
		baseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		secret:     strings.TrimSpace(secret),
		httpClient: common.NewDirectHTTPClient(timeout),
	}
}

func (c *HTTPClient) doJSON(method, path string, reqBody any, out any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("marshal request %s %s: %w", method, path, err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequest(method, c.baseURL+path, bodyReader)
	if err != nil {
		return fmt.Errorf("build request %s %s: %w", method, path, err)
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.secret != "" {
		req.Header.Set("Authorization", "Bearer "+c.secret)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("controller request %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("read response %s %s: %w", method, path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("controller %s %s failed (status=%d): %s", method, path, resp.StatusCode, strings.TrimSpace(string(rawResp)))
	}

	if out != nil && len(bytes.TrimSpace(rawResp)) > 0 {
		if err := json.Unmarshal(rawResp, out); err != nil {
			return fmt.Errorf("decode response %s %s: %w", method, path, err)
		}
	}
	return nil
}

// GetProxy fetches a proxy or selector group state from Mihomo.
func (c *HTTPClient) GetProxy(name string) (*ProxyInfo, error) {
	var info ProxyInfo
	if err := c.doJSON(http.MethodGet, "/proxies/"+url.PathEscape(name), nil, &info); err != nil {
		return nil, err
	}
	return &info, nil
}

// SelectProxy sets the selected proxy for a selector group.
func (c *HTTPClient) SelectProxy(groupName, proxyName string) error {
	return c.doJSON(http.MethodPut, "/proxies/"+url.PathEscape(groupName), map[string]string{"name": proxyName}, nil)
}

// GetConnections lists currently tracked connections in Mihomo.
func (c *HTTPClient) GetConnections() ([]ConnectionInfo, error) {
	var payload struct {
		Connections []ConnectionInfo `json:"connections"`
	}
	if err := c.doJSON(http.MethodGet, "/connections", nil, &payload); err != nil {
		return nil, err
	}
	return payload.Connections, nil
}

// CloseConnection terminates an active Mihomo connection by ID.
func (c *HTTPClient) CloseConnection(id string) error {
	return c.doJSON(http.MethodDelete, "/connections/"+url.PathEscape(id), nil, nil)
}

// RefreshProvider triggers a zero-restart proxy-provider update via Mihomo API.
func (c *HTTPClient) RefreshProvider(providerName string) error {
	return c.doJSON(http.MethodPut, "/providers/proxies/"+url.PathEscape(providerName), nil, nil)
}

// GetRules lists active routing rules from Mihomo GET /rules.
func (c *HTTPClient) GetRules() ([]RuleInfo, error) {
	var payload struct {
		Rules []RuleInfo `json:"rules"`
	}
	if err := c.doJSON(http.MethodGet, "/rules", nil, &payload); err != nil {
		return nil, err
	}
	return payload.Rules, nil
}
