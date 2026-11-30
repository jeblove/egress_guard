// Package common provides shared time, proxy identity, HTTP, and Gotify helpers.
package common

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jeblove/egress_guard/internal/config"
)

// TimeLayout matches the SQLite and log timestamp format used across egress-guard.
const TimeLayout = "2006-01-02 15:04:05"

// UTC8 is the fixed UTC+8 timezone used for timestamps and logs.
var UTC8 = time.FixedZone("UTC+8", 8*3600)

// Proxy represents a ClashMeta proxy entry parsed from YAML.
type Proxy map[string]any

// NowUTC8 returns the current time in UTC+8.
func NowUTC8() time.Time {
	return time.Now().In(UTC8)
}

// NowUTC8Str returns the current UTC+8 time formatted as YYYY-MM-DD HH:MM:SS.
func NowUTC8Str() string {
	return NowUTC8().Format(TimeLayout)
}

// StringField extracts a string representation of a map field.
func StringField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch s := v.(type) {
	case string:
		return strings.TrimSpace(s)
	case int:
		return strconv.Itoa(s)
	case int64:
		return strconv.FormatInt(s, 10)
	case float64:
		return strconv.FormatInt(int64(s), 10)
	default:
		return strings.TrimSpace(fmt.Sprint(v))
	}
}

// ProxyName returns the proxy's name without trimming internal spaces.
func ProxyName(p Proxy) string {
	if p == nil {
		return ""
	}
	v, ok := p["name"]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

// ProxyServer returns the trimmed server host of a proxy.
func ProxyServer(p Proxy) string {
	return StringField(p, "server")
}

// ProxyPort returns the integer port of a proxy, or 0 if invalid/missing.
func ProxyPort(p Proxy) int {
	if p == nil {
		return 0
	}
	v, ok := p["port"]
	if !ok || v == nil {
		return 0
	}
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	case string:
		parsed, err := strconv.Atoi(strings.TrimSpace(n))
		if err == nil {
			return parsed
		}
		return 0
	default:
		parsed, err := strconv.Atoi(strings.TrimSpace(fmt.Sprint(v)))
		if err == nil {
			return parsed
		}
		return 0
	}
}

// ExtractWSHost extracts the WebSocket Host header from a ClashMeta proxy map.
func ExtractWSHost(p Proxy) string {
	if p == nil {
		return ""
	}
	wsOpts, ok := p["ws-opts"].(map[string]any)
	if !ok || wsOpts == nil {
		return ""
	}
	headers, ok := wsOpts["headers"].(map[string]any)
	if !ok || headers == nil {
		return ""
	}
	if h := StringField(headers, "Host"); h != "" {
		return h
	}
	return StringField(headers, "host")
}

// NodeKeyFromProxy builds a stable node identifier from server, port, and optional ws Host.
func NodeKeyFromProxy(p Proxy) string {
	server := ProxyServer(p)
	port := StringField(p, "port")
	base := server + ":" + port
	if wsHost := ExtractWSHost(p); wsHost != "" {
		return base + "|" + wsHost
	}
	return base
}

// NewDirectHTTPClient returns an http.Client that bypasses environment proxy variables.
func NewDirectHTTPClient(timeout time.Duration) *http.Client {
	transport := &http.Transport{
		Proxy: nil,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
	}
}

// SendGotify sends a notification to Gotify if enabled. Returns true on success.
func SendGotify(cfg *config.Config, title, message string, priority int) bool {
	if cfg == nil || !cfg.Gotify.Enabled {
		return false
	}
	baseURL := strings.TrimRight(cfg.Gotify.URL, "/")
	token := strings.TrimSpace(cfg.Gotify.Token)
	if baseURL == "" || token == "" || strings.HasPrefix(token, "<") {
		log.Printf("[WARNING] Gotify enabled but URL/token not configured")
		return false
	}

	endpoint := fmt.Sprintf("%s/message?token=%s", baseURL, token)
	timeout := time.Duration(cfg.Gotify.TimeoutSeconds * float64(time.Second))
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	payload, err := json.Marshal(map[string]any{
		"title":    title,
		"message":  message,
		"priority": priority,
	})
	if err != nil {
		log.Printf("[WARNING] Gotify notification marshal failed: %v", err)
		return false
	}

	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		log.Printf("[WARNING] Gotify notification request failed: %v", err)
		return false
	}
	req.Header.Set("Content-Type", "application/json")

	client := NewDirectHTTPClient(timeout)
	resp, err := client.Do(req)
	if err != nil {
		log.Printf("[WARNING] Gotify notification failed: %v", err)
		return false
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		log.Printf("[WARNING] Gotify notification failed: status %d", resp.StatusCode)
		return false
	}
	return true
}
