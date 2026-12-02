// Package common provides shared time, proxy identity, HTTP, and Gotify helpers.
package common

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"regexp"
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

type regionRule struct {
	code    string
	pattern *regexp.Regexp
}

var regionRules = []regionRule{
	// Taiwan MUST precede CN/🇨🇳 so entries like "🇨🇳TW01" resolve to TW rather than CN.
	{code: "TW", pattern: regexp.MustCompile(`(?i)(🇹🇼|台湾|臺灣|台北|新北|台中|高雄|hinet|seednet|(?:^|[^a-z])tw(?:$|[^a-z]))`)},
	{code: "HK", pattern: regexp.MustCompile(`(?i)(🇭🇰|香港|hkt|hkbn|(?:^|[^a-z])hk(?:$|[^a-z]))`)},
	{code: "MO", pattern: regexp.MustCompile(`(?i)(🇲🇴|澳门|澳門|(?:^|[^a-z])mo(?:$|[^a-z]))`)},
	{code: "JP", pattern: regexp.MustCompile(`(?i)(🇯🇵|日本|东京|東京|大阪|(?:^|[^a-z])jp(?:$|[^a-z]))`)},
	{code: "SG", pattern: regexp.MustCompile(`(?i)(🇸🇬|新加坡|狮城|獅城|(?:^|[^a-z])sg(?:$|[^a-z]))`)},
	{code: "US", pattern: regexp.MustCompile(`(?i)(🇺🇸|美国|美國|洛杉矶|洛杉磯|圣何塞|聖何塞|凤凰城|鳳凰城|西雅图|西雅圖|纽约|紐約|芝加哥|达拉斯|達拉斯|硅谷|at&t|comcast|verizon|starlink|(?:^|[^a-z])us(?:$|[^a-z]))`)},
	{code: "GB", pattern: regexp.MustCompile(`(?i)(🇬🇧|英国|英國|伦敦|倫敦|(?:^|[^a-z])(?:uk|gb)(?:$|[^a-z]))`)},
	{code: "KR", pattern: regexp.MustCompile(`(?i)(🇰🇷|韩国|韓國|首尔|首爾|(?:^|[^a-z])kr(?:$|[^a-z]))`)},
	{code: "DE", pattern: regexp.MustCompile(`(?i)(🇩🇪|德国|德國|法兰克福|法蘭克福|(?:^|[^a-z])de(?:$|[^a-z]))`)},
	{code: "NL", pattern: regexp.MustCompile(`(?i)(🇳🇱|荷兰|荷蘭|阿姆斯特丹|(?:^|[^a-z])nl(?:$|[^a-z]))`)},
	{code: "FR", pattern: regexp.MustCompile(`(?i)(🇫🇷|法国|法國|巴黎|(?:^|[^a-z])fr(?:$|[^a-z]))`)},
	{code: "CA", pattern: regexp.MustCompile(`(?i)(🇨🇦|加拿大|多伦多|多倫多|温哥华|溫哥華|(?:^|[^a-z])ca(?:$|[^a-z]))`)},
	{code: "AU", pattern: regexp.MustCompile(`(?i)(🇦🇺|澳大利亚|澳洲|悉尼|墨尔本|(?:^|[^a-z])au(?:$|[^a-z]))`)},
	{code: "RU", pattern: regexp.MustCompile(`(?i)(🇷🇺|俄罗斯|俄羅斯|莫斯科|(?:^|[^a-z])ru(?:$|[^a-z]))`)},
	{code: "TR", pattern: regexp.MustCompile(`(?i)(🇹🇷|土耳其|(?:^|[^a-z])tr(?:$|[^a-z]))`)},
	{code: "NG", pattern: regexp.MustCompile(`(?i)(🇳🇬|尼日利亚|尼日利亞|(?:^|[^a-z])ng(?:$|[^a-z]))`)},
	{code: "PH", pattern: regexp.MustCompile(`(?i)(🇵🇭|菲律宾|菲律賓|(?:^|[^a-z])ph(?:$|[^a-z]))`)},
	{code: "MY", pattern: regexp.MustCompile(`(?i)(🇲🇾|马来西亚|馬來西亞|(?:^|[^a-z])my(?:$|[^a-z]))`)},
	{code: "IN", pattern: regexp.MustCompile(`(?i)(🇮🇳|印度|(?:^|[^a-z])in(?:$|[^a-z]))`)},
	{code: "TH", pattern: regexp.MustCompile(`(?i)(🇹🇭|泰国|泰國|(?:^|[^a-z])th(?:$|[^a-z]))`)},
	{code: "VN", pattern: regexp.MustCompile(`(?i)(🇻🇳|越南|(?:^|[^a-z])vn(?:$|[^a-z]))`)},
	{code: "ID", pattern: regexp.MustCompile(`(?i)(🇮🇩|印尼|(?:^|[^a-z])id(?:$|[^a-z]))`)},
	{code: "BR", pattern: regexp.MustCompile(`(?i)(🇧🇷|巴西|(?:^|[^a-z])br(?:$|[^a-z]))`)},
	{code: "AR", pattern: regexp.MustCompile(`(?i)(🇦🇷|阿根廷|(?:^|[^a-z])ar(?:$|[^a-z]))`)},
	{code: "CN", pattern: regexp.MustCompile(`(?i)(🇨🇳|中国|中國|大陆|大陸|(?:^|[^a-z])cn(?:$|[^a-z]))`)},
}

// InferRegionFromName parses an ISO-2 region code from a proxy display name as a fallback when cf_loc is absent.
func InferRegionFromName(name string) string {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return ""
	}
	for _, r := range regionRules {
		if r.pattern.MatchString(trimmed) {
			return r.code
		}
	}
	return ""
}

// ClassifyIPType classifies a proxy into residential, native, or datacenter using compiled name patterns.
func ClassifyIPType(name string, residentialRe, nativeRe *regexp.Regexp) string {
	if residentialRe != nil && residentialRe.MatchString(name) {
		return "residential"
	}
	if nativeRe != nil && nativeRe.MatchString(name) {
		return "native"
	}
	return "datacenter"
}
