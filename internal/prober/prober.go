// Package prober manages the isolated mihomo sidecar and multi-dimensional geo-block and rate-limit probes.
package prober

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/jeblove/egress_guard/internal/common"
	"github.com/jeblove/egress_guard/internal/config"
	"github.com/jeblove/egress_guard/internal/state"
)

const (
	desktopUA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

	cfTraceURL   = "https://www.cloudflare.com/cdn-cgi/trace"
	geminiAPIURL = "https://generativelanguage.googleapis.com/v1beta/models"
	geminiWebURL = "https://gemini.google.com/app"
	googleWebURL = "https://www.google.com/"
	openAIAPIURL = "https://api.openai.com/v1/models"
	claudeAPIURL = "https://api.anthropic.com/v1/messages"
	claudeWebURL = "https://claude.ai"
	// aicodeConfigURL is the Antigravity "fetchConfig" endpoint, the same call the agy CLI
	// makes. Only an authenticated request reveals LOCATION_NOT_ELIGIBLE + detected_location.
	aicodeConfigURL = "https://aicode.googleapis.com/v1alpha:fetchConfig"
)

// ProbeOptions controls which checks and thresholds are executed for a single proxy probe.
type ProbeOptions struct {
	Timeout        time.Duration
	BlockedRegions map[string]struct{}
	CheckGemini    bool
	CheckOpenAI    bool
	CheckClaude    bool
	CheckIPIntel   bool
	CheckAICode    bool
	EndpointChecks []config.EndpointCheckConfig

	// Authenticated Antigravity location probe (optional).
	AICodeURL   string
	AICodeToken string

	// Optional endpoint URL overrides (primarily for testing).
	CFTraceURL     string
	GeminiAPIURL   string
	GeminiWebURL   string
	GoogleWebURL   string
	OpenAIURL      string
	ClaudeURL      string
	ClaudeWebURL   string
	IPIntelURL     string
	IPIntelTimeout time.Duration
}

// ProbeOptionsFromConfig builds ProbeOptions from application configuration.
func ProbeOptionsFromConfig(cfg *config.Config, timeout time.Duration, blockedRegions map[string]struct{}) ProbeOptions {
	if cfg == nil {
		return ProbeOptions{
			Timeout:        timeout,
			BlockedRegions: blockedRegions,
			CheckGemini:    true,
		}
	}
	return ProbeOptions{
		Timeout:        timeout,
		BlockedRegions: blockedRegions,
		CheckGemini:    cfg.CheckGeminiEnabled(),
		CheckOpenAI:    cfg.CheckOpenAIEnabled(),
		CheckClaude:    cfg.CheckClaudeEnabled(),
		CheckIPIntel:   cfg.CheckIPIntelEnabled(),
		IPIntelURL:     cfg.EffectiveIPIntelURL(),
		IPIntelTimeout: cfg.EffectiveIPIntelTimeout(),
		EndpointChecks: cfg.Probe.EndpointChecks,
	}
}

// LoadAICodeToken reads the agy OAuth token file and returns a still-valid access token.
// The file is written by the agy CLI (which also refreshes it on use), never by this process.
func LoadAICodeToken(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read aicode token: %w", err)
	}
	var wrapped struct {
		Token struct {
			AccessToken string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
			Expiry      string `json:"expiry"`
		} `json:"token"`
	}
	if err := json.Unmarshal(raw, &wrapped); err == nil && strings.TrimSpace(wrapped.Token.AccessToken) != "" {
		if exp := strings.TrimSpace(wrapped.Token.Expiry); exp != "" {
			if t, perr := time.Parse(time.RFC3339Nano, exp); perr == nil && time.Now().After(t.Add(-30*time.Second)) {
				return "", fmt.Errorf("aicode access token expired at %s", exp)
			}
		}
		return wrapped.Token.AccessToken, nil
	}
	if s := strings.TrimSpace(string(raw)); s != "" && !strings.HasPrefix(s, "{") {
		return s, nil
	}
	return "", errors.New("aicode token file has no access_token")
}

// AICodeTokenOptions controls loading and refreshing the agy OAuth access token.
type AICodeTokenOptions struct {
	TokenFile    string
	ClientID     string
	ClientSecret string
	OAuthURL     string
	OAuthProxy   string
	HTTPClient   *http.Client // optional override (tests)
}

type cachedAICodeToken struct {
	token     string
	expiresAt time.Time
}

var (
	aicodeTokenMu    sync.Mutex
	aicodeTokenCache = map[string]cachedAICodeToken{}
)

// LoadAICodeTokenWithRefresh returns a valid access token, refreshing it in memory when the
// token file's access token has expired and refresh credentials are configured.
func LoadAICodeTokenWithRefresh(opts AICodeTokenOptions) (string, error) {
	path := strings.TrimSpace(opts.TokenFile)
	if path == "" {
		return "", errors.New("aicode token_file is empty")
	}
	key := path + "|" + strings.TrimSpace(opts.ClientID)
	aicodeTokenMu.Lock()
	if ent, ok := aicodeTokenCache[key]; ok && time.Now().Before(ent.expiresAt) {
		aicodeTokenMu.Unlock()
		return ent.token, nil
	}
	aicodeTokenMu.Unlock()

	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read aicode token: %w", err)
	}
	var wrapped struct {
		Token struct {
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
			Expiry       string `json:"expiry"`
		} `json:"token"`
	}
	access, refresh := "", ""
	if err := json.Unmarshal(raw, &wrapped); err == nil {
		access = strings.TrimSpace(wrapped.Token.AccessToken)
		refresh = strings.TrimSpace(wrapped.Token.RefreshToken)
		if access != "" {
			if exp := strings.TrimSpace(wrapped.Token.Expiry); exp != "" {
				if t, perr := time.Parse(time.RFC3339Nano, exp); perr == nil && time.Now().Before(t.Add(-30*time.Second)) {
					aicodeTokenMu.Lock()
					aicodeTokenCache[key] = cachedAICodeToken{token: access, expiresAt: t.Add(-30 * time.Second)}
					aicodeTokenMu.Unlock()
					return access, nil
				}
			}
		}
	}
	if access != "" && refresh == "" {
		// No expiry information: use it as-is.
		return access, nil
	}
	if refresh == "" || strings.TrimSpace(opts.ClientID) == "" || strings.TrimSpace(opts.ClientSecret) == "" {
		return "", errors.New("aicode access token expired and refresh credentials are not configured")
	}
	token, expiresIn, rerr := refreshAICodeToken(opts, refresh)
	if rerr != nil {
		return "", rerr
	}
	ttl := time.Duration(expiresIn) * time.Second
	if ttl <= 0 {
		ttl = 50 * time.Minute
	}
	aicodeTokenMu.Lock()
	aicodeTokenCache[key] = cachedAICodeToken{token: token, expiresAt: time.Now().Add(ttl - time.Minute)}
	aicodeTokenMu.Unlock()
	return token, nil
}

// refreshAICodeToken exchanges a refresh token for a new access token.
func refreshAICodeToken(opts AICodeTokenOptions, refreshToken string) (string, int, error) {
	tokenURL := strings.TrimSpace(opts.OAuthURL)
	if tokenURL == "" {
		tokenURL = "https://oauth2.googleapis.com/token"
	}
	form := url.Values{
		"client_id":     {opts.ClientID},
		"client_secret": {opts.ClientSecret},
		"refresh_token": {refreshToken},
		"grant_type":    {"refresh_token"},
	}
	req, err := http.NewRequest(http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := opts.HTTPClient
	if client == nil {
		transport := &http.Transport{}
		if proxy := strings.TrimSpace(opts.OAuthProxy); proxy != "" {
			pu, perr := url.Parse(proxy)
			if perr != nil {
				return "", 0, fmt.Errorf("invalid oauth_proxy: %w", perr)
			}
			transport.Proxy = http.ProxyURL(pu)
		}
		client = &http.Client{Timeout: 15 * time.Second, Transport: transport}
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("refresh aicode token: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", 0, fmt.Errorf("refresh aicode token: HTTP%d %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var payload struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || strings.TrimSpace(payload.AccessToken) == "" {
		return "", 0, errors.New("refresh aicode token: response has no access_token")
	}
	return payload.AccessToken, payload.ExpiresIn, nil
}

// checkAICodeLocation requests the authenticated Antigravity config endpoint and reports
// whether Google considers the exit IP's location ineligible (e.g. "Detected location: CN").
func checkAICodeLocation(client *http.Client, targetURL, token string) (bool, string, error) {
	req, err := http.NewRequest(http.MethodGet, targetURL, nil)
	if err != nil {
		return false, "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", desktopUA)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return false, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return false, "", nil
	case resp.StatusCode == http.StatusUnauthorized:
		return false, "", errors.New("aicode auth failed: HTTP401 (token rejected)")
	case resp.StatusCode == http.StatusForbidden:
		blocked, loc := parseAICodeLocation(body)
		if !blocked {
			return false, "", fmt.Errorf("aicode HTTP403 without location marker")
		}
		return true, loc, nil
	default:
		return false, "", fmt.Errorf("aicode probe HTTP%d", resp.StatusCode)
	}
}

// parseAICodeLocation extracts the ineligible location from a fetchConfig 403 body.
func parseAICodeLocation(body []byte) (bool, string) {
	var payload struct {
		Error struct {
			Message string `json:"message"`
			Details []struct {
				Reason   string            `json:"reason"`
				Metadata map[string]string `json:"metadata"`
			} `json:"details"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &payload); err == nil {
		for _, d := range payload.Error.Details {
			if strings.EqualFold(d.Reason, "LOCATION_NOT_ELIGIBLE") || strings.EqualFold(d.Reason, "LOCATION_NOT_SUPPORTED") {
				if loc := strings.TrimSpace(d.Metadata["detected_location"]); loc != "" {
					return true, strings.ToUpper(loc)
				}
				return true, ""
			}
		}
	}
	lower := strings.ToLower(string(body))
	if strings.Contains(lower, "location_not_eligible") || strings.Contains(lower, "not eligible for this service") || strings.Contains(lower, "detected location") {
		return true, ""
	}
	return false, ""
}

// Sidecar defines the minimal interface used by guard to control a proxy sidecar.
type Sidecar interface {
	SlotCount() int
	SlotProxyURL(slot int) string
	SelectProxy(slot int, proxyName string) error
	Stop() error
}

// ParseCFTrace extracts (ip, loc) from a Cloudflare cdn-cgi/trace response.
func ParseCFTrace(text string) (string, string) {
	var ip, loc string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "ip=") {
			ip = strings.TrimSpace(strings.TrimPrefix(line, "ip="))
		} else if strings.HasPrefix(line, "loc=") {
			loc = strings.ToUpper(strings.TrimSpace(strings.TrimPrefix(line, "loc=")))
		}
	}
	return ip, loc
}

// CheckGeminiAPIBlocked returns true when Gemini API reports unsupported user location.
func CheckGeminiAPIBlocked(statusCode int, body string) bool {
	lower := strings.ToLower(body)
	if strings.Contains(lower, "user location is not supported for the api use") {
		return true
	}
	if (statusCode == http.StatusBadRequest || statusCode == http.StatusForbidden) &&
		strings.Contains(lower, "failed_precondition") &&
		strings.Contains(lower, "location") {
		return true
	}
	return false
}

// CheckGeminiWebBlocked returns a block reason if gemini.google.com indicates region unavailability.
func CheckGeminiWebBlocked(finalURL, body string) string {
	parsed, err := url.Parse(finalURL)
	if err == nil && strings.Contains(parsed.Host, "support.google.com") {
		return fmt.Sprintf("gemini_web_redirect:%s%s", parsed.Host, parsed.Path)
	}
	lower := strings.ToLower(body)
	markers := []string{
		"gemini isn't currently supported in your country",
		"gemini is not currently supported in your country",
		"not available in your country",
		"isn't available in your country",
	}
	for _, m := range markers {
		if strings.Contains(lower, m) {
			return "gemini_web_region_unavailable"
		}
	}
	return ""
}

// CheckGoogleWebRedirect returns a block reason if www.google.com redirects to google.cn or google.com.hk.
func CheckGoogleWebRedirect(finalURL string) string {
	parsed, err := url.Parse(finalURL)
	if err != nil {
		return ""
	}
	host := strings.ToLower(parsed.Host)
	if strings.HasSuffix(host, "google.cn") || strings.HasSuffix(host, "google.com.hk") {
		return "google_redirect:" + host
	}
	return ""
}

// CheckGoogleSorry returns true when Google redirects to an automated sorry/rate-limit page.
func CheckGoogleSorry(finalURL string) bool {
	parsed, err := url.Parse(finalURL)
	if err != nil {
		return false
	}
	host := strings.ToLower(parsed.Host)
	return strings.HasPrefix(host, "sorry.google.") || strings.Contains(strings.ToLower(parsed.Path), "/sorry")
}

func isRateLimitStatus(code int) bool {
	return code == http.StatusTooManyRequests || code == http.StatusServiceUnavailable
}

func intInSlice(target int, list []int) bool {
	for _, v := range list {
		if v == target {
			return true
		}
	}
	return false
}

func containsAnyFold(haystack string, needles []string) string {
	lower := strings.ToLower(haystack)
	for _, n := range needles {
		trimmed := strings.TrimSpace(n)
		if trimmed != "" && strings.Contains(lower, strings.ToLower(trimmed)) {
			return trimmed
		}
	}
	return ""
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// MihomoSidecar runs an isolated mihomo instance with N independent listener slots for concurrent probing.
type MihomoSidecar struct {
	binaryPath     string
	workDir        string
	proxies        []common.Proxy
	mixedPort      int
	controllerPort int
	concurrency    int
	startupTimeout time.Duration

	cmd           *exec.Cmd
	output        *lockedBuffer
	waitCh        chan error
	alive         atomic.Bool
	controllerURL string
	httpClient    *http.Client
}

// NewMihomoSidecar creates a new MihomoSidecar instance.
func NewMihomoSidecar(
	binaryPath string,
	workDir string,
	proxies []common.Proxy,
	mixedPort int,
	controllerPort int,
	concurrency int,
	startupTimeout time.Duration,
) *MihomoSidecar {
	if concurrency < 1 {
		concurrency = 1
	}
	return &MihomoSidecar{
		binaryPath:     binaryPath,
		workDir:        workDir,
		proxies:        proxies,
		mixedPort:      mixedPort,
		controllerPort: controllerPort,
		concurrency:    concurrency,
		startupTimeout: startupTimeout,
		controllerURL:  fmt.Sprintf("http://127.0.0.1:%d", controllerPort),
		httpClient:     common.NewDirectHTTPClient(5 * time.Second),
	}
}

// SlotCount returns the number of concurrent proxy listener slots.
func (m *MihomoSidecar) SlotCount() int {
	return m.concurrency
}

// SlotProxyURL returns the local mixed-port HTTP proxy URL for the given worker slot.
func (m *MihomoSidecar) SlotProxyURL(slot int) string {
	return fmt.Sprintf("http://127.0.0.1:%d", m.mixedPort+slot)
}

func dedupeProxiesByName(proxies []common.Proxy) ([]common.Proxy, []string) {
	seen := make(map[string]struct{}, len(proxies))
	uniqueProxies := make([]common.Proxy, 0, len(proxies))
	proxyNames := make([]string, 0, len(proxies))
	for _, p := range proxies {
		name := common.ProxyName(p)
		if name == "" {
			continue
		}
		if _, exists := seen[name]; exists {
			continue
		}
		seen[name] = struct{}{}
		uniqueProxies = append(uniqueProxies, p)
		proxyNames = append(proxyNames, name)
	}
	return uniqueProxies, proxyNames
}

// Start writes the temporary mihomo config, launches the process, and waits for the controller API.
func (m *MihomoSidecar) Start() error {
	if _, err := os.Stat(m.binaryPath); err != nil {
		return fmt.Errorf("mihomo binary not found: %s (%w)", m.binaryPath, err)
	}
	if err := os.MkdirAll(m.workDir, 0o755); err != nil {
		return fmt.Errorf("create mihomo work dir: %w", err)
	}

	uniqueProxies, proxyNames := dedupeProxiesByName(m.proxies)

	groups := make([]map[string]any, 0, m.concurrency)
	listeners := make([]map[string]any, 0, m.concurrency)
	for i := 0; i < m.concurrency; i++ {
		groupName := fmt.Sprintf("worker-%d", i)
		groups = append(groups, map[string]any{
			"name":    groupName,
			"type":    "select",
			"proxies": proxyNames,
		})
		listeners = append(listeners, map[string]any{
			"name":   fmt.Sprintf("slot-%d", i),
			"type":   "mixed",
			"listen": "127.0.0.1",
			"port":   m.mixedPort + i,
			"proxy":  groupName,
		})
	}

	cfg := map[string]any{
		"allow-lan":           false,
		"mode":                "rule",
		"log-level":           "warning",
		"ipv6":                false,
		"external-controller": fmt.Sprintf("127.0.0.1:%d", m.controllerPort),
		"proxies":             uniqueProxies,
		"proxy-groups":        groups,
		"listeners":           listeners,
	}
	rawCfg, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshal mihomo config: %w", err)
	}
	cfgPath := filepath.Join(m.workDir, "config.yaml")
	if err := os.WriteFile(cfgPath, rawCfg, 0o644); err != nil {
		return fmt.Errorf("write mihomo config %s: %w", cfgPath, err)
	}

	m.output = &lockedBuffer{}
	cmd := exec.Command(m.binaryPath, "-d", m.workDir, "-f", cfgPath)
	cmd.Stdout = m.output
	cmd.Stderr = m.output
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start mihomo: %w", err)
	}
	m.cmd = cmd
	m.waitCh = make(chan error, 1)
	m.alive.Store(true)
	go func() {
		err := cmd.Wait()
		m.alive.Store(false)
		m.waitCh <- err
	}()

	deadline := time.Now().Add(m.startupTimeout)
	pollClient := common.NewDirectHTTPClient(1 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-m.waitCh:
			m.cmd = nil
			return fmt.Errorf("mihomo exited prematurely (%v): %s", err, strings.TrimSpace(m.output.String()))
		default:
		}

		resp, err := pollClient.Get(m.controllerURL + "/version")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		time.Sleep(200 * time.Millisecond)
	}

	_ = m.Stop()
	return fmt.Errorf("mihomo controller did not become ready within %v", m.startupTimeout)
}

// Alive reports whether the managed mihomo process is still running.
func (m *MihomoSidecar) Alive() bool {
	return m != nil && m.alive.Load()
}

// Stop terminates the mihomo sidecar process gracefully, falling back to SIGKILL.
func (m *MihomoSidecar) Stop() error {
	if m == nil {
		return nil
	}
	m.alive.Store(false)
	if m.cmd == nil || m.cmd.Process == nil {
		return nil
	}
	_ = m.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-m.waitCh:
	case <-time.After(5 * time.Second):
		_ = m.cmd.Process.Kill()
		select {
		case <-m.waitCh:
		case <-time.After(3 * time.Second):
		}
	}
	m.cmd = nil
	return nil
}

// SelectProxy switches the worker slot's selector group to the specified proxy name.
func (m *MihomoSidecar) SelectProxy(slot int, proxyName string) error {
	groupName := fmt.Sprintf("worker-%d", slot)
	body, err := json.Marshal(map[string]string{"name": proxyName})
	if err != nil {
		return fmt.Errorf("marshal select proxy: %w", err)
	}
	endpoint := fmt.Sprintf("%s/proxies/%s", m.controllerURL, url.PathEscape(groupName))
	req, err := http.NewRequest(http.MethodPut, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build select proxy request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("select proxy %s: %w", proxyName, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("select proxy %s failed (status=%d): %s", proxyName, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

func doProbeRequestWithHeaders(client *http.Client, method, targetURL string, maxBytes int64) (int, string, http.Header, string, error) {
	if method == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequest(method, targetURL, nil)
	if err != nil {
		return 0, "", nil, "", err
	}
	req.Header.Set("User-Agent", desktopUA)
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")

	resp, err := client.Do(req)
	if err != nil {
		return 0, "", nil, "", err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	if err != nil {
		return resp.StatusCode, resp.Request.URL.String(), resp.Header, "", err
	}
	return resp.StatusCode, resp.Request.URL.String(), resp.Header, string(raw), nil
}

func doProbeRequest(client *http.Client, method, targetURL string, maxBytes int64) (int, string, string, error) {
	status, finalURL, _, body, err := doProbeRequestWithHeaders(client, method, targetURL, maxBytes)
	return status, finalURL, body, err
}

func doProbeGet(client *http.Client, targetURL string) (int, string, string, error) {
	return doProbeRequest(client, http.MethodGet, targetURL, 2<<20)
}

func classifyNetworkErr(err error) string {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "network_error:Timeout"
	}
	return "network_error:ConnectError"
}

func probeOpenAI(client *http.Client, targetURL string) string {
	status, _, body, err := doProbeRequest(client, http.MethodGet, targetURL, 64<<10)
	if err != nil {
		return "TEMP_ERROR"
	}
	if status == http.StatusUnauthorized || (status >= 200 && status < 300) {
		return "OK"
	}
	if isRateLimitStatus(status) {
		return "RATE_LIMITED"
	}
	if status == http.StatusUnavailableForLegalReasons {
		return "BLOCKED"
	}
	if status == http.StatusForbidden {
		if containsAnyFold(body, []string{"unsupported_country_region_territory", "not available in your country", "country, region, or territory not supported", "region not supported"}) != "" {
			return "BLOCKED"
		}
		return "TEMP_ERROR"
	}
	return "TEMP_ERROR"
}

func probeClaude(client *http.Client, targetURL string) string {
	status, _, body, err := doProbeRequest(client, http.MethodGet, targetURL, 64<<10)
	if err != nil {
		return "TEMP_ERROR"
	}
	if status == http.StatusUnauthorized || status == http.StatusBadRequest || status == http.StatusMethodNotAllowed || (status >= 200 && status < 300) {
		return "OK"
	}
	if isRateLimitStatus(status) {
		return "RATE_LIMITED"
	}
	if status == http.StatusUnavailableForLegalReasons {
		return "BLOCKED"
	}
	if status == http.StatusForbidden {
		if containsAnyFold(body, []string{"not available in your country", "country, region", "region is not supported", "unavailable in your region"}) != "" {
			return "BLOCKED"
		}
		return "TEMP_ERROR"
	}
	return "TEMP_ERROR"
}

func probeClaudeWeb(client *http.Client, targetURL string) string {
	status, finalURL, headers, body, err := doProbeRequestWithHeaders(client, http.MethodGet, targetURL, 64<<10)
	if err != nil {
		return "TEMP_ERROR"
	}
	if isRateLimitStatus(status) {
		return "RATE_LIMITED"
	}
	if status == http.StatusUnavailableForLegalReasons {
		return "BLOCKED"
	}
	if containsAnyFold(finalURL, []string{"app-unavailable", "unavailable"}) != "" ||
		containsAnyFold(body, []string{"not available in your country", "country, region", "region is not supported", "unavailable in your region", "app-unavailable"}) != "" {
		return "BLOCKED"
	}
	if headers != nil && strings.EqualFold(strings.TrimSpace(headers.Get("cf-mitigated")), "challenge") {
		return "CHALLENGE"
	}
	if status == http.StatusForbidden {
		if containsAnyFold(body, []string{"just a moment", "attention required", "sorry, you have been blocked", "cf-chl-", "enable javascript and cookies to continue"}) != "" {
			return "CHALLENGE"
		}
		return "CHALLENGE"
	}
	if status >= 200 && status < 400 {
		return "OK"
	}
	return "TEMP_ERROR"
}

func mergeClaudeStatus(apiStatus, webStatus string) string {
	if webStatus == "" {
		return apiStatus
	}
	rank := func(s string) int {
		switch s {
		case "BLOCKED":
			return 5
		case "RATE_LIMITED":
			return 4
		case "CHALLENGE":
			return 3
		case "TEMP_ERROR":
			return 2
		case "OK":
			return 1
		default:
			return 2
		}
	}
	if rank(webStatus) > rank(apiStatus) {
		return webStatus
	}
	return apiStatus
}

type ipIntelCacheEntry struct {
	ipType    string
	expiresAt time.Time
}

var (
	ipIntelMu    sync.RWMutex
	ipIntelCache = make(map[string]ipIntelCacheEntry)
)

var datacenterASNKeywords = []string{
	"amazon", "aws", "google cloud", "microsoft", "azure", "digitalocean",
	"linode", "akamai", "vultr", "hetzner", "ovh", "oracle", "cloudflare",
	"datacenter", "data center", "hosting", "colocation", "alibaba", "aliyun",
	"tencent", "choopa", "contabo", "scaleway", "fly.io", "leaseweb", "m247",
	"quadranet", "psychz", "zenlayer", "racknerd", "hostinger", "kamatera",
	"upcloud", "fastly", "server", "vps",
}

func classifyIPIntelJSON(raw string) string {
	var payload struct {
		Status     string `json:"status"`
		Success    *bool  `json:"success"`
		ISP        string `json:"isp"`
		Org        string `json:"org"`
		AS         string `json:"as"`
		Hosting    bool   `json:"hosting"`
		Proxy      bool   `json:"proxy"`
		Connection struct {
			ISP  string `json:"isp"`
			Org  string `json:"org"`
			Type string `json:"type"`
		} `json:"connection"`
		Security struct {
			Hosting bool `json:"hosting"`
			Proxy   bool `json:"proxy"`
			VPN     bool `json:"vpn"`
		} `json:"security"`
	}
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return ""
	}
	if payload.Success != nil && !*payload.Success {
		return ""
	}
	if payload.Status != "" && !strings.EqualFold(payload.Status, "success") {
		return ""
	}
	if payload.Hosting || payload.Proxy || payload.Security.Hosting || payload.Security.Proxy || payload.Security.VPN {
		return "datacenter"
	}
	combined := strings.ToLower(strings.Join([]string{
		payload.ISP, payload.Org, payload.AS,
		payload.Connection.ISP, payload.Connection.Org, payload.Connection.Type,
	}, " "))
	for _, kw := range datacenterASNKeywords {
		if strings.Contains(combined, kw) {
			return "datacenter"
		}
	}
	connType := strings.ToLower(strings.TrimSpace(payload.Connection.Type))
	if connType == "isp" || connType == "residential" {
		return "residential"
	}
	return ""
}

func lookupIPIntel(client *http.Client, exitIP, urlTemplate string) string {
	ip := strings.TrimSpace(exitIP)
	tpl := strings.TrimSpace(urlTemplate)
	if ip == "" || tpl == "" {
		return ""
	}
	cacheKey := tpl + "|" + ip
	now := time.Now()
	ipIntelMu.RLock()
	if ent, ok := ipIntelCache[cacheKey]; ok && now.Before(ent.expiresAt) {
		ipIntelMu.RUnlock()
		return ent.ipType
	}
	ipIntelMu.RUnlock()

	targetURL := tpl
	if strings.Contains(tpl, "%s") {
		targetURL = fmt.Sprintf(tpl, url.PathEscape(ip))
	}
	status, _, body, err := doProbeRequest(client, http.MethodGet, targetURL, 64<<10)
	if err != nil || status < 200 || status >= 300 {
		return ""
	}
	ipType := classifyIPIntelJSON(body)
	if ipType != "" {
		ipIntelMu.Lock()
		ipIntelCache[cacheKey] = ipIntelCacheEntry{ipType: ipType, expiresAt: now.Add(6 * time.Hour)}
		ipIntelMu.Unlock()
	}
	return ipType
}

// ProbeViaProxy runs the default geo-block probe through the given HTTP proxy URL.
func ProbeViaProxy(proxyURL string, timeout time.Duration, blockedRegions map[string]struct{}) state.ProbeOutcome {
	return ProbeViaProxyWithConfig(proxyURL, ProbeOptions{
		Timeout:        timeout,
		BlockedRegions: blockedRegions,
		CheckGemini:    true,
	})
}

// ProbeViaProxyWithConfig runs multi-dimensional geo-block, rate-limit, and per-service probes via proxyURL.
func ProbeViaProxyWithConfig(proxyURL string, opts ProbeOptions) state.ProbeOutcome {
	parsedProxy, err := url.Parse(proxyURL)
	if err != nil {
		return state.ProbeOutcome{Result: "TEMP_ERROR", Reason: "network_error:InvalidProxyURL"}
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	transport := &http.Transport{
		Proxy: http.ProxyURL(parsedProxy),
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			req.Header.Set("User-Agent", desktopUA)
			req.Header.Set("Accept-Language", "en-US,en;q=0.9")
			return nil
		},
	}

	traceURL := opts.CFTraceURL
	if traceURL == "" {
		traceURL = cfTraceURL
	}
	gemAPI := opts.GeminiAPIURL
	if gemAPI == "" {
		gemAPI = geminiAPIURL
	}
	gemWeb := opts.GeminiWebURL
	if gemWeb == "" {
		gemWeb = geminiWebURL
	}
	gooWeb := opts.GoogleWebURL
	if gooWeb == "" {
		gooWeb = googleWebURL
	}
	oaURL := opts.OpenAIURL
	if oaURL == "" {
		oaURL = openAIAPIURL
	}
	clURL := opts.ClaudeURL
	if clURL == "" {
		clURL = claudeAPIURL
	}
	clWebURL := opts.ClaudeWebURL
	if clWebURL == "" && opts.ClaudeURL == "" {
		clWebURL = claudeWebURL
	}

	var exitIP, cfLoc string
	var latencyMS, targetLatencyMS int
	serviceStatus := make(map[string]string)
	var rateLimitReason string

	// 1. Cloudflare trace: real exit IP + region code (loc) + round-trip latency
	cfStart := time.Now()
	status, _, body, err := doProbeGet(client, traceURL)
	latencyMS = int(time.Since(cfStart).Milliseconds())
	if err != nil {
		return state.ProbeOutcome{Result: "TEMP_ERROR", ExitIP: exitIP, CFLoc: cfLoc, Reason: classifyNetworkErr(err)}
	}
	if status < 200 || status >= 300 {
		return state.ProbeOutcome{Result: "TEMP_ERROR", ExitIP: exitIP, CFLoc: cfLoc, Reason: fmt.Sprintf("network_error:HTTP%d", status), LatencyMS: latencyMS}
	}
	exitIP, cfLoc = ParseCFTrace(body)
	if cfLoc != "" {
		if _, blocked := opts.BlockedRegions[cfLoc]; blocked {
			return state.ProbeOutcome{
				Result:    "BLOCKED_GEO",
				ExitIP:    exitIP,
				CFLoc:     cfLoc,
				Reason:    "cf_trace_loc:" + cfLoc,
				LatencyMS: latencyMS,
			}
		}
	}

	// 2. Gemini / Google geo-block & rate-limit checks
	if opts.CheckGemini {
		gemStatus := "OK"
		apiStart := time.Now()
		status, _, body, err = doProbeGet(client, gemAPI)
		targetLatencyMS = int(time.Since(apiStart).Milliseconds())
		if err != nil {
			return state.ProbeOutcome{
				Result:          "TEMP_ERROR",
				ExitIP:          exitIP,
				CFLoc:           cfLoc,
				Reason:          classifyNetworkErr(err),
				LatencyMS:       latencyMS,
				TargetLatencyMS: targetLatencyMS,
			}
		}
		if CheckGeminiAPIBlocked(status, body) {
			serviceStatus["gemini"] = "BLOCKED"
			return state.ProbeOutcome{
				Result:          "BLOCKED_GEO",
				ExitIP:          exitIP,
				CFLoc:           cfLoc,
				Reason:          "gemini_api_location_unsupported",
				LatencyMS:       latencyMS,
				TargetLatencyMS: targetLatencyMS,
				ServiceStatus:   serviceStatus,
			}
		}
		if isRateLimitStatus(status) {
			gemStatus = "RATE_LIMITED"
			if rateLimitReason == "" {
				rateLimitReason = fmt.Sprintf("rate_limited:gemini_api:HTTP%d", status)
			}
		}

		status, finalURL, body, err := doProbeGet(client, gemWeb)
		if err != nil {
			return state.ProbeOutcome{
				Result:          "TEMP_ERROR",
				ExitIP:          exitIP,
				CFLoc:           cfLoc,
				Reason:          classifyNetworkErr(err),
				LatencyMS:       latencyMS,
				TargetLatencyMS: targetLatencyMS,
			}
		}
		if gemReason := CheckGeminiWebBlocked(finalURL, body); gemReason != "" {
			serviceStatus["gemini"] = "BLOCKED"
			return state.ProbeOutcome{
				Result:          "BLOCKED_GEO",
				ExitIP:          exitIP,
				CFLoc:           cfLoc,
				Reason:          gemReason,
				LatencyMS:       latencyMS,
				TargetLatencyMS: targetLatencyMS,
				ServiceStatus:   serviceStatus,
			}
		}
		if isRateLimitStatus(status) {
			gemStatus = "RATE_LIMITED"
			if rateLimitReason == "" {
				rateLimitReason = fmt.Sprintf("rate_limited:gemini_web:HTTP%d", status)
			}
		}

		status, finalURL, _, err = doProbeGet(client, gooWeb)
		if err != nil {
			return state.ProbeOutcome{
				Result:          "TEMP_ERROR",
				ExitIP:          exitIP,
				CFLoc:           cfLoc,
				Reason:          classifyNetworkErr(err),
				LatencyMS:       latencyMS,
				TargetLatencyMS: targetLatencyMS,
			}
		}
		if gooReason := CheckGoogleWebRedirect(finalURL); gooReason != "" {
			serviceStatus["gemini"] = "BLOCKED"
			return state.ProbeOutcome{
				Result:          "BLOCKED_GEO",
				ExitIP:          exitIP,
				CFLoc:           cfLoc,
				Reason:          gooReason,
				LatencyMS:       latencyMS,
				TargetLatencyMS: targetLatencyMS,
				ServiceStatus:   serviceStatus,
			}
		}
		if isRateLimitStatus(status) || CheckGoogleSorry(finalURL) {
			gemStatus = "RATE_LIMITED"
			if rateLimitReason == "" {
				if CheckGoogleSorry(finalURL) {
					rateLimitReason = "rate_limited:google_sorry"
				} else {
					rateLimitReason = fmt.Sprintf("rate_limited:google_web:HTTP%d", status)
				}
			}
		}
		serviceStatus["gemini"] = gemStatus
	}

	// 3. Configurable endpoint checks (e.g., jetski-webchannel.googleapis.com 429/503 detection)
	for _, ep := range opts.EndpointChecks {
		if !ep.IsEnabled() || strings.TrimSpace(ep.URL) == "" {
			continue
		}
		epName := strings.TrimSpace(ep.Name)
		if epName == "" {
			epName = ep.URL
		}
		epStart := time.Now()
		status, _, epBody, err := doProbeRequest(client, ep.Method, ep.URL, 64<<10)
		epElapsed := int(time.Since(epStart).Milliseconds())
		if targetLatencyMS == 0 {
			targetLatencyMS = epElapsed
		}
		if err != nil {
			return state.ProbeOutcome{
				Result:          "TEMP_ERROR",
				ExitIP:          exitIP,
				CFLoc:           cfLoc,
				Reason:          classifyNetworkErr(err),
				LatencyMS:       latencyMS,
				TargetLatencyMS: targetLatencyMS,
				ServiceStatus:   serviceStatus,
			}
		}
		rlStatuses := ep.RateLimitStatuses
		if len(rlStatuses) == 0 {
			rlStatuses = []int{http.StatusTooManyRequests, http.StatusServiceUnavailable}
		}
		if intInSlice(status, rlStatuses) {
			serviceStatus[epName] = "RATE_LIMITED"
			if rateLimitReason == "" {
				rateLimitReason = fmt.Sprintf("rate_limited:%s:HTTP%d", epName, status)
			}
			continue
		}
		if intInSlice(status, ep.BlockedStatuses) || containsAnyFold(epBody, ep.BodyBlockMarkers) != "" || CheckGeminiAPIBlocked(status, epBody) {
			serviceStatus[epName] = "BLOCKED"
			return state.ProbeOutcome{
				Result:          "BLOCKED_GEO",
				ExitIP:          exitIP,
				CFLoc:           cfLoc,
				Reason:          "endpoint_blocked:" + epName,
				LatencyMS:       latencyMS,
				TargetLatencyMS: targetLatencyMS,
				ServiceStatus:   serviceStatus,
			}
		}
		serviceStatus[epName] = "OK"
	}

	// 3.5 Optional authenticated Antigravity (AI Code) location probe. Anonymous Google
	// endpoints stop at 401, so this is the only way to detect "anonymous OK, authenticated blocked".
	if opts.CheckAICode && opts.AICodeToken != "" {
		aicodeURL := strings.TrimSpace(opts.AICodeURL)
		if aicodeURL == "" {
			aicodeURL = aicodeConfigURL
		}
		blocked, loc, aerr := checkAICodeLocation(client, aicodeURL, opts.AICodeToken)
		if aerr != nil {
			serviceStatus["aicode"] = "UNKNOWN"
		} else if blocked {
			serviceStatus["aicode"] = "BLOCKED"
			reason := "aicode_location_unsupported"
			if loc != "" {
				reason = "aicode_location:" + loc
			}
			return state.ProbeOutcome{
				Result:          "BLOCKED_GEO",
				ExitIP:          exitIP,
				CFLoc:           cfLoc,
				Reason:          reason,
				LatencyMS:       latencyMS,
				TargetLatencyMS: targetLatencyMS,
				ServiceStatus:   serviceStatus,
			}
		} else {
			serviceStatus["aicode"] = "OK"
		}
	}

	// 4. Optional OpenAI / Claude passive status checks
	if opts.CheckOpenAI {
		serviceStatus["openai"] = probeOpenAI(client, oaURL)
	}
	if opts.CheckClaude {
		clAPI := probeClaude(client, clURL)
		serviceStatus["claude_api"] = clAPI
		clWeb := ""
		if clWebURL != "" {
			clWeb = probeClaudeWeb(client, clWebURL)
			serviceStatus["claude_web"] = clWeb
		}
		serviceStatus["claude"] = mergeClaudeStatus(clAPI, clWeb)
	}

	if rateLimitReason != "" {
		return state.ProbeOutcome{
			Result:          "RATE_LIMITED",
			ExitIP:          exitIP,
			CFLoc:           cfLoc,
			Reason:          rateLimitReason,
			RateLimitReason: rateLimitReason,
			LatencyMS:       latencyMS,
			TargetLatencyMS: targetLatencyMS,
			ServiceStatus:   serviceStatus,
		}
	}

	// If Gemini check is disabled and user explicitly probes OpenAI/Claude only, reflect their block/rate-limit state.
	if !opts.CheckGemini {
		for _, svc := range []string{"claude", "openai"} {
			st := serviceStatus[svc]
			if st == "BLOCKED" {
				return state.ProbeOutcome{
					Result:          "BLOCKED_GEO",
					ExitIP:          exitIP,
					CFLoc:           cfLoc,
					Reason:          svc + "_region_blocked",
					LatencyMS:       latencyMS,
					TargetLatencyMS: targetLatencyMS,
					ServiceStatus:   serviceStatus,
				}
			}
			if st == "RATE_LIMITED" {
				rl := "rate_limited:" + svc
				return state.ProbeOutcome{
					Result:          "RATE_LIMITED",
					ExitIP:          exitIP,
					CFLoc:           cfLoc,
					Reason:          rl,
					RateLimitReason: rl,
					LatencyMS:       latencyMS,
					TargetLatencyMS: targetLatencyMS,
					ServiceStatus:   serviceStatus,
				}
			}
		}
	}

	if len(serviceStatus) == 0 {
		serviceStatus = nil
	}
	var observedIPType string
	if opts.CheckIPIntel && exitIP != "" {
		intelClient := client
		if opts.IPIntelTimeout > 0 && opts.IPIntelTimeout != timeout {
			intelClient = &http.Client{Timeout: opts.IPIntelTimeout, Transport: transport}
		}
		tpl := opts.IPIntelURL
		if tpl == "" {
			tpl = "https://ipwho.is/%s"
		}
		observedIPType = lookupIPIntel(intelClient, exitIP, tpl)
	}
	return state.ProbeOutcome{
		Result:          "OK",
		ExitIP:          exitIP,
		CFLoc:           cfLoc,
		Reason:          "",
		LatencyMS:       latencyMS,
		TargetLatencyMS: targetLatencyMS,
		ServiceStatus:   serviceStatus,
		ObservedIPType:  observedIPType,
	}
}
