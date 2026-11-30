// Package prober manages the isolated mihomo sidecar and multi-dimensional geo-block probes.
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
	"syscall"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/jeblove/egress_guard/internal/common"
	"github.com/jeblove/egress_guard/internal/state"
)

const (
	desktopUA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

	cfTraceURL   = "https://www.cloudflare.com/cdn-cgi/trace"
	geminiAPIURL = "https://generativelanguage.googleapis.com/v1beta/models"
	geminiWebURL = "https://gemini.google.com/app"
	googleWebURL = "https://www.google.com/"
)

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

// Start writes the temporary mihomo config, launches the process, and waits for the controller API.
func (m *MihomoSidecar) Start() error {
	if _, err := os.Stat(m.binaryPath); err != nil {
		return fmt.Errorf("mihomo binary not found: %s (%w)", m.binaryPath, err)
	}
	if err := os.MkdirAll(m.workDir, 0o755); err != nil {
		return fmt.Errorf("create mihomo work dir: %w", err)
	}

	proxyNames := make([]string, 0, len(m.proxies))
	for _, p := range m.proxies {
		if name := common.ProxyName(p); name != "" {
			proxyNames = append(proxyNames, name)
		}
	}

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
		"proxies":             m.proxies,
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
	go func() {
		m.waitCh <- cmd.Wait()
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

// Stop terminates the mihomo sidecar process gracefully, falling back to SIGKILL.
func (m *MihomoSidecar) Stop() error {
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

func doProbeGet(client *http.Client, targetURL string) (int, string, string, error) {
	req, err := http.NewRequest(http.MethodGet, targetURL, nil)
	if err != nil {
		return 0, "", "", err
	}
	req.Header.Set("User-Agent", desktopUA)
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")

	resp, err := client.Do(req)
	if err != nil {
		return 0, "", "", err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return resp.StatusCode, resp.Request.URL.String(), "", err
	}
	return resp.StatusCode, resp.Request.URL.String(), string(raw), nil
}

func classifyNetworkErr(err error) string {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "network_error:Timeout"
	}
	return "network_error:ConnectError"
}

// ProbeViaProxy runs the multi-dimensional geo-block probe through the given HTTP proxy URL.
func ProbeViaProxy(proxyURL string, timeout time.Duration, blockedRegions map[string]struct{}) state.ProbeOutcome {
	parsedProxy, err := url.Parse(proxyURL)
	if err != nil {
		return state.ProbeOutcome{Result: "TEMP_ERROR", Reason: "network_error:InvalidProxyURL"}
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

	var exitIP, cfLoc string
	var latencyMS int

	// 1. Cloudflare trace: real exit IP + region code (loc) + round-trip latency
	cfStart := time.Now()
	status, _, body, err := doProbeGet(client, cfTraceURL)
	latencyMS = int(time.Since(cfStart).Milliseconds())
	if err != nil {
		return state.ProbeOutcome{Result: "TEMP_ERROR", ExitIP: exitIP, CFLoc: cfLoc, Reason: classifyNetworkErr(err)}
	}
	if status < 200 || status >= 300 {
		return state.ProbeOutcome{Result: "TEMP_ERROR", ExitIP: exitIP, CFLoc: cfLoc, Reason: fmt.Sprintf("network_error:HTTP%d", status)}
	}
	exitIP, cfLoc = ParseCFTrace(body)
	if cfLoc != "" {
		if _, blocked := blockedRegions[cfLoc]; blocked {
			return state.ProbeOutcome{
				Result:    "BLOCKED_GEO",
				ExitIP:    exitIP,
				CFLoc:     cfLoc,
				Reason:    "cf_trace_loc:" + cfLoc,
				LatencyMS: latencyMS,
			}
		}
	}

	// 2. Google Gemini API location check
	status, _, body, err = doProbeGet(client, geminiAPIURL)
	if err != nil {
		return state.ProbeOutcome{Result: "TEMP_ERROR", ExitIP: exitIP, CFLoc: cfLoc, Reason: classifyNetworkErr(err), LatencyMS: latencyMS}
	}
	if CheckGeminiAPIBlocked(status, body) {
		return state.ProbeOutcome{
			Result:    "BLOCKED_GEO",
			ExitIP:    exitIP,
			CFLoc:     cfLoc,
			Reason:    "gemini_api_location_unsupported",
			LatencyMS: latencyMS,
		}
	}

	// 3. Gemini Web app check
	_, finalURL, body, err := doProbeGet(client, geminiWebURL)
	if err != nil {
		return state.ProbeOutcome{Result: "TEMP_ERROR", ExitIP: exitIP, CFLoc: cfLoc, Reason: classifyNetworkErr(err), LatencyMS: latencyMS}
	}
	if gemReason := CheckGeminiWebBlocked(finalURL, body); gemReason != "" {
		return state.ProbeOutcome{
			Result:    "BLOCKED_GEO",
			ExitIP:    exitIP,
			CFLoc:     cfLoc,
			Reason:    gemReason,
			LatencyMS: latencyMS,
		}
	}

	// 4. Google Search redirect check
	_, finalURL, _, err = doProbeGet(client, googleWebURL)
	if err != nil {
		return state.ProbeOutcome{Result: "TEMP_ERROR", ExitIP: exitIP, CFLoc: cfLoc, Reason: classifyNetworkErr(err), LatencyMS: latencyMS}
	}
	if gooReason := CheckGoogleWebRedirect(finalURL); gooReason != "" {
		return state.ProbeOutcome{
			Result:    "BLOCKED_GEO",
			ExitIP:    exitIP,
			CFLoc:     cfLoc,
			Reason:    gooReason,
			LatencyMS: latencyMS,
		}
	}

	return state.ProbeOutcome{
		Result:    "OK",
		ExitIP:    exitIP,
		CFLoc:     cfLoc,
		Reason:    "",
		LatencyMS: latencyMS,
	}
}
