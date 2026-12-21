package prober

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jeblove/egress_guard/internal/common"
	"github.com/jeblove/egress_guard/internal/config"
)

func TestParseCFTrace(t *testing.T) {
	text := "fl=12f34\nip=1.2.3.4\nts=1700000\nloc=us\n"
	ip, loc := ParseCFTrace(text)
	if ip != "1.2.3.4" || loc != "US" {
		t.Fatalf("got (%q, %q), want (%q, %q)", ip, loc, "1.2.3.4", "US")
	}
}

func TestCheckGeminiAPIBlocked(t *testing.T) {
	if !CheckGeminiAPIBlocked(400, `{"error":{"message":"User location is not supported for the API use."}}`) {
		t.Fatal("expected blocked=true for unsupported location message")
	}
	if CheckGeminiAPIBlocked(400, `{"error":{"message":"API key not valid."}}`) {
		t.Fatal("expected blocked=false for invalid API key")
	}
}

func TestCheckGeminiWebAndGoogleRedirect(t *testing.T) {
	if got := CheckGeminiWebBlocked("https://support.google.com/gemini/answer/13575153", ""); got == "" {
		t.Fatal("expected non-empty block reason for support.google.com redirect")
	}
	if got := CheckGeminiWebBlocked("https://gemini.google.com/app", "<html>Gemini</html>"); got != "" {
		t.Fatalf("expected empty block reason, got %q", got)
	}
	if got := CheckGoogleWebRedirect("https://www.google.com.hk/"); got == "" {
		t.Fatal("expected non-empty block reason for google.com.hk redirect")
	}
	if got := CheckGoogleWebRedirect("https://www.google.com/?gws_rd=ssl"); got != "" {
		t.Fatalf("expected empty block reason, got %q", got)
	}
	if !CheckGoogleSorry("https://www.google.com/sorry/index?continue=https://www.google.com/") {
		t.Fatal("expected CheckGoogleSorry=true for /sorry/ URL")
	}
}

func TestLoadAICodeToken(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return p
	}

	valid := write("valid.json", `{"token":{"access_token":"tok-123","expiry":"2999-01-01T00:00:00Z"}}`)
	if got, err := LoadAICodeToken(valid); err != nil || got != "tok-123" {
		t.Fatalf("valid token: got (%q, %v)", got, err)
	}

	expired := write("expired.json", `{"token":{"access_token":"tok-123","expiry":"2000-01-01T00:00:00Z"}}`)
	if _, err := LoadAICodeToken(expired); err == nil {
		t.Fatal("expected error for expired token")
	}

	plain := write("plain.txt", "tok-plain\n")
	if got, err := LoadAICodeToken(plain); err != nil || got != "tok-plain" {
		t.Fatalf("plain token: got (%q, %v)", got, err)
	}

	missing := filepath.Join(dir, "missing.json")
	if _, err := LoadAICodeToken(missing); err == nil {
		t.Fatal("expected error for missing token file")
	}
}

func TestParseAICodeLocation(t *testing.T) {
	body := `{"error":{"code":403,"message":"Your location is not eligible for this service at this time. Detected location: CN.","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"LOCATION_NOT_ELIGIBLE","domain":"aicode.googleapis.com","metadata":{"error_number":"1008","detected_location":"CN"}}]}}`
	blocked, loc := parseAICodeLocation([]byte(body))
	if !blocked || loc != "CN" {
		t.Fatalf("got (%v, %q), want (true, CN)", blocked, loc)
	}
	if blocked, _ := parseAICodeLocation([]byte(`{"experimentConfig":{}}`)); blocked {
		t.Fatal("expected blocked=false for a normal fetchConfig body")
	}
}

func TestLoadAICodeTokenWithRefresh(t *testing.T) {
	var refreshCalls int
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		refreshCalls++
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse form: %v", err)
		}
		if r.PostForm.Get("refresh_token") != "refresh-1" || r.PostForm.Get("client_id") != "cid" {
			t.Errorf("unexpected form: %v", r.PostForm)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"access_token":"fresh-token","expires_in":3600}`)
	}))
	defer tokenSrv.Close()

	dir := t.TempDir()
	p := filepath.Join(dir, "token.json")
	if err := os.WriteFile(p, []byte(`{"token":{"access_token":"stale","refresh_token":"refresh-1","expiry":"2000-01-01T00:00:00Z"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := AICodeTokenOptions{TokenFile: p, ClientID: "cid", ClientSecret: "sec", OAuthURL: tokenSrv.URL}
	tok, err := LoadAICodeTokenWithRefresh(opts)
	if err != nil || tok != "fresh-token" {
		t.Fatalf("refresh: got (%q, %v)", tok, err)
	}
	// Second call must hit the in-memory cache, not the endpoint.
	if tok2, err := LoadAICodeTokenWithRefresh(opts); err != nil || tok2 != "fresh-token" {
		t.Fatalf("cached refresh: got (%q, %v)", tok2, err)
	}
	if refreshCalls != 1 {
		t.Fatalf("expected 1 refresh call, got %d", refreshCalls)
	}
}

func TestProbeViaProxyWithAICodeLocationBlock(t *testing.T) {
	var aicodeStatus int
	var aicodeBody string
	proxySrv := newTestForwardProxy(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cf":
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, "ip=104.245.13.231\nloc=US\n")
		case "/gem-api":
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprint(w, `{"error":{"message":"Permission denied on the service."}}`)
		case "/gem-web":
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, `<html>Gemini</html>`)
		case "/google":
			w.WriteHeader(http.StatusOK)
		case "/aicode":
			w.WriteHeader(aicodeStatus)
			_, _ = fmt.Fprint(w, aicodeBody)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	opts := func() ProbeOptions {
		return ProbeOptions{
			Timeout:        3 * time.Second,
			BlockedRegions: map[string]struct{}{"CN": {}},
			CheckGemini:    true,
			CheckAICode:    true,
			AICodeToken:    "test-token",
			AICodeURL:      "http://proxy.test/aicode",
			CFTraceURL:     "http://proxy.test/cf",
			GeminiAPIURL:   "http://proxy.test/gem-api",
			GeminiWebURL:   "http://proxy.test/gem-web",
			GoogleWebURL:   "http://proxy.test/google",
		}
	}

	// 1. Authenticated fetchConfig reports CN -> BLOCKED_GEO with the detected location.
	aicodeStatus = http.StatusForbidden
	aicodeBody = `{"error":{"code":403,"message":"Your location is not eligible for this service at this time. Detected location: CN.","details":[{"reason":"LOCATION_NOT_ELIGIBLE","metadata":{"detected_location":"CN"}}]}}`
	out := ProbeViaProxyWithConfig(proxySrv.URL, opts())
	if out.Result != "BLOCKED_GEO" || out.Reason != "aicode_location:CN" || out.ServiceStatus["aicode"] != "BLOCKED" {
		t.Fatalf("unexpected aicode-blocked outcome: %+v", out)
	}

	// 2. fetchConfig 200 -> aicode OK, overall OK.
	aicodeStatus = http.StatusOK
	aicodeBody = `{"experimentConfig":{}}`
	out2 := ProbeViaProxyWithConfig(proxySrv.URL, opts())
	if out2.Result != "OK" || out2.ServiceStatus["aicode"] != "OK" {
		t.Fatalf("unexpected aicode-ok outcome: %+v", out2)
	}

	// 3. Token rejected (401) must not be treated as a geo block.
	aicodeStatus = http.StatusUnauthorized
	aicodeBody = `{"error":{"message":"Request is missing required authentication credential."}}`
	out3 := ProbeViaProxyWithConfig(proxySrv.URL, opts())
	if out3.Result != "OK" || out3.ServiceStatus["aicode"] != "UNKNOWN" {
		t.Fatalf("unexpected aicode-auth outcome: %+v", out3)
	}
}

func newTestForwardProxy(t *testing.T, handler func(w http.ResponseWriter, r *http.Request)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(handler))
	t.Cleanup(srv.Close)
	return srv
}

func TestProbeViaProxyWithRateLimitAndServices(t *testing.T) {
	var jetskiStatus int
	var jetskiBody string
	var googlePath string
	var openAIStatus int
	var openAIBody string
	var claudeStatus int

	proxySrv := newTestForwardProxy(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cf":
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, "ip=50.7.21.90\nloc=SG\n")
		case "/gem-api":
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprint(w, `{"error":{"message":"API key required"}}`)
		case "/gem-web":
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, `<html>Gemini</html>`)
		case "/google":
			if googlePath == "/sorry/index" {
				http.Redirect(w, r, "http://proxy.test/sorry/index", http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusOK)
		case "/sorry/index":
			w.WriteHeader(http.StatusTooManyRequests)
		case "/jetski":
			w.WriteHeader(jetskiStatus)
			if jetskiBody != "" {
				_, _ = fmt.Fprint(w, jetskiBody)
			}
		case "/openai":
			w.WriteHeader(openAIStatus)
			_, _ = fmt.Fprint(w, openAIBody)
		case "/claude":
			w.WriteHeader(claudeStatus)
			_, _ = fmt.Fprint(w, `{"type":"error"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	baseOpts := func() ProbeOptions {
		return ProbeOptions{
			Timeout:        3 * time.Second,
			BlockedRegions: map[string]struct{}{"CN": {}, "HK": {}},
			CheckGemini:    true,
			CheckOpenAI:    true,
			CheckClaude:    true,
			CFTraceURL:     "http://proxy.test/cf",
			GeminiAPIURL:   "http://proxy.test/gem-api",
			GeminiWebURL:   "http://proxy.test/gem-web",
			GoogleWebURL:   "http://proxy.test/google",
			OpenAIURL:      "http://proxy.test/openai",
			ClaudeURL:      "http://proxy.test/claude",
			EndpointChecks: []config.EndpointCheckConfig{
				{
					Name:              "google_jetski",
					URL:               "http://proxy.test/jetski",
					Method:            "GET",
					RateLimitStatuses: []int{429, 503},
				},
			},
		}
	}

	// 1. jetski 404 (not rate-limited) + OpenAI 401 OK + Claude 405 OK -> Result OK
	jetskiStatus = http.StatusNotFound
	googlePath = ""
	openAIStatus = http.StatusUnauthorized
	openAIBody = `{"error":{"code":"missing_auth"}}`
	claudeStatus = http.StatusMethodNotAllowed

	out1 := ProbeViaProxyWithConfig(proxySrv.URL, baseOpts())
	if out1.Result != "OK" || out1.ExitIP != "50.7.21.90" || out1.CFLoc != "SG" {
		t.Fatalf("unexpected outcome1: %+v", out1)
	}
	if out1.ServiceStatus["gemini"] != "OK" || out1.ServiceStatus["openai"] != "OK" || out1.ServiceStatus["claude"] != "OK" || out1.ServiceStatus["google_jetski"] != "OK" {
		t.Fatalf("unexpected service status1: %+v", out1.ServiceStatus)
	}

	// 2. jetski 503 + OpenAI 403 unsupported country -> Result RATE_LIMITED, OpenAI BLOCKED
	jetskiStatus = http.StatusServiceUnavailable
	openAIStatus = http.StatusForbidden
	openAIBody = `{"error":{"code":"unsupported_country_region_territory"}}`
	claudeStatus = http.StatusTooManyRequests

	out2 := ProbeViaProxyWithConfig(proxySrv.URL, baseOpts())
	if out2.Result != "RATE_LIMITED" || out2.RateLimitReason != "rate_limited:google_jetski:HTTP503" {
		t.Fatalf("unexpected outcome2: %+v", out2)
	}
	if out2.ServiceStatus["openai"] != "BLOCKED" || out2.ServiceStatus["claude"] != "RATE_LIMITED" || out2.ServiceStatus["google_jetski"] != "RATE_LIMITED" {
		t.Fatalf("unexpected service status2: %+v", out2.ServiceStatus)
	}

	// 3. Google /sorry/ redirect -> RATE_LIMITED
	jetskiStatus = http.StatusNotFound
	googlePath = "/sorry/index"
	out3 := ProbeViaProxyWithConfig(proxySrv.URL, baseOpts())
	if out3.Result != "RATE_LIMITED" || out3.RateLimitReason != "rate_limited:google_sorry" {
		t.Fatalf("unexpected outcome3: %+v", out3)
	}

	// 4. EndpointCheck 400 location unsupported -> BLOCKED_GEO
	googlePath = ""
	jetskiStatus = http.StatusBadRequest
	jetskiBody = `{"error":{"status":"FAILED_PRECONDITION","message":"User location is not supported for the API use."}}`
	out4 := ProbeViaProxyWithConfig(proxySrv.URL, baseOpts())
	if out4.Result != "BLOCKED_GEO" || out4.Reason != "endpoint_blocked:google_jetski" || out4.ServiceStatus["google_jetski"] != "BLOCKED" {
		t.Fatalf("unexpected outcome4: %+v", out4)
	}
}

func TestDedupeProxiesByName(t *testing.T) {
	proxies := []common.Proxy{
		{"name": "dup-node", "server": "1.1.1.1", "port": 443},
		{"name": "unique-node", "server": "2.2.2.2", "port": 443},
		{"name": "dup-node", "server": "3.3.3.3", "port": 443},
		{"server": "4.4.4.4", "port": 443},
	}
	unique, names := dedupeProxiesByName(proxies)
	if len(unique) != 2 || len(names) != 2 {
		t.Fatalf("expected 2 unique proxies, got unique=%d names=%d", len(unique), len(names))
	}
	if names[0] != "dup-node" || names[1] != "unique-node" {
		t.Fatalf("unexpected names: %+v", names)
	}
}

func TestProbeClaudeWebAndAPIMerge(t *testing.T) {
	var apiStatus int
	var webStatus int
	var webCFMitigated string
	var webBody string

	proxySrv := newTestForwardProxy(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cf":
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, "ip=66.1.2.3\nloc=US\n")
		case "/claude-api":
			w.WriteHeader(apiStatus)
			_, _ = fmt.Fprint(w, `{"type":"error"}`)
		case "/claude-web":
			if webCFMitigated != "" {
				w.Header().Set("cf-mitigated", webCFMitigated)
			}
			w.WriteHeader(webStatus)
			_, _ = fmt.Fprint(w, webBody)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	opts := ProbeOptions{
		Timeout:        3 * time.Second,
		BlockedRegions: map[string]struct{}{"CN": {}, "HK": {}},
		CheckGemini:    false,
		CheckClaude:    true,
		CFTraceURL:     "http://proxy.test/cf",
		ClaudeURL:      "http://proxy.test/claude-api",
		ClaudeWebURL:   "http://proxy.test/claude-web",
	}

	// 1. API OK + Web OK -> claude OK
	apiStatus = http.StatusMethodNotAllowed
	webStatus = http.StatusOK
	webCFMitigated = ""
	webBody = `<html><title>Claude</title></html>`
	outOK := ProbeViaProxyWithConfig(proxySrv.URL, opts)
	if outOK.Result != "OK" || outOK.ServiceStatus["claude_api"] != "OK" || outOK.ServiceStatus["claude_web"] != "OK" || outOK.ServiceStatus["claude"] != "OK" {
		t.Fatalf("expected claude API+Web OK, got %+v", outOK)
	}

	// 2. API OK + Web Cloudflare challenge -> claude CHALLENGE (not BLOCKED_GEO)
	webStatus = http.StatusForbidden
	webCFMitigated = "challenge"
	webBody = `<title>Just a moment...</title>`
	outChal := ProbeViaProxyWithConfig(proxySrv.URL, opts)
	if outChal.Result != "OK" || outChal.ServiceStatus["claude_api"] != "OK" || outChal.ServiceStatus["claude_web"] != "CHALLENGE" || outChal.ServiceStatus["claude"] != "CHALLENGE" {
		t.Fatalf("expected claude CHALLENGE without false BLOCKED_GEO, got %+v", outChal)
	}

	// 3. API OK + Web geo-blocked -> BLOCKED_GEO
	webStatus = http.StatusForbidden
	webCFMitigated = ""
	webBody = `Claude is not available in your country`
	outBlk := ProbeViaProxyWithConfig(proxySrv.URL, opts)
	if outBlk.Result != "BLOCKED_GEO" || outBlk.ServiceStatus["claude_web"] != "BLOCKED" || outBlk.ServiceStatus["claude"] != "BLOCKED" {
		t.Fatalf("expected claude geo BLOCKED_GEO, got %+v", outBlk)
	}
}

func TestProbeIPIntelAndCache(t *testing.T) {
	var cfIP string
	var intelCalls int
	var intelBody string

	proxySrv := newTestForwardProxy(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/cf":
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, "ip=%s\nloc=US\n", cfIP)
		case strings.HasPrefix(r.URL.Path, "/intel/"):
			intelCalls++
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, intelBody)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	opts := ProbeOptions{
		Timeout:        3 * time.Second,
		BlockedRegions: map[string]struct{}{"CN": {}},
		CheckGemini:    false,
		CheckIPIntel:   true,
		CFTraceURL:     "http://proxy.test/cf",
		IPIntelURL:     "http://proxy.test/intel/%s",
	}

	// 1. Datacenter ASN detected (DigitalOcean) + cached on second call
	cfIP = "159.89.1.10"
	intelBody = `{"success":true,"connection":{"isp":"DigitalOcean, LLC","org":"DigitalOcean","type":"hosting"}}`
	out1 := ProbeViaProxyWithConfig(proxySrv.URL, opts)
	if out1.Result != "OK" || out1.ObservedIPType != "datacenter" {
		t.Fatalf("expected datacenter ObservedIPType, got %+v", out1)
	}
	out1Cached := ProbeViaProxyWithConfig(proxySrv.URL, opts)
	if out1Cached.ObservedIPType != "datacenter" || intelCalls != 1 {
		t.Fatalf("expected cached IP intel (calls=%d), got %+v", intelCalls, out1Cached)
	}

	// 2. Residential ISP detected (AT&T)
	cfIP = "99.10.20.30"
	intelBody = `{"success":true,"connection":{"isp":"AT&T Services, Inc.","org":"AT&T","type":"isp"}}`
	out2 := ProbeViaProxyWithConfig(proxySrv.URL, opts)
	if out2.Result != "OK" || out2.ObservedIPType != "residential" {
		t.Fatalf("expected residential ObservedIPType, got %+v", out2)
	}
}

func TestMihomoSidecarAlive(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test requires unix")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctrlSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/version" {
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, `{"version":"test"}`)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	ctrlSrv.Listener = ln
	ctrlSrv.Start()
	defer ctrlSrv.Close()

	port := ln.Addr().(*net.TCPAddr).Port
	dir := t.TempDir()
	binPath := filepath.Join(dir, "fake-mihomo.sh")
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatalf("write fake binary: %v", err)
	}

	proxies := []common.Proxy{{"name": "Node-1", "server": "1.1.1.1", "port": 443}}

	// 1. Unexpected process exit flips Alive() to false without stealing waitCh.
	sc1 := NewMihomoSidecar(binPath, filepath.Join(dir, "wd1"), proxies, 18900, port, 1, 3*time.Second)
	if sc1.Alive() {
		t.Fatal("expected Alive()=false before Start")
	}
	if err := sc1.Start(); err != nil {
		t.Fatalf("Start sc1: %v", err)
	}
	if !sc1.Alive() {
		t.Fatal("expected Alive()=true after Start")
	}
	if err := sc1.cmd.Process.Kill(); err != nil {
		t.Fatalf("kill sc1 process: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && sc1.Alive() {
		time.Sleep(10 * time.Millisecond)
	}
	if sc1.Alive() {
		t.Fatal("expected Alive()=false after unexpected process exit")
	}
	if err := sc1.Stop(); err != nil {
		t.Fatalf("Stop after exit: %v", err)
	}

	// 2. Normal Stop sets Alive() to false.
	sc2 := NewMihomoSidecar(binPath, filepath.Join(dir, "wd2"), proxies, 18910, port, 1, 3*time.Second)
	if err := sc2.Start(); err != nil {
		t.Fatalf("Start sc2: %v", err)
	}
	if !sc2.Alive() {
		t.Fatal("expected Alive()=true after Start sc2")
	}
	if err := sc2.Stop(); err != nil {
		t.Fatalf("Stop sc2: %v", err)
	}
	if sc2.Alive() {
		t.Fatal("expected Alive()=false after Stop")
	}
}
