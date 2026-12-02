package prober

import (
	"fmt"
	"net/http"
	"net/http/httptest"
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
