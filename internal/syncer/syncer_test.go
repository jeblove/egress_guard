package syncer

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/jeblove/egress_guard/internal/common"
	"github.com/jeblove/egress_guard/internal/config"
)

func TestRenderOperatorScript(t *testing.T) {
	rendered, err := RenderOperatorScript(map[string]struct{}{
		"b.com:443": {},
		"a.com:443": {},
	})
	if err != nil {
		t.Fatalf("RenderOperatorScript: %v", err)
	}
	if !strings.Contains(rendered, `new Set(["a.com:443","b.com:443"])`) {
		t.Fatalf("rendered script missing sorted blocked keys: %s", rendered)
	}
	if strings.Contains(rendered, "/* __BLOCKED_KEYS__ */") {
		t.Fatal("placeholder was not replaced")
	}
}

func TestOperatorScriptExecutionRankingAndDiscovery(t *testing.T) {
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; skipping JS operator execution test")
	}

	inputJSON := `[
		{"name": "Normal-HK", "server": "nhk.test", "port": 443},
		{"name": "[AI专用] Slow-US", "server": "us-slow.test", "port": 443},
		{"name": "[AI专用] Blocked-HK", "server": "hk-bad.test", "port": 443},
		{"name": "Normal-SG", "server": "nsg.test", "port": 443},
		{"name": "[AI专用] Fast-JP", "server": "jp-fast.test", "port": 443}
	]`

	runJS := func(script string) []map[string]any {
		t.Helper()
		harness := script + "\nconst out = operator(" + inputJSON + ");\nconsole.log(JSON.stringify(out));\n"
		cmd := exec.Command(nodeBin, "-e", harness)
		raw, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("node execution failed: %v\n%s", err, string(raw))
		}
		var out []map[string]any
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("unmarshal node output: %v\n%s", err, string(raw))
		}
		return out
	}

	// 1. Classic mode with ranking: Fast-JP swaps ahead of Slow-US, non-AI slots stay at 0 and 3, Blocked-HK stays at 2 renamed.
	classicScript, err := RenderOperatorScriptWithOptions(OperatorRenderOptions{
		BlockedKeys: map[string]struct{}{"hk-bad.test:443": {}},
		RankedKeys:  []string{"jp-fast.test:443", "us-slow.test:443"},
	})
	if err != nil {
		t.Fatalf("RenderOperatorScriptWithOptions classic: %v", err)
	}
	classicOut := runJS(classicScript)
	wantClassicNames := []string{
		"Normal-HK",
		"[AI专用] Fast-JP",
		"[AI风控排除] Blocked-HK",
		"Normal-SG",
		"[AI专用] Slow-US",
	}
	for i, want := range wantClassicNames {
		if got, _ := classicOut[i]["name"].(string); got != want {
			t.Fatalf("classic[%d] name = %q, want %q", i, got, want)
		}
	}

	// 2. Discovery mode: promotes Normal-SG + Fast-JP into pool, strips [AI专用] from Slow-US, orders Fast-JP before Normal-SG.
	discScript, err := RenderOperatorScriptWithOptions(OperatorRenderOptions{
		BlockedKeys: map[string]struct{}{"hk-bad.test:443": {}},
		PoolKeys:    map[string]struct{}{"jp-fast.test:443": {}, "nsg.test:443": {}},
		PoolTag:     "[AI专用]",
		RankedKeys:  []string{"jp-fast.test:443", "nsg.test:443"},
	})
	if err != nil {
		t.Fatalf("RenderOperatorScriptWithOptions discovery: %v", err)
	}
	discOut := runJS(discScript)
	wantDiscNames := []string{
		"Normal-HK",
		"Slow-US",
		"[AI风控排除] Blocked-HK",
		"[AI专用] Fast-JP",
		"[AI专用] Normal-SG",
	}
	for i, want := range wantDiscNames {
		if got, _ := discOut[i]["name"].(string); got != want {
			t.Fatalf("discovery[%d] name = %q, want %q", i, got, want)
		}
	}
}

func TestFetchSourceFileAndExportProxyProvider(t *testing.T) {
	tmp := t.TempDir()
	srcPath := filepath.Join(tmp, "input.yaml")
	inputYAML := `proxies:
  - name: "[AI专用] US-1"
    type: ss
    server: us1.example.com
    port: 443
  - name: "[AI专用] HK-1"
    type: ss
    server: hk1.example.com
    port: 443
`
	if err := os.WriteFile(srcPath, []byte(inputYAML), 0o644); err != nil {
		t.Fatalf("write input yaml: %v", err)
	}

	cfg := &config.Config{
		BaseDir:  tmp,
		SyncMode: "proxy_provider",
		Source:   config.SourceConfig{Type: "file", Path: "input.yaml"},
		Output:   config.OutputConfig{ProviderPath: "out.yaml", Action: "rename"},
	}

	proxies, _, err := FetchSourceYAML(cfg)
	if err != nil || len(proxies) != 2 {
		t.Fatalf("FetchSourceYAML len=%d err=%v", len(proxies), err)
	}

	blocked := map[string]struct{}{"hk1.example.com:443": {}}
	if err := SyncAll(cfg, blocked, proxies); err != nil {
		t.Fatalf("SyncAll rename: %v", err)
	}
	outBytes, err := os.ReadFile(filepath.Join(tmp, "out.yaml"))
	if err != nil {
		t.Fatalf("read out.yaml: %v", err)
	}
	outStr := string(outBytes)
	if !strings.Contains(outStr, "[AI风控排除] HK-1") || !strings.Contains(outStr, "[AI专用] US-1") {
		t.Fatalf("unexpected renamed provider output:\n%s", outStr)
	}

	cfg.Output.Action = "drop"
	if err := SyncAll(cfg, blocked, proxies); err != nil {
		t.Fatalf("SyncAll drop: %v", err)
	}
	outBytes, err = os.ReadFile(filepath.Join(tmp, "out.yaml"))
	if err != nil {
		t.Fatalf("read dropped out.yaml: %v", err)
	}
	if strings.Contains(string(outBytes), "hk1.example.com") {
		t.Fatalf("expected hk1 to be dropped:\n%s", string(outBytes))
	}
}

func TestExportProxyProviderRankedAndSignature(t *testing.T) {
	tmp := t.TempDir()
	cfg := &config.Config{
		BaseDir:  tmp,
		SyncMode: "proxy_provider",
		Output:   config.OutputConfig{ProviderPath: "ranked.yaml", Action: "rename"},
	}
	proxies := []common.Proxy{
		{"name": "Normal-A", "type": "ss", "server": "na.test", "port": 443},
		{"name": "[AI专用] Slow-US", "type": "ss", "server": "slow.test", "port": 443},
		{"name": "[AI专用] Fast-JP", "type": "ss", "server": "fast.test", "port": 443},
	}

	err := SyncAllWithOptions(cfg, proxies, OperatorRenderOptions{
		RankedKeys: []string{"fast.test:443", "slow.test:443"},
	})
	if err != nil {
		t.Fatalf("SyncAllWithOptions: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(tmp, "ranked.yaml"))
	if err != nil {
		t.Fatalf("read ranked.yaml: %v", err)
	}
	var doc clashMetaDoc
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal ranked.yaml: %v", err)
	}
	if len(doc.Proxies) != 3 || common.ProxyName(doc.Proxies[1]) != "[AI专用] Fast-JP" {
		t.Fatalf("expected Fast-JP ranked ahead of Slow-US, got %+v", doc.Proxies)
	}

	sig1 := ComputeRankSignature(map[string]struct{}{"b:443": {}}, nil, []string{"n1", "n2", "n3", "n4"}, 2)
	sig2 := ComputeRankSignature(map[string]struct{}{"b:443": {}}, nil, []string{"n1", "n2", "n4", "n3"}, 2)
	sig3 := ComputeRankSignature(map[string]struct{}{"b:443": {}}, nil, []string{"n2", "n1", "n3", "n4"}, 2)
	if sig1 != sig2 {
		t.Fatalf("expected jitter outside topN=2 not to change signature (%s vs %s)", sig1, sig2)
	}
	if sig1 == sig3 {
		t.Fatal("expected change inside topN=2 to alter signature")
	}
}

func TestWriterMarkerAndConflictDetection(t *testing.T) {
	now := time.Date(2026, 12, 19, 15, 30, 0, 0, common.UTC8)
	recent := now.Add(-15 * time.Minute).Format(common.TimeLayout)
	stale := now.Add(-2 * time.Hour).Format(common.TimeLayout)

	rendered, err := RenderOperatorScriptWithOptions(OperatorRenderOptions{
		BlockedKeys: map[string]struct{}{"a.test:443": {}},
		WriterID:    "home-prod",
		UpdatedAt:   recent,
	})
	if err != nil {
		t.Fatalf("RenderOperatorScriptWithOptions: %v", err)
	}
	if !strings.HasPrefix(rendered, "// egress-guard writer=home-prod updated_at="+recent+"\n") {
		t.Fatalf("missing writer header comment:\n%.120s", rendered)
	}

	writer, ts, ok := ParseOperatorWriter(rendered)
	if !ok || writer != "home-prod" || ts.Format(common.TimeLayout) != recent {
		t.Fatalf("ParseOperatorWriter got writer=%q ts=%v ok=%v", writer, ts, ok)
	}

	// Same writer -> no conflict.
	if msg, conflict := CheckWriterConflict(rendered, "home-prod", now, time.Hour); conflict {
		t.Fatalf("unexpected conflict for same writer: %s", msg)
	}
	// Different writer within window -> conflict.
	if msg, conflict := CheckWriterConflict(rendered, "debian-dev", now, time.Hour); !conflict || !strings.Contains(msg, "home-prod") {
		t.Fatalf("expected conflict for different writer within window, got conflict=%v msg=%q", conflict, msg)
	}
	// Different writer outside window -> no conflict.
	oldScript, err := RenderOperatorScriptWithOptions(OperatorRenderOptions{
		WriterID:  "home-prod",
		UpdatedAt: stale,
	})
	if err != nil {
		t.Fatalf("RenderOperatorScriptWithOptions stale: %v", err)
	}
	if msg, conflict := CheckWriterConflict(oldScript, "debian-dev", now, time.Hour); conflict {
		t.Fatalf("unexpected conflict for stale write: %s", msg)
	}
	// Legacy script without header -> no conflict.
	if msg, conflict := CheckWriterConflict("function operator(proxies) { return proxies; }", "home-prod", now, time.Hour); conflict {
		t.Fatalf("unexpected conflict for legacy script: %s", msg)
	}
}
