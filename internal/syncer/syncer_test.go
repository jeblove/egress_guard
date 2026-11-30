package syncer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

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
