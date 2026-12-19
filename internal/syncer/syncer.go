// Package syncer handles Sub-Store operator synchronization, YAML validation, and OpenClash sync.
package syncer

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/jeblove/egress_guard/internal/common"
	"github.com/jeblove/egress_guard/internal/config"
)

//go:embed sub_store_operator.js
var embeddedOperatorTemplate string

const (
	operatorPlaceholder  = "/* __BLOCKED_KEYS__ */"
	rankedPlaceholder    = "/* __RANKED_KEYS__ */"
	poolPlaceholder      = "/* __POOL_KEYS__ */"
	poolTagPlaceholder   = "/* __POOL_TAG__ */"
	writerConflictWindow = time.Hour
)

var writerMetaRe = regexp.MustCompile(`(?m)^//\s*egress-guard\s+writer=(\S+)\s+updated_at=(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s*$`)

// OperatorRenderOptions controls exclusion, ranking, and discovery pool tagging during sync.
type OperatorRenderOptions struct {
	BlockedKeys map[string]struct{}
	RankedKeys  []string
	PoolKeys    map[string]struct{}
	PoolTag     string
	WriterID    string
	UpdatedAt   string
}

// ParseOperatorWriter extracts the writer identifier and UTC+8 timestamp comment from a rendered operator script.
func ParseOperatorWriter(content string) (string, time.Time, bool) {
	m := writerMetaRe.FindStringSubmatch(content)
	if len(m) != 3 {
		return "", time.Time{}, false
	}
	ts, err := time.ParseInLocation(common.TimeLayout, m[2], common.UTC8)
	if err != nil {
		return "", time.Time{}, false
	}
	return m[1], ts, true
}

// CheckWriterConflict reports whether another writer updated the operator within window.
func CheckWriterConflict(existingContent, currentWriter string, now time.Time, window time.Duration) (string, bool) {
	prevWriter, prevTime, ok := ParseOperatorWriter(existingContent)
	if !ok || prevWriter == "" || currentWriter == "" || prevWriter == currentWriter {
		return "", false
	}
	age := now.Sub(prevTime)
	if age < 0 || age > window {
		return "", false
	}
	msg := fmt.Sprintf(
		"Sub-Store writer conflict: previous write by %q at %s (%s ago), current writer=%q",
		prevWriter, prevTime.Format(common.TimeLayout), age.Round(time.Second), currentWriter,
	)
	return msg, true
}

func defaultWriterID() string {
	host, err := os.Hostname()
	host = strings.Join(strings.Fields(strings.TrimSpace(host)), "-")
	if err != nil || host == "" {
		return "unknown"
	}
	return host
}

type clashMetaDoc struct {
	Proxies []common.Proxy `yaml:"proxies"`
}

func substoreURL(cfg *config.Config, suffix string) string {
	base := strings.TrimRight(cfg.SubStore.BaseURL, "/")
	bpath := "/" + strings.Trim(cfg.SubStore.BackendPath, "/")
	return fmt.Sprintf("%s%s/%s", base, bpath, strings.TrimLeft(suffix, "/"))
}

func substoreTimeout(cfg *config.Config) time.Duration {
	if cfg.SubStore.TimeoutSeconds > 0 {
		return time.Duration(cfg.SubStore.TimeoutSeconds * float64(time.Second))
	}
	return 15 * time.Second
}

// FetchSourceYAML loads and validates ClashMeta proxies from the configured source (substore, file, or url).
func FetchSourceYAML(cfg *config.Config) ([]common.Proxy, string, error) {
	srcType := strings.ToLower(strings.TrimSpace(cfg.Source.Type))
	if srcType == "" || srcType == "substore" {
		return FetchSubStoreYAML(cfg)
	}

	var rawBytes []byte
	var err error
	switch srcType {
	case "file":
		path := config.ResolvePath(cfg.BaseDir, cfg.Source.Path)
		rawBytes, err = os.ReadFile(path)
		if err != nil {
			return nil, "", fmt.Errorf("read source YAML %s: %w", path, err)
		}
	case "url":
		timeout := time.Duration(cfg.Source.TimeoutSeconds * float64(time.Second))
		if timeout <= 0 {
			timeout = 15 * time.Second
		}
		client := common.NewDirectHTTPClient(timeout)
		resp, reqErr := client.Get(cfg.Source.URL)
		if reqErr != nil {
			return nil, "", fmt.Errorf("download source YAML %s: %w", cfg.Source.URL, reqErr)
		}
		defer resp.Body.Close()
		rawBytes, err = io.ReadAll(io.LimitReader(resp.Body, 32<<20))
		if err != nil {
			return nil, "", fmt.Errorf("read source YAML response: %w", err)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, "", fmt.Errorf("source YAML download failed (status=%d): %s", resp.StatusCode, strings.TrimSpace(string(rawBytes)))
		}
	default:
		return nil, "", fmt.Errorf("unsupported source.type: %s", cfg.Source.Type)
	}

	var doc clashMetaDoc
	if err := yaml.Unmarshal(rawBytes, &doc); err != nil {
		return nil, "", fmt.Errorf("parse ClashMeta YAML from %s: %w", srcType, err)
	}
	if len(doc.Proxies) == 0 {
		return nil, "", fmt.Errorf("invalid or empty ClashMeta YAML from %s", srcType)
	}
	return doc.Proxies, string(rawBytes), nil
}

// FetchSubStoreYAML downloads ClashMeta YAML from the configured Sub-Store collection and validates it.
func FetchSubStoreYAML(cfg *config.Config) ([]common.Proxy, string, error) {
	collection := cfg.SubStore.Collection
	url := substoreURL(cfg, fmt.Sprintf("download/collection/%s?target=ClashMeta", collection))
	client := common.NewDirectHTTPClient(substoreTimeout(cfg))

	resp, err := client.Get(url)
	if err != nil {
		return nil, "", fmt.Errorf("download Sub-Store YAML: %w", err)
	}
	defer resp.Body.Close()

	rawBytes, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, "", fmt.Errorf("read Sub-Store YAML: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, "", fmt.Errorf("Sub-Store YAML download failed (status=%d): %s", resp.StatusCode, strings.TrimSpace(string(rawBytes)))
	}

	raw := string(rawBytes)
	var doc clashMetaDoc
	if err := yaml.Unmarshal(rawBytes, &doc); err != nil {
		return nil, "", fmt.Errorf("parse ClashMeta YAML from Sub-Store collection %s: %w", collection, err)
	}
	if len(doc.Proxies) == 0 {
		return nil, "", fmt.Errorf("invalid or empty ClashMeta YAML from Sub-Store collection %s", collection)
	}
	return doc.Proxies, raw, nil
}

// RenderOperatorScript injects the sorted blocked keys JSON array into the embedded JS template.
func RenderOperatorScript(blockedKeys map[string]struct{}) (string, error) {
	return RenderOperatorScriptWithOptions(OperatorRenderOptions{BlockedKeys: blockedKeys})
}

// RenderOperatorScriptWithOptions injects blocked keys, ranking order, and pool tags into the embedded JS template.
func RenderOperatorScriptWithOptions(opts OperatorRenderOptions) (string, error) {
	return RenderOperatorScriptFromTemplateWithOptions(embeddedOperatorTemplate, opts)
}

// RenderOperatorScriptFromTemplate injects sorted blocked keys JSON into a provided JS template.
func RenderOperatorScriptFromTemplate(template string, blockedKeys map[string]struct{}) (string, error) {
	return RenderOperatorScriptFromTemplateWithOptions(template, OperatorRenderOptions{BlockedKeys: blockedKeys})
}

func sortedSetSlice(m map[string]struct{}) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// RenderOperatorScriptFromTemplateWithOptions renders a JS operator template with exclusion, ranking, and pool options.
func RenderOperatorScriptFromTemplateWithOptions(template string, opts OperatorRenderOptions) (string, error) {
	if !strings.Contains(template, operatorPlaceholder) {
		return "", fmt.Errorf("placeholder %q not found in operator template", operatorPlaceholder)
	}

	blockedJSON, err := json.Marshal(sortedSetSlice(opts.BlockedKeys))
	if err != nil {
		return "", fmt.Errorf("marshal blocked keys: %w", err)
	}

	rankedSlice := opts.RankedKeys
	if rankedSlice == nil {
		rankedSlice = []string{}
	}
	rankedJSON, err := json.Marshal(rankedSlice)
	if err != nil {
		return "", fmt.Errorf("marshal ranked keys: %w", err)
	}

	poolJSON, err := json.Marshal(sortedSetSlice(opts.PoolKeys))
	if err != nil {
		return "", fmt.Errorf("marshal pool keys: %w", err)
	}

	poolTag := strings.TrimSpace(opts.PoolTag)
	if poolTag == "" {
		poolTag = "[AI专用]"
	}
	poolTagJSON, err := json.Marshal(poolTag)
	if err != nil {
		return "", fmt.Errorf("marshal pool tag: %w", err)
	}

	out := strings.Replace(template, operatorPlaceholder, string(blockedJSON), 1)
	out = strings.Replace(out, rankedPlaceholder, string(rankedJSON), 1)
	out = strings.Replace(out, poolPlaceholder, string(poolJSON), 1)
	out = strings.Replace(out, poolTagPlaceholder, string(poolTagJSON), 1)
	if writerID := strings.Join(strings.Fields(strings.TrimSpace(opts.WriterID)), "-"); writerID != "" {
		updatedAt := strings.TrimSpace(opts.UpdatedAt)
		if updatedAt == "" {
			updatedAt = common.NowUTC8Str()
		}
		out = fmt.Sprintf("// egress-guard writer=%s updated_at=%s\n%s", writerID, updatedAt, out)
	}
	return out, nil
}

// ComputeRankSignature produces a deterministic hash covering exclusions, pool membership, and top-N ranked keys.
func ComputeRankSignature(blockedKeys, poolKeys map[string]struct{}, rankedKeys []string, topN int) string {
	window := rankedKeys
	if topN > 0 && len(window) > topN {
		window = window[:topN]
	}
	payload := struct {
		Blocked  []string `json:"b"`
		Pool     []string `json:"p"`
		TopRank  []string `json:"r"`
		TotalCnt int      `json:"n"`
	}{
		Blocked:  sortedSetSlice(blockedKeys),
		Pool:     sortedSetSlice(poolKeys),
		TopRank:  window,
		TotalCnt: len(rankedKeys),
	}
	raw, _ := json.Marshal(payload)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:16])
}

// UpdateSubStoreCollection updates the Sub-Store collection Script Operator and validates the generated YAML.
func UpdateSubStoreCollection(cfg *config.Config, blockedKeys map[string]struct{}) (string, error) {
	return UpdateSubStoreCollectionWithOptions(cfg, OperatorRenderOptions{BlockedKeys: blockedKeys})
}

// UpdateSubStoreCollectionWithOptions updates the Sub-Store Script Operator with ranking/pool options and validates YAML.
func UpdateSubStoreCollectionWithOptions(cfg *config.Config, opts OperatorRenderOptions) (string, error) {
	if strings.TrimSpace(opts.WriterID) == "" {
		opts.WriterID = defaultWriterID()
	}
	if strings.TrimSpace(opts.UpdatedAt) == "" {
		opts.UpdatedAt = common.NowUTC8Str()
	}
	scriptContent, err := RenderOperatorScriptWithOptions(opts)
	if err != nil {
		return "", err
	}

	collection := cfg.SubStore.Collection
	operatorID := cfg.SubStore.OperatorID
	if operatorID == "" {
		operatorID = "ai-node-guard-filter"
	}
	operatorName := cfg.SubStore.OperatorName
	if operatorName == "" {
		operatorName = "ai-node-guard"
	}

	client := common.NewDirectHTTPClient(substoreTimeout(cfg))
	colURL := substoreURL(cfg, "api/collection/"+collection)

	getResp, err := client.Get(colURL)
	if err != nil {
		return "", fmt.Errorf("GET Sub-Store collection: %w", err)
	}
	defer getResp.Body.Close()

	getBody, err := io.ReadAll(io.LimitReader(getResp.Body, 4<<20))
	if err != nil {
		return "", fmt.Errorf("read Sub-Store collection response: %w", err)
	}
	if getResp.StatusCode < 200 || getResp.StatusCode >= 300 {
		return "", fmt.Errorf("GET Sub-Store collection failed (status=%d): %s", getResp.StatusCode, strings.TrimSpace(string(getBody)))
	}

	var payload map[string]any
	if err := json.Unmarshal(getBody, &payload); err != nil {
		return "", fmt.Errorf("decode Sub-Store collection response: %w", err)
	}
	statusStr, _ := payload["status"].(string)
	colData, ok := payload["data"].(map[string]any)
	if statusStr != "success" || !ok || colData == nil {
		return "", fmt.Errorf("unexpected Sub-Store collection GET response: %s", string(getBody))
	}

	var process []any
	if rawProc, ok := colData["process"].([]any); ok {
		process = append(process, rawProc...)
	}

	opEntry := map[string]any{
		"type": "Script Operator",
		"args": map[string]any{
			"content":   scriptContent,
			"mode":      "script",
			"arguments": map[string]any{},
		},
		"customName": operatorName,
		"id":         operatorID,
		"disabled":   false,
	}

	replaced := false
	for idx, item := range process {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		id, _ := m["id"].(string)
		cname, _ := m["customName"].(string)
		if id == operatorID || cname == operatorName {
			if args, ok := m["args"].(map[string]any); ok {
				if prevContent, ok := args["content"].(string); ok {
					if conflictMsg, conflict := CheckWriterConflict(prevContent, opts.WriterID, time.Now().In(common.UTC8), writerConflictWindow); conflict {
						msg := fmt.Sprintf("collection=%s: %s", collection, conflictMsg)
						log.Printf("[WARNING] %s", msg)
						common.SendGotify(cfg, "egress-guard Sub-Store 写入冲突告警", msg, 7)
					}
				}
			}
			process[idx] = opEntry
			replaced = true
			break
		}
	}
	if !replaced {
		process = append(process, opEntry)
	}
	colData["process"] = process

	patchBytes, err := json.Marshal(colData)
	if err != nil {
		return "", fmt.Errorf("marshal Sub-Store PATCH body: %w", err)
	}
	patchReq, err := http.NewRequest(http.MethodPatch, colURL, bytes.NewReader(patchBytes))
	if err != nil {
		return "", fmt.Errorf("build Sub-Store PATCH request: %w", err)
	}
	patchReq.Header.Set("Content-Type", "application/json")

	patchResp, err := client.Do(patchReq)
	if err != nil {
		return "", fmt.Errorf("PATCH Sub-Store collection: %w", err)
	}
	defer patchResp.Body.Close()

	patchRespBytes, err := io.ReadAll(io.LimitReader(patchResp.Body, 4<<20))
	if err != nil {
		return "", fmt.Errorf("read Sub-Store PATCH response: %w", err)
	}
	if patchResp.StatusCode < 200 || patchResp.StatusCode >= 300 {
		return "", fmt.Errorf("PATCH Sub-Store collection failed (status=%d): %s", patchResp.StatusCode, strings.TrimSpace(string(patchRespBytes)))
	}

	var patchJSON map[string]any
	if err := json.Unmarshal(patchRespBytes, &patchJSON); err != nil {
		return "", fmt.Errorf("decode Sub-Store PATCH response: %w", err)
	}
	if pStatus, _ := patchJSON["status"].(string); pStatus != "success" {
		return "", fmt.Errorf("Sub-Store collection PATCH failed: %s", string(patchRespBytes))
	}

	_, rawYAML, err := FetchSubStoreYAML(cfg)
	if err != nil {
		return "", err
	}
	log.Printf("[INFO] Sub-Store updated (blocked=%d, ranked=%d, pool=%d) and ClashMeta YAML validated",
		len(opts.BlockedKeys), len(opts.RankedKeys), len(opts.PoolKeys))
	return rawYAML, nil
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

func runRemoteSSH(hostCfg config.OpenClashHostSpec, remoteCmd, stdinData string) (string, error) {
	innerArgs := append([]string{}, hostCfg.SSHOptions...)
	innerArgs = append(innerArgs, hostCfg.SSHHost, remoteCmd)

	var cmdName string
	var cmdArgs []string
	if hostCfg.JumpHost != "" {
		quotedInner := make([]string, 0, len(innerArgs)+1)
		quotedInner = append(quotedInner, "ssh")
		for _, a := range innerArgs {
			quotedInner = append(quotedInner, shellQuote(a))
		}
		cmdName = "ssh"
		cmdArgs = append(cmdArgs, hostCfg.JumpOptions...)
		cmdArgs = append(cmdArgs, hostCfg.JumpHost, strings.Join(quotedInner, " "))
	} else {
		cmdName = "ssh"
		cmdArgs = innerArgs
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, cmdName, cmdArgs...)
	if stdinData != "" {
		cmd.Stdin = strings.NewReader(stdinData)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("SSH failed on %s (%v): %s", hostCfg.Name, err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

// SyncOpenClashHost safely updates an OpenClash provider YAML with backup, syntax check, and auto-rollback.
func SyncOpenClashHost(hostCfg config.OpenClashHostSpec, rawYAML string, rollbackDelay int) error {
	clashBin := hostCfg.ClashBin
	if clashBin == "" {
		clashBin = "/etc/openclash/clash"
	}
	clashDir := hostCfg.ClashDir
	if clashDir == "" {
		clashDir = "/etc/openclash"
	}

	ts := time.Now().Unix()
	backupPath := fmt.Sprintf("%s.bak.%d", hostCfg.ProviderPath, ts)
	newPath := fmt.Sprintf("%s.new.%d", hostCfg.ProviderPath, ts)
	flagPath := fmt.Sprintf("/tmp/ai_node_guard_rollback_%d.flag", ts)

	if _, err := runRemoteSSH(hostCfg, "cat > "+newPath, rawYAML); err != nil {
		return err
	}

	applyScript := fmt.Sprintf(
		"set -e; "+
			"if [ -f %s ]; then cp -a %s %s; fi; "+
			"touch %s; "+
			"nohup sh -c 'sleep %d && if [ -f %s ]; then "+
			"if [ -f %s ]; then cp -a %s %s; fi; "+
			"/etc/init.d/openclash reload >/dev/null 2>&1 || true; "+
			"rm -f %s; fi' >/dev/null 2>&1 & "+
			"mv %s %s; "+
			"%s -t -d %s -f %s; "+
			"/etc/init.d/openclash reload",
		hostCfg.ProviderPath, hostCfg.ProviderPath, backupPath,
		flagPath,
		rollbackDelay, flagPath,
		backupPath, backupPath, hostCfg.ProviderPath,
		flagPath,
		newPath, hostCfg.ProviderPath,
		clashBin, clashDir, hostCfg.ConfigPath,
	)

	if _, err := runRemoteSSH(hostCfg, applyScript, ""); err != nil {
		restoreScript := fmt.Sprintf(
			"if [ -f %s ]; then cp -a %s %s; fi; /etc/init.d/openclash reload >/dev/null 2>&1 || true; rm -f %s",
			backupPath, backupPath, hostCfg.ProviderPath, flagPath,
		)
		if _, restoreErr := runRemoteSSH(hostCfg, restoreScript, ""); restoreErr != nil {
			log.Printf("[ERROR] Immediate restore failed on %s (auto-rollback armed): %v", hostCfg.Name, restoreErr)
		}
		return err
	}

	verifyScript := fmt.Sprintf("sleep 3 && pgrep -f 'clash' >/dev/null && rm -f %s", flagPath)
	if _, err := runRemoteSSH(hostCfg, verifyScript, ""); err != nil {
		restoreScript := fmt.Sprintf(
			"if [ -f %s ]; then cp -a %s %s; fi; /etc/init.d/openclash reload >/dev/null 2>&1 || true; rm -f %s",
			backupPath, backupPath, hostCfg.ProviderPath, flagPath,
		)
		if _, restoreErr := runRemoteSSH(hostCfg, restoreScript, ""); restoreErr != nil {
			log.Printf("[ERROR] Immediate restore failed on %s (auto-rollback armed): %v", hostCfg.Name, restoreErr)
		}
		return err
	}

	log.Printf("[INFO] OpenClash host %s synced and verified; auto-rollback cancelled", hostCfg.Name)
	return nil
}

func proxyInSet(p common.Proxy, keySet map[string]struct{}) bool {
	if len(keySet) == 0 {
		return false
	}
	fullKey := common.NodeKeyFromProxy(p)
	if _, ok := keySet[fullKey]; ok {
		return true
	}
	baseKey := common.ProxyServer(p) + ":" + common.StringField(p, "port")
	_, ok := keySet[baseKey]
	return ok
}

func rankIndexOf(p common.Proxy, rankMap map[string]int) int {
	fullKey := common.NodeKeyFromProxy(p)
	if idx, ok := rankMap[fullKey]; ok {
		return idx
	}
	baseKey := common.ProxyServer(p) + ":" + common.StringField(p, "port")
	if idx, ok := rankMap[baseKey]; ok {
		return idx
	}
	return math.MaxInt
}

func stripTagClean(name, poolTag string, renameRe *regexp.Regexp) string {
	out := name
	if poolTag != "" {
		tagRe := regexp.MustCompile(`(?i)\s*` + regexp.QuoteMeta(poolTag) + `\s*`)
		out = tagRe.ReplaceAllString(out, " ")
	}
	if renameRe != nil {
		out = renameRe.ReplaceAllString(out, " ")
	}
	out = strings.Join(strings.Fields(out), " ")
	return strings.TrimSpace(out)
}

// ExportProxyProvider writes a filtered or renamed ClashMeta proxy-provider YAML file.
func ExportProxyProvider(cfg *config.Config, allProxies []common.Proxy, blockedKeys map[string]struct{}) error {
	return ExportProxyProviderWithOptions(cfg, allProxies, OperatorRenderOptions{BlockedKeys: blockedKeys})
}

// ExportProxyProviderWithOptions writes a filtered/renamed and optionally ranked ClashMeta proxy-provider YAML file.
func ExportProxyProviderWithOptions(cfg *config.Config, allProxies []common.Proxy, opts OperatorRenderOptions) error {
	if strings.TrimSpace(cfg.Output.ProviderPath) == "" {
		return fmt.Errorf("output.provider_path is required for proxy_provider export")
	}
	outPath := config.ResolvePath(cfg.BaseDir, cfg.Output.ProviderPath)
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return fmt.Errorf("create output parent dir: %w", err)
	}

	action := strings.ToLower(strings.TrimSpace(cfg.Output.Action))
	if action == "" {
		action = "rename"
	}
	if action != "rename" && action != "drop" {
		return fmt.Errorf("unsupported output.action: %s", cfg.Output.Action)
	}

	renameFrom := cfg.Output.RenameFrom
	if renameFrom == "" {
		renameFrom = "(?i)AI专用"
	}
	renameRe, err := regexp.Compile(renameFrom)
	if err != nil {
		return fmt.Errorf("compile output.rename_from %q: %w", renameFrom, err)
	}
	renameTo := cfg.Output.RenameTo
	if renameTo == "" {
		renameTo = "AI风控排除"
	}
	poolTag := strings.TrimSpace(opts.PoolTag)
	if poolTag == "" {
		poolTag = "[AI专用]"
	}
	discoveryMode := len(opts.PoolKeys) > 0

	rankMap := make(map[string]int, len(opts.RankedKeys))
	for idx, k := range opts.RankedKeys {
		if _, exists := rankMap[k]; !exists {
			rankMap[k] = idx
		}
	}

	type activeSlot struct {
		idx   int
		rank  int
		proxy common.Proxy
	}
	var activeSlots []activeSlot

	exported := make([]common.Proxy, 0, len(allProxies))
	for _, p := range allProxies {
		blocked := proxyInSet(p, opts.BlockedKeys)
		if blocked && action == "drop" {
			continue
		}
		clone := make(common.Proxy, len(p))
		for k, v := range p {
			clone[k] = v
		}
		name := common.ProxyName(clone)
		inPool := proxyInSet(clone, opts.PoolKeys)

		if discoveryMode {
			if blocked {
				if renameRe.MatchString(name) {
					clone["name"] = renameRe.ReplaceAllString(name, renameTo)
				} else {
					clone["name"] = stripTagClean(name, poolTag, renameRe)
				}
			} else if inPool {
				hasTag := strings.Contains(strings.ToLower(name), strings.ToLower(poolTag))
				if strings.Contains(strings.ToLower(poolTag), "ai专用") {
					hasTag = renameRe.MatchString(name)
				}
				if !hasTag {
					clone["name"] = strings.TrimSpace(poolTag + " " + name)
				}
				activeSlots = append(activeSlots, activeSlot{
					idx:   len(exported),
					rank:  rankIndexOf(clone, rankMap),
					proxy: clone,
				})
			} else if renameRe.MatchString(name) || strings.Contains(strings.ToLower(name), strings.ToLower(poolTag)) {
				clone["name"] = stripTagClean(name, poolTag, renameRe)
			}
		} else {
			if blocked && action == "rename" {
				if renameRe.MatchString(name) {
					clone["name"] = renameRe.ReplaceAllString(name, renameTo)
				}
			} else if !blocked && renameRe.MatchString(name) {
				activeSlots = append(activeSlots, activeSlot{
					idx:   len(exported),
					rank:  rankIndexOf(clone, rankMap),
					proxy: clone,
				})
			}
		}

		exported = append(exported, clone)
	}
	if len(exported) == 0 {
		return fmt.Errorf("proxy_provider export produced 0 proxies; aborting write")
	}

	if len(rankMap) > 0 && len(activeSlots) > 1 {
		origIndices := make([]int, len(activeSlots))
		for i, s := range activeSlots {
			origIndices[i] = s.idx
		}
		sort.SliceStable(activeSlots, func(i, j int) bool {
			return activeSlots[i].rank < activeSlots[j].rank
		})
		for i, slot := range activeSlots {
			exported[origIndices[i]] = slot.proxy
		}
	}

	rawOut, err := yaml.Marshal(clashMetaDoc{Proxies: exported})
	if err != nil {
		return fmt.Errorf("marshal proxy_provider YAML: %w", err)
	}
	tmpPath := outPath + ".tmp"
	if err := os.WriteFile(tmpPath, rawOut, 0o644); err != nil {
		return fmt.Errorf("write proxy_provider temp file %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, outPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("rename proxy_provider file %s: %w", outPath, err)
	}
	log.Printf("[INFO] Exported proxy-provider YAML (%d proxies, %d blocked, %d ranked, action=%s) -> %s",
		len(exported), len(opts.BlockedKeys), len(opts.RankedKeys), action, outPath)
	return nil
}

// SyncAll updates Sub-Store, exports proxy-provider YAML, and/or syncs OpenClash hosts based on sync_mode.
func SyncAll(cfg *config.Config, blockedKeys map[string]struct{}, allProxies []common.Proxy) error {
	return SyncAllWithOptions(cfg, allProxies, OperatorRenderOptions{BlockedKeys: blockedKeys})
}

// SyncAllWithOptions syncs Sub-Store, proxy-provider YAML, and OpenClash hosts using full ranking/pool options.
func SyncAllWithOptions(cfg *config.Config, allProxies []common.Proxy, opts OperatorRenderOptions) error {
	syncMode := cfg.SyncMode
	if syncMode == "" {
		syncMode = "substore_only"
	}

	if syncMode == "proxy_provider" {
		return ExportProxyProviderWithOptions(cfg, allProxies, opts)
	}

	rawYAML, err := UpdateSubStoreCollectionWithOptions(cfg, opts)
	if err != nil {
		return err
	}
	if strings.TrimSpace(cfg.Output.ProviderPath) != "" {
		if err := ExportProxyProviderWithOptions(cfg, allProxies, opts); err != nil {
			return err
		}
	}

	if syncMode == "substore_only" {
		log.Printf("[INFO] sync_mode=substore_only; OpenClash will pull updates on its interval")
		return nil
	}
	if syncMode != "substore_and_openclash" {
		return fmt.Errorf("unsupported sync_mode: %s", syncMode)
	}

	rollbackDelay := cfg.OpenClash.RollbackDelaySeconds
	if rollbackDelay <= 0 {
		rollbackDelay = 120
	}
	for _, hostCfg := range cfg.OpenClash.Hosts {
		if err := SyncOpenClashHost(hostCfg, rawYAML, rollbackDelay); err != nil {
			return err
		}
	}
	return nil
}
