# 首次接入指南（Sub-Store + OpenClash / 无 Sub-Store 模式）

如果你是第一次部署 `egress-guard`，且当前 Sub-Store 与 OpenClash 尚未建立配套配置，可按以下步骤从零完成接入。

---

## 方案选择

| 场景 | 适用人群 | 数据流向 |
|---|---|---|
| **方案 A：Sub-Store + OpenClash（推荐）** | 已部署 Sub-Store（Docker / Unraid / VPS）与 OpenClash | 上游订阅 → Sub-Store Collection（自动注入 Script Operator）→ OpenClash `proxy-provider` |
| **方案 B：无 Sub-Store 纯本地/URL 模式** | 仅使用 OpenClash / Mihomo，不想额外维护 Sub-Store | 上游订阅 URL/本地文件 → `egress-guard` 探测排序并导出 `output_provider` YAML → OpenClash 本地 `file` provider |

---

## 第一步：Sub-Store 准备（仅方案 A 需要）

1. 在 Sub-Store 中创建一个**聚合订阅（Collection）**（例如命名为 `ai-pool`），把你的机场订阅加入该 Collection。
2. **无需手动编写或粘贴 JS 脚本**：`egress-guard` 会在每次同步时自动向该 Collection 注入并更新 `Script Operator`。
3. 关于 `[AI专用]` 节点标签，有两种方式任选其一：
   - **自动规划（推荐）**：在 `config.yaml` 中开启 `discovery.enabled: true`，`egress-guard` 会自动从全量节点中筛选低延迟、非送中、优先住宅/原生的 Top-K 节点，并自动为其加上 `[AI专用]` 前缀（封控节点自动移除或标记为 `AI风控排除`）。
   - **手动筛选**：保持 `discovery.enabled: false`，仅在 Sub-Store 中自行给特定节点命名加上 `[AI专用]`，程序只对带该标签的节点做排除与排序。

---

## 第二步：OpenClash / Mihomo 配置

参考通用配置片段：[ai-egress-snippet.yaml](file:///opt/code/ai-node-guard/deploy/openclash/ai-egress-snippet.yaml)，将对应段落合入你的 OpenClash 配置文件：

1. **`proxy-providers`**：
   - 方案 A：配置 `substore` 指向 `http://<substore-host>:<port>/<backend-path>/download/collection/<collection-name>?target=ClashMeta`。
   - 方案 B：将 `type` 设为 `file`，`path` 指向 `egress-guard` 的 `output_provider.path`。
2. **`proxy-groups`**：
   - 创建 `🤖 AI出口`（`select`）和 `🤖 AI出口(自动)`（`fallback`），使用 `filter: "(?i)(AI专用)"`。
   - **防泄露要点**：`🤖 AI出口` 的 `proxies` 列表中**不要放 `DIRECT`**，建议只放 `🤖 AI出口(自动)` 与 `REJECT-DROP`。这只影响 AI 流量熔断，不会影响国内直连。
3. **`rule-providers` 与 `rules`**：
   - 直接订阅 `MetaCubeX/meta-rules-dat` 的 `anthropic.mrs`、`openai.mrs`、`google-gemini.mrs`（社区自动维护），并按需叠加本仓库的 [ai-domains.yaml](file:///opt/code/ai-node-guard/deploy/rules/ai-domains.yaml)。
   - 在 AI 规则前添加精确作用域的 `UDP/443` 拦截规则（阻断 QUIC/HTTP3 绕过，同样不影响国内直连）。
4. **`external-controller`（仅 `smart_switch` 模式需要）**：
   - 在 OpenClash 设置中确保已启用外部控制端口（如 `9090`）与 `secret`，并在 `egress-guard` 的 `config.yaml` 中填入对应的 `controller.endpoints`。

---

## 第三步：配置并启动 `egress-guard`

1. 复制配置模板：
   ```bash
   cp config/config.example.yaml config.yaml
   ```
2. 按实际环境填写 `substore`（或 `source` + `output_provider`）、`probe`、`ranking`、`controller`。
3. 渐进式上线验证：
   ```bash
   # 1. 先跑演练模式，确认探测结果、评分与拟修改节点符合预期（不写入任何变更）
   ./bin/egress-guard --config config.yaml --dry-run

   # 2. 单次实测同步（推荐初次先用 guard_mode: smart_rank 或 exclude_only）
   ./bin/egress-guard --config config.yaml

   # 3. 确认无误后，开启 guard_mode: smart_switch 并以守护进程运行
   ./bin/egress-guard --config config.yaml --daemon
   ```
4. 生产常驻部署可参考 [deploy.sh](file:///opt/code/ai-node-guard/deploy/deploy.sh) 与 [ai-node-guard-daemon.service](file:///opt/code/ai-node-guard/deploy/ai-node-guard-daemon.service)。
