# 出口节点智能守卫与防抖热切换方案（`egress-guard`）

> 状态：**Go 单静态二进制 + 智能排序与 Mihomo 防抖热切换已就绪**（更新时间：2026-12-21 UTC+8）

## 1. 背景与目标

在多节点代理环境中，仅靠剔除 `BLOCKED_GEO`（送中）节点仍存在三大痛点：

1. **自动组误选 `TEMP_ERROR` 节点**：直连超时节点留在列表前排时，`fallback` 策略组仍会选到通 `204` 但 AI 探测超时的节点。
2. **共享出口 `429`/`503` 限流**：多节点共用同一公网出口 IP 时，晚高峰 Google 长连接端点频繁 `503` 限流，但节点本身并非永久送中，不能按 `BLOCKED_GEO` 永久拉黑。
3. **生效滞后与长连接中断风险**：依赖订阅 `interval` 拉取响应慢，而无条件频繁切节点又会打断正在进行的 WebSocket / 长连接会话。

本项目通过 **“旁路热备池 + 加权评分 + Mihomo Controller 防抖热切换 + 可选 `fail_closed` 阻断”** 四层机制解决上述问题。

## 2. 模式开关与快慢双轨架构

### 2.1 三级运行模式（`guard_mode`）

- **`exclude_only`**：仅排除 `BLOCKED_GEO`（与初始版本完全兼容）。
- **`smart_rank`**：启用 `RATE_LIMITED` 识别、加权评分、Sub-Store / `proxy-provider` 健康排序与 `TEMP_ERROR` 沉底/可选降级。
- **`smart_switch`**：在 `smart_rank` 基础上联动 Mihomo REST Controller 执行防抖零断连热切换，并支持 `--daemon` 异步双循环常驻运行。

### 2.2 快慢双轨与零内核重启

```text
[慢轨: 后台热备池循环 / 低频 Discovery]
  全量或池内节点并发探测 -> SQLite 状态与评分 -> 按防抖签名 PATCH Sub-Store
  -> 可选 PUT /providers/proxies/<name> 热重载（不重启 OpenClash 内核）

[快轨: 前台主用守卫循环 (60s)]
  GET /proxies/<group> -> 仅探测当前生效节点 now -> 健康则保持不动（零断连）
  -> 确认故障/限流 -> 从热备池取第 1 合规健康节点 -> PUT /proxies/<group> 秒切 + Gotify 通知
```

## 3. 核心状态机与评分机制

### 3.1 探测判定维度与状态流转

1. **`https://www.cloudflare.com/cdn-cgi/trace`**：提取真实 `exit_ip`、`loc` 与基础 RTT `latency_ms`。
2. **`generativelanguage.googleapis.com` / `gemini.google.com` / `www.google.com`**：检测地区封锁、`429`/`503` 及 `/sorry/` 限流，记录 `target_latency_ms`。
3. **可配置 `endpoint_checks`**（如 `google_jetski`、`google_signaling`、`google_jetski_signaling`）：轻量检查 `429`/`503` 限流响应及 `body_block_markers` 地区封锁文本。
4. **可选 `services.openai` / `services.claude` 与 `ip_intel`**：被动检查对应服务接口 HTTP 状态与地区提示（Claude 同时检查 `api.anthropic.com` 与 `claude.ai`），分别写入 `service_status` JSON，供策略组 Profile 按服务过滤；支持可选 `ip_intel` 进行真实 ASN/ISP 住宅属性校验。
5. **可选认证 AI Code 探测（`probe.aicode`）**：匿名 Google 接口（`generativelanguage`、`claude`、`endpoint_checks`）都会先返回 `401`，无法暴露“认证后按 IP 判地区”的风控。开启后读取 `agy` 的 OAuth token，对每个节点请求 `aicode.googleapis.com/v1alpha:fetchConfig`，返回 `LOCATION_NOT_ELIGIBLE`（如 `Detected location: CN`）即判 `BLOCKED_GEO` 并写入 `service_status.aicode`；token 过期或 `401` 时降级为 `UNKNOWN`，不误判。

状态分层：
- `BLOCKED_GEO`：连续命中 `confirm_blocked_count`（默认 `2`）后排除，并连坐传播至同一 `exit_ip` 的活跃节点（受 `circuit_breaker` 保护）。
- `RATE_LIMITED`：绝不触发 `BLOCKED_GEO` 拉黑；触发热切换（默认阈值 `1`）并在评分中施加时间衰减冷却惩罚，同时对其同 `exit_ip` 兄弟节点施加软降权。
- `HIGH_LATENCY` / `TEMP_ERROR`：不连坐同 IP 兄弟节点；`TEMP_ERROR` 默认排序沉底，若配置 `temp_error_demote_count > 0` 可按独立短周期（如 `1h`）临时移出并快速恢复。

### 3.2 多场景加权评分（`internal/selector`）

`Tier 1 (OK+合规) > Tier 2 (OK+不满足Profile严格约束) > Tier 3 (UNKNOWN) > Tier 4 (RATE_LIMITED/HIGH_LATENCY/SUSPECT) > Tier 5 (TEMP_ERROR) > Tier 6 (BLOCKED/EXCLUDED)`

内置四套权重预设：`balanced`、`claude`、`gemini`、`gpt`，综合计算：健康基础分 + 延迟曲线分 + 住宅/原生权重 + 同地区亲和（热切时）+ 偏好地区权重 − 低倍率/下载节点拥挤惩罚 − 共享 `exit_ip` 拥挤惩罚 − 近期限流冷却惩罚 + 稳定性微调。当节点池健康/优质节点数或 Top-1 评分低于阈值时触发应急全量重筛，并受滑动窗口预算与 Gotify 告急告警保护。

## 4. 防泄露谨慎模式（`fail_closed`）

针对对真实 IP / 地区敏感的 AI 场景，支持纵深防泄露保护：

1. **`forbid_direct` 守卫**：发现策略组处于 `DIRECT` 时立即强制切往最优健康节点（或 `REJECT-DROP`）并关闭原有 `DIRECT` 连接；并在 `--dry-run` / 运行日志中审计组内是否误含 `DIRECT`。
2. **黑洞熔断**：当不存在任何满足 Profile 约束的健康节点时，自动将策略组切至 `REJECT-DROP`（或降级至 `REJECT`）并推送高优告警；待合规节点恢复后自动切回。
3. **精准断链**：切换或阻断时按 `close_connections_on_switch`（`blocked_only` / `always` / `never`）通过 `DELETE /connections/<id>` 仅清理经过该策略组与旧节点的活跃连接。
4. **路由器级兜底**：提供 `deploy/killswitch/openwrt-ai-killswitch.sh`，在 OpenWrt `fw4` (`nftables`) 层拦截 OpenClash 重启空窗期的直连转发。

## 5. 目录结构

- `cmd/egress-guard/`：CLI 入口（单次运行 / `--daemon` / `--dry-run` / `--force-discovery` / `--status`）
- `internal/config/`：YAML 解析、`guard_mode` 预设与 Profile 权重合并
- `internal/common/`：节点标识、UTC+8、Gotify、地区与住宅/原生标签解析
- `internal/state/`：纯 Go SQLite 状态机、幂等列迁移、`group_states` 与 `meta`；每轮节点池刷新成功后按 `database.probe_log_retention_days`（默认 14 天）清理 `probe_logs`，按 `nodes.last_seen_at` 与 `database.stale_node_days`（默认 30 天）清理已从订阅消失的节点
- `internal/prober/`：`mihomo` 多槽位并发 sidecar 与多维探测；sidecar 暴露 `Alive()`，`--daemon` 模式下慢轨/快轨发现进程意外退出会自动重启
- `internal/selector/`：加权评分引擎与全量 AI 节点池规划
- `internal/syncer/`：Sub-Store Script Operator、签名防抖、`proxy-provider` 导出与 SSH 安全联动
- `internal/controller/`：Mihomo REST 客户端、防抖热切换与 `fail_closed` 守卫
- `internal/guard/`：单次编排与异步双循环守护调度
