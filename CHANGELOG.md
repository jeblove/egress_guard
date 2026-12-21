# Changelog

## 最近版本速览（保留最近 8 行）

| 版本 | 日期 | 一句话 |
| --- | --- | --- |
| 0.3.5 | 2026-12-21 | 常驻模式 `mihomo` 崩溃自动恢复，`probe_logs` 与失踪节点定期清理，并完成转公开前清理 |
| 0.3.4 | 2026-12-19 | 探测调度按 `node_key` 去重，并新增 Sub-Store 写入方标记与双写冲突告警 |
| 0.3.3 | 2026-12-13 | 修复节点标签漂移被误判为人工切换、导致故障节点锁 30 分钟不切走的问题 |
| 0.3.2 | 2026-12-07 | 新增 Antigravity 认证探测，覆盖“匿名全绿、认证后被 Google 判地区不支持”的盲区 |
| 0.3.1 | 2026-12-03 | 增强切优防抖与节点池粘性保护，避免健康节点因小幅评分波动频繁换 IP |
| 0.3.0 | 2026-12-02 | 进阶为 AI 节点加权智能选择、异步双循环热切换与 `fail_closed` 防泄露守卫 |
| 0.2.0 | 2026-11-30 | 主干切换为 Go 单静态二进制，并支持单 `mihomo` 多槽位并发探测 |
| 0.1.0 | 2026-11-29 | 完成核心探测、状态机、Sub-Store 联动及 systemd 观察模式部署 |

## [0.3.5] — 2026-12-21

### Fix（常驻模式 `mihomo` sidecar 崩溃后永久失明）

- **sidecar 存活检测与自动重启**：此前 `--daemon` 仅在候选节点列表变化时才重启旁路 `mihomo`；进程意外退出后所有 `SelectProxy` 持续失败，慢轨每轮报错、快轨主用守卫“盲守”，直到节点列表变化或手动重启服务。现 `MihomoSidecar` 通过 `cmd.Wait()` 维护原子存活标记并暴露 `Alive()`；`ensureAndPin` 发现同签名 sidecar 已退出时记录 `[WARNING]` 并重启，快轨 watchdog 也会在下一个 tick（默认 60s）内自行拉起，无需等待慢轨（默认 20 分钟）。未实现 `Alive()` 的 `Sidecar` 实现视为存活，接口保持兼容。
- **测试**：新增 `TestMihomoSidecarAlive`、`TestSidecarHolderEnsureAndPinRestartsDeadSidecar`、`TestSidecarHolderTreatsNonLivenessFakeAsAlive`、`TestSidecarHolderRestartFailureThenRecovery`、`TestRunDaemonWatchdogRecoversDeadSidecar`。

### Feat（SQLite 保留策略）

- **`probe_logs` 定期清理**：该表此前只写不删，常驻模式下约百万行/年无限增长。新增 `database.probe_log_retention_days`（默认 `14`，`0` = 永久保留）。
- **失踪节点清理**：`nodes` 表新增 `last_seen_at`（幂等列迁移，存量行回填为当前时间），每轮拉取订阅时刷新；超过 `database.stale_node_days`（默认 `30`，`0` = 不清理）未再出现的节点被删除。刻意不使用 `last_probe_at`：开启 `discovery` 时池外/已排除节点可能长期不被探测，按探测时间清理会丢失其排除状态。
- 清理在每轮节点池刷新**成功完成后**执行（单次与 `--daemon` 模式均生效）；`--dry-run`、订阅拉取或同步失败时跳过，清理失败仅记录 `[WARNING]`。
- **测试**：新增 `TestDatabaseRetentionDefaultsAndZero`、`TestPruneProbeLogs`、`TestPruneStaleNodes`、`TestRunGuardPrunesRetentionAndRespectsDryRunAndZero`。

### Chore（转公开前清理）

- **部署模板去私有化**：`deploy/*.service` 改用占位用户与路径 `/opt/egress-guard`，并增加 `NoNewPrivileges`、`PrivateTmp`、`ProtectSystem=strict`、`ProtectHome=read-only`、`ReadWritePaths` 加固；unit 文件名保持不变以兼容已有安装。
- **`deploy/deploy.sh` 不再覆盖生产配置**：源码目录按脚本位置推导，`PROD_DIR` 支持环境变量覆盖；目标 `config.yaml` 已存在时保留不动。
- **README 纠正**：Go 版本要求改为 1.26+（与 `go.mod` 一致）、clone 地址改为 `egress_guard`、Release 产物平台与命名与工作流保持一致。
- **CI**：增加 `go vet`、`go test -race` 与 `govulncheck`；`Makefile` 增加 `vet` 目标，`test` 启用 `-race`。

### Chore（许可证变更）

- **许可证由 MIT 切换为 MITNC-1.0**：将 [LICENSE](LICENSE) 替换为 [the-shop/mitnc](https://github.com/the-shop/mitnc) 的 `MITNC-1.0`（`SPDX-License-Identifier: LicenseRef-MITNC-1.0`，版权行沿用 `Copyright (c) 2026`），并同步更新 [README.md](README.md) 中的 `License` 说明（source-available，非 OSI 开源）。

## [0.3.4] — 2026-12-19

### Fix（探测调度去重）

- **`toProbe` 按 `node_key` 去重**：此前多订阅聚合或上游重复节点会导致同一轮探测中同一物理节点被连续调度 2 次（如 10 个池节点调度 19 次），既浪费探测请求，也会在单轮内把 `confirm_blocked_count` / `recovery_ok_count` 的防抖计数提前凑满。现每轮每个 `node_key` 仅探测一次并记录跳过数量。
- **测试**：新增 `TestToProbeDeduplicatesByNodeKey`。

### Feat（Sub-Store 双写冲突告警 & 防套娃自检提示）

- **写入方标记与冲突检测**：同步 Sub-Store Script Operator 时在脚本头部写入 `// egress-guard writer=<hostname> updated_at=<UTC+8>`；覆写前若发现其他 `writer` 在 1 小时内写入过同一 Operator，则记录 `[WARNING]` 并触发 Gotify 告警（对旧版无头注释脚本不误报）。
- **防套娃自检提示**：单轮探测 `>= 4` 个节点且 `>= 80%` 返回 `TEMP_ERROR` 时，抽样直连最多 3 个节点做 TCP 握手耗时检查；若至少 2 个握手 `< 10ms`，则在日志中提示可能经过了透明代理 / Exit Node 双重代理（健康轮次零开销）。
- **文档**：清理更新 [TODO.md](TODO.md) 中过时的部署路径与早期排查结论。
- **测试**：新增 `TestWriterMarkerAndConflictDetection`、`TestDetectTransparentProxy`。

## [0.3.3] — 2026-12-13

### Fix（人工覆盖误判）

- **节点标签漂移不再被误判为人工切换**：`manual_override_lock_minutes` 的判定从「显示名字符串比较」改为按 `node_key` 比较。Sub-Store 在排除/恢复节点时会把同一物理节点在 `[AI专用]` 与 `[AI风控排除]` 之间改名，旧逻辑会把守卫自己的切换误判成人工切换并锁定 30 分钟，导致故障节点无法及时切走（实测 US15 掉线后仍被锁到 10:48）。
- **测试**：新增 `TestEvaluateGroupManualOverrideIgnoresTagDrift`，覆盖“同一节点的旧名/新名不触发锁”；原 `TestEvaluateGroupManualOverrideLock`（不同节点仍锁）保持通过。

### Build

- `.gitignore` 增加 `.gocache/`、`.gopath/`：沙箱内需把 Go 构建缓存放到工作区，`~/.cache/go-build` 只读。

## [0.3.2] — 2026-12-07

### Fix（认证后地区封锁盲区）

- **新增 Antigravity（AI Code）认证探测**：`probe.aicode` 可选读取 `agy` 的 OAuth token，对每个节点请求 `https://aicode.googleapis.com/v1alpha:fetchConfig`。匿名 Google 端点会先返回 `401`，只有带认证才暴露 `LOCATION_NOT_ELIGIBLE`（如 `Detected location: CN`）；命中时判定 `BLOCKED_GEO` 并写入 `service_status.aicode`，从而覆盖“匿名全绿、认证后被 Google 判地区不支持”的节点（如 `104.245.13.231`）。
- **token 过期安全降级**：读取 token 文件时校验 `expiry`；token 缺失/过期或请求返回 `401` 仅记录 `WARN` 并把该维度标为 `UNKNOWN`，不会误判节点。token 由 `agy` CLI 使用时自动刷新，守卫仅只读。
- **token 内存自动刷新**：可选配置 `probe.aicode.client_id/client_secret/oauth_url/oauth_proxy`，access token 过期时用 `refresh_token` 在内存中换新（不写回 `agy` token 文件），避免探测因 token 过期而长期失效。
- **复测不被瞬时错误覆盖**：`suspect` 复测返回 `TEMP_ERROR` 时保留首次 `BLOCKED_GEO` 判定并继续完成二次确认，避免节点网络抖动把确定性的地区封锁判定冲掉（实测 `US06`/`US13`/`US15`/台湾 TK 专线均因此被正确排除）。
- **测试**：新增 `LoadAICodeToken`、`parseAICodeLocation` 以及代理链路主流程单测。

## [0.3.1] — 2026-12-03

> 注：v0.3.1 当时未单独打 tag / 发布二进制，其改动已包含在 v0.3.2 的发布产物中。

### Fix（防频繁换 IP 与池粘性保护）

- **空闲切优独立冷却与当前节点复测**：为 `controller.targets[].groups[]` 新增 `upgrade_cooldown_seconds`（默认 `3600` 秒），将“闲时切优”冷却与故障切换 `cooldown_seconds`（180 秒）解耦；在触发 `upgrade_on_idle` 切换前先对当前节点执行一次 `ReprobeFn` 原地复测，避免单次延迟抖动导致不必要地更换出口 IP。
- **全量池成员粘性保护**：新增 `discovery.pool_replace_score_delta`（默认 `15`）与 `SelectDiscoveryPoolWithStickiness`，保护仍在 `Tier 1` 健康的既有池成员及当前路由组正在使用的 `active_node` 不被微小分差踢出 Sub-Store 池。
- **保守默认示例**：`config/config.example.yaml` 默认将 `upgrade_on_idle` 设为 `false`，优先保持健康在用 IP 稳定。
- **订阅/节点池连续刷新失败去重告警**：新增 `daemon.pool_fail_alert_threshold`（默认 `3` 次）与 `daemon.pool_fail_alert_cooldown_minutes`（默认 `360` 分钟），当上游 Sub-Store 或池刷新连续失败达到阈值时发送去重 Gotify 告警，并在恢复成功后重置计数。

## [0.3.0] — 2026-12-02

### Feat（智能选线与无感热切换）— 加权评分、异步守护与防泄露保护

- **模式总开关与向后兼容**：新增 `guard_mode`（`exclude_only` / `smart_rank` / `smart_switch`）及各子模块独立 `enabled` 开关，默认保持 `exclude_only` 兼容现有部署。
- **Google `429`/`503` 限流识别与 Signaling 探测**：在 `prober` 中新增可配置 `endpoint_checks`（内置 `google_jetski`、`google_signaling`、`google_jetski_signaling`）、Google `/sorry/` 识别与 `body_block_markers`（如 `User location is not supported`）地区封锁文本检测，将限流归类为 `RATE_LIMITED` 降权与冷却，避免误杀为永久 `BLOCKED_GEO`；同时修正高延迟不再连坐同 `exit_ip` 节点。
- **可选多 AI 服务被动检测与 ASN/ISP 校验**：支持按需开启 `probe.services.openai` / `claude` 被动状态码与地区探测（其中 Claude 同时覆盖 `api.anthropic.com` 与 `claude.ai` Cloudflare 质询/地区封锁），并新增可选 `probe.ip_intel`（如 `ipwho.is`）真实 ASN/ISP 校验，防止伪住宅标签节点绕过 `require_residential`。
- **加权评分与全量池规划（`selector`）**：内置 `balanced` / `claude` / `gemini` / `gpt` 四套 Profile，综合健康状态、双延迟、住宅/原生属性、同地区亲和、低倍率/下载节点拥挤惩罚（`low_multiplier_penalty`）、共享 `exit_ip` 拥挤度与近期限流惩罚进行排序；支持 `discovery` 从全量节点低频/应急自动规划 Top-K AI 节点池，新增节点池质量退化重筛（`min_quality_nodes`、`min_top_score`）与应急重筛滑动窗口限流（`emergency_window_hours`、`emergency_max_runs`）及 Gotify 告急通知；输出排序支持 Sub-Store Script Operator 局部槽位重排、`proxy-provider` 导出与写入签名防抖。
- **Mihomo Controller 防抖热切换与 `fail_closed`**：支持零断连粘性、原地复测确认、冷却防抖、切前陈旧备用节点预检、嵌套组穿透、零重启 `PUT /providers/proxies/<name>` 热刷新，以及闲时切优（`upgrade_on_idle`）、人工手动切节点静默保护期（`manual_override_lock_minutes`，默认 30 分钟）、路由规则防漏/防漂移审计（`audit_rules`）与 `fail_closed`（`forbid_direct`、`REJECT-DROP` 黑洞熔断、精准 `DELETE /connections/<id>` 断链与 OpenWrt `fw4` 旁路由 Kill-Switch 脚本模板）。
- **异步双循环常驻模式（`--daemon`）**：后台周期性收集并排序热备池，前台短周期盯防当前主用节点并实现秒级切换与 Gotify 通知。

### Fix（稳定性修复）

- **旁路内核重名去重**：`prober` 在启动旁路 `mihomo` 前按节点名称去重，防止上游订阅包含重名节点导致内核启动失败。

### Docs（接入指南与规则模板）

- 新增首次接入指南 [docs/setup-guide.md](docs/setup-guide.md)、OpenClash 通用最小配置片段 [deploy/openclash/ai-egress-snippet.yaml](deploy/openclash/ai-egress-snippet.yaml) 与 AI 域名规则集模板 [deploy/rules/ai-domains.yaml](deploy/rules/ai-domains.yaml)，并细化 `README.md` 首次安装配置步骤与仓库相对路径链接。

## [0.2.0] — 2026-11-30

### Feat（重构与并发）— Go 单二进制与多槽位并发探测

- 保留 Python 版本至 `legacy/python` 分支，主干使用 Go 重写（零 CGO，内置 `modernc.org/sqlite` 与 `//go:embed` 脚本模板），支持 `linux/amd64` 与 `linux/arm64` 静态交叉编译。
- 为 `MihomoSidecar` 增加多 `worker-i` 选择器组与独立 `mixed` listener 槽位，支持通过 `probe.concurrency`（默认 `8`）并发探测，97 个节点一轮耗时由约 9 分钟缩短至约 73 秒。
- 支持 `source` 通用文件/URL 输入、`sync_mode: proxy_provider` 直接导出及 `probe.max_latency_ms` 延迟异常治理。
- 更新 `Makefile`、`deploy/deploy.sh` 与 `deploy/ai-node-guard.service`，完成 prod 切换验证。

## [0.1.0] — 2026-11-29

### Feat（核心）— 旁路出口探测与 Sub-Store 联动治理

- 实现独立 `mihomo` sidecar 启动与隔离端口探测，支持出口 IP / 地区码（`loc`）识别及 Google / Gemini 地区风控与重定向检测。
- 实现基于 `(server, port)`（含 `ws-opts.headers.Host` 区分）的 SQLite 节点状态机，支持 `TEMP_ERROR` 抖动免疫、连续失败防抖、动态 IP 变更恢复与定期复检恢复。
- 实现 Sub-Store Script Operator 自动注入与 YAML 校验，以及最小健康节点熔断和 Gotify 通知。
- 提供 `sync_mode` 开关（默认 `substore_only`，可选 `substore_and_openclash` 并带备份、语法校验与 2 分钟自动回滚保护）。
- 提供 `--dry-run`、`--force-sync`、`--probe-excluded`、`--limit`、`--status` CLI 参数与 `systemd` timer/service 部署模板。
- 补充状态机、节点键提取与 Sub-Store 脚本渲染的单元测试。
