# Changelog

## 最近版本速览（保留最近 8 行）

| 版本 | 日期 | 一句话 |
| --- | --- | --- |
| 0.3.0 | 2026-12-01 | 进阶为 AI 节点加权智能选择、异步双循环热切换与 `fail_closed` 防泄露守卫 |
| 0.2.0 | 2026-11-30 | 主干切换为 Go 单静态二进制，并支持单 `mihomo` 多槽位并发探测 |
| 0.1.0 | 2026-11-29 | 完成核心探测、状态机、Sub-Store 联动及 systemd 观察模式部署 |

## [0.3.0] — 2026-12-01

### Feat（智能选线与无感热切换）— 加权评分、异步守护与防泄露保护

- **模式总开关与向后兼容**：新增 `guard_mode`（`exclude_only` / `smart_rank` / `smart_switch`）及各子模块独立 `enabled` 开关，默认保持 `exclude_only` 兼容现有部署。
- **Google `429`/`503` 限流识别与独立状态**：在 `prober` 中新增可配置 `endpoint_checks`（默认示例内置 `https://jetski-webchannel.googleapis.com`）与 Google `/sorry/` 识别，将限流归类为 `RATE_LIMITED` 降权与冷却，避免误杀为永久 `BLOCKED_GEO`；同时修正高延迟不再连坐同 `exit_ip` 节点。
- **可选多 AI 服务被动检测**：支持按需开启 `probe.services.openai` / `claude` 被动状态码与地区探测。
- **加权评分与全量池规划（`selector`）**：内置 `balanced` / `claude` / `gemini` / `gpt` 四套 Profile，综合健康状态、双延迟、住宅/原生属性、同地区亲和、共享 `exit_ip` 拥挤度与近期限流惩罚进行排序；支持 `discovery` 从全量节点低频/应急自动规划 Top-K AI 节点池，输出排序同步支持 Sub-Store Script Operator 局部槽位重排、`proxy-provider` 导出与写入签名防抖。
- **Mihomo Controller 防抖热切换与 `fail_closed`**：支持零断连粘性、原地复测确认、冷却防抖、切前陈旧备用节点预检、嵌套组穿透、零重启 `PUT /providers/proxies/<name>` 热刷新，以及 `fail_closed`（`forbid_direct`、`REJECT-DROP` 黑洞熔断、精准 `DELETE /connections/<id>` 断链与 OpenWrt `fw4` Kill-Switch 脚本模板）。
- **异步双循环常驻模式（`--daemon`）**：后台周期性收集并排序热备池，前台短周期盯防当前主用节点并实现秒级切换与 Gotify 通知。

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
