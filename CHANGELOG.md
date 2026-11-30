# Changelog

## 最近版本速览（保留最近 8 行）

| 版本 | 日期 | 一句话 |
| --- | --- | --- |
| 0.2.0 | 2026-11-30 | 主干切换为 Go 单静态二进制，并支持单 `mihomo` 多槽位并发探测 |
| 0.1.0 | 2026-11-29 | 完成核心探测、状态机、Sub-Store 联动及 systemd 观察模式部署 |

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
