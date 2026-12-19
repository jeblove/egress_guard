# 待办

- [x] 完成 Sub-Store Collection 备份与 OpenClash `custom.yaml` 结构核对。
- [x] 实现 `mihomo` sidecar 旁路探测与多维地区风控判定。
- [x] 实现 SQLite 节点状态机、防抖隔离、动态 IP 自动恢复与熔断保护。
- [x] 实现 Sub-Store Script Operator 注入与 `sync_mode` 开关（默认 `substore_only`）。
- [x] 完成单元测试与本地实测验证，部署至独立生产机（`/opt/prod/ai-node-guard`，默认网关直走主路由）并以 `--dry-run` 观察模式运行。
- [x] 观察多轮 `--dry-run` 日志确认误判率为零后，切为正式 Sub-Store 同步模式并稳定运行。
- [x] 排查大量节点出现 `ConnectError` 的网络/路由原因（已定位开发机重复实例经 Exit Node 与旁路由套娃所致；清理重复实例后生产机直连探测恢复正常，并补齐双写冲突告警与防套娃自检提示）。
- [x] 将当前 Python 版本保留在独立分支（`legacy/python`），主干切为 Go 重构（零 CGO 单静态二进制 + 单 `mihomo` 多槽位并发探测）。
- [x] 扩展更多节点质量/规则管理能力（已支持 `max_latency_ms` 延迟异常治理、`source` 通用文件/URL 输入与 `proxy_provider` 直接导出兼容）。
