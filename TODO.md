# 待办

- [x] 完成 Sub-Store Collection 备份与 OpenClash `custom.yaml` 结构核对。
- [x] 实现 `mihomo` sidecar 旁路探测与多维地区风控判定。
- [x] 实现 SQLite 节点状态机、防抖隔离、动态 IP 自动恢复与熔断保护。
- [x] 实现 Sub-Store Script Operator 注入与 `sync_mode` 开关（默认 `substore_only`）。
- [x] 完成单元测试与本地实测验证，部署至 `/opt/prod/ai-node-guard` 并以 `--dry-run` 观察模式运行。
- [ ] 观察多轮 `--dry-run` 日志确认误判率为零后，切为正式 Sub-Store 同步模式并稳定运行数天。
- [ ] 排查大量节点出现 `ConnectError` 的网络/DNS 原因。
- [ ] 将当前 Python 版本保留在独立分支（如 `legacy/python`），主干切为 Go 重构（单静态二进制，支持 OpenWrt / Linux / Windows 直接部署与并发探测）。
- [ ] 扩展更多节点质量/规则管理能力（如延迟异常治理、通用 YAML / `proxy-provider` 导出兼容）。
