# 出口节点风控自动检测与排除方案（`egress-guard`）

> 状态：**核心功能已上线观察（`--dry-run`）**（更新时间：2026-11-29 UTC+8）

## 1. 背景与目标

在多节点代理环境中（Sub-Store 聚合订阅 + OpenClash / Mihomo 消费），由于共享出口 IP 可能被目标服务（如 Google / Gemini）标记地区风控或重定向，导致 AI 专用出口分组不可用。

本项目旨在通过旁路隔离探测定期检查目标分组中的候选节点，确认地区风控异常后按节点真实 `(server, port)` 与出口 IP 自动将其排除出目标分组，并在出口 IP 更换或风控解除后自动恢复。

## 2. 链路结构

- **OpenClash / Mihomo 侧**：
  - 通过 `proxy-providers` 定期拉取 Sub-Store 集合输出。
  - 目标策略组（如 `🤖 AI出口`）通过正则 `filter: '(?i)(AI专用)'` 筛选候选节点。
- **Sub-Store 侧**：
  - 聚合上游多个订阅源，支持通过 Script Operator 在不删除节点的前提下动态调整节点标签或属性。
- **旁路运行环境**：
  - 独立运行 `mihomo` 二进制作为旁路 sidecar，使用隔离本地端口逐个切换探测，不影响主路由线上连接。

## 3. 核心设计原则

1. **按节点真实标识（IP / 服务器）而非节点名称判断与排除**：
   - 主键：`server:port`（若存在 `ws-opts.headers.Host`，则拼为 `server:port|ws_host`，避免复用同一入口域名/端口的节点误杀）。
   - 出口追踪：记录探测看到的真实公网 `exit_ip`。
2. **旁路隔离探测，零干扰线上流量**：
   - 使用独立的 `mihomo` 旁路实例和隔离端口，仅拉取匹配 `include_pattern` 的候选节点进行探测。
3. **仅从目标分组排除，不误杀其他分组**：
   - 在 Sub-Store 目标 Collection 中通过 Script Operator 将命中黑名单节点的名称标签 `AI专用` 替换为 `AI风控排除`（不删除节点本身）。
   - 其他日常/通用策略组仍可正常使用该节点，且无需改动路由器规则结构。
4. **仅排除风控异常，不因临时超时拉黑**：
   - 连接超时、TLS 抖动等归类为 `TEMP_ERROR`（仅记录状态），不加入黑名单。
   - 仅当明确命中地区风控信号并经防抖复测确认后，才标记为 `BLOCKED_GEO` 并排除。
5. **动态 IP 自动复活与熔断保护**：
   - 已排除节点以较低频率（如每 6 小时）在旁路复测；若 `exit_ip` 变更或连续 2 次探测正常，自动移出黑名单恢复使用。
   - 若排除后剩余健康节点低于安全阈值（如 `< 2` 个），触发熔断保护停止继续剔除，并通过 Gotify 发送告警（UTC+8）。

## 4. 探测判定维度

1. **`https://www.cloudflare.com/cdn-cgi/trace`**：提取真实 `exit_ip` 与 `loc`（若 `loc` 为已知不支持地区，直接判定 `BLOCKED_GEO`）。
2. **`https://generativelanguage.googleapis.com/v1beta/models`**：检测是否返回明确的地区封锁响应（`User location is not supported for the API use` / `FAILED_PRECONDITION`）。
3. **`https://gemini.google.com/app` 与 `https://www.google.com/`**：无 Cookie 桌面 UA 检测是否重定向至受限域名（如 `google.cn` / `google.com.hk`）或地区不可用提示。

## 5. 同步模式开关（`sync_mode`）

- **`substore_only`（默认）**：仅更新 Sub-Store 黑名单/过滤脚本，并对生成的 YAML 执行 `yaml.safe_load` 语法校验；等待消费端按 `interval` 自动拉取生效。
- **`substore_and_openclash`（可选）**：更新 Sub-Store 并校验 YAML 语法后，按安全规范同步目标 OpenClash 设备（**备份原配置 → 本地语法校验 → 部署 2 分钟定时自动回滚 → 重载/刷新 provider → 验证通过后取消回滚**）。

## 6. 目录结构

```text
egress-guard/
├── src/egress_guard/        # 核心源码与 sub_store_operator.js 模板
├── config/config.example.yaml
├── deploy/                  # systemd unit 与部署脚本
├── docs/                    # 设计文档
├── tests/                   # 单元测试
├── bin/mihomo               # 复用的 clash_meta / mihomo 二进制（gitignored）
├── config.yaml              # 运行时配置（gitignored）
└── data/state.db            # SQLite 状态库（gitignored）
```

## 7. 实施检查与演进路线

- [x] 核对消费端 OpenClash `custom.yaml` `proxy-providers` 与 `(?i)(AI专用)` 过滤结构。
- [x] 建立独立部署目录与 `systemd` 定时任务（当前以 `--dry-run` 观察模式运行）。
- [ ] 正式同步稳定运行数天后，保留 Python 版本至独立分支，主干迁移至 Go 单静态二进制实现（支持 OpenWrt 单机直接部署与原生并发探测）。
