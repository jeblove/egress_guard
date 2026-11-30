# Egress Guard

面向 Mihomo / OpenClash 与 Sub-Store 生态的旁路出口守卫工具：定期通过独立 `mihomo` sidecar 对指定分组节点执行并发多维地区风控与延迟探测，按节点真实 `(server, port)` 与出口 IP 状态机自动隔离异常出口，并在动态换 IP 或恢复后自动放回。

Egress Guard is a concurrent sidecar prober for Mihomo / OpenClash and Sub-Store. It probes candidate proxies through isolated listener slots for geo-restrictions and high latency, excludes affected nodes via Sub-Store or `proxy-provider` YAML exports, and automatically restores them when exit IPs rotate or recover.

## 核心特性

- **无侵入旁路探测**：使用独立的 `mihomo` sidecar 进程与隔离端口，不影响现网路由器或主服务运行。
- **精准剥离而非整节点删除**：通过 Sub-Store Script Operator 将异常节点从目标前缀分组（如 `AI专用`）中摘除，保留该节点在其他日常分组中的使用。
- **多维探测与防抖状态机**：
  - 结合出口 IP / 地区码（Cloudflare trace `loc`）与目标服务响应状态（如地区重定向、403/451 等）进行判定。
  - **临时网络抖动免疫**：`ConnectError` / `ReadTimeout` 记为 `TEMP_ERROR`，不触发拉黑。
  - **连续失败防抖**：默认连续 `2` 次确认为地区受限（`BLOCKED_GEO`）才执行排除。
- **动态 IP 自动恢复**：定时复检已排除节点，当检测到出口 IP 变更或连续 `2` 次恢复 `OK` 时自动解除排除。
- **最小健康节点熔断**：当可用节点数低于阈值（默认 `min_healthy_nodes: 2`）时触发熔断并保留现有可用列表，同时支持 Gotify 告警推送。
- **双同步模式（`sync_mode`）**：
  - `substore_only`（默认）：仅更新 Sub-Store Script Operator，由 OpenClash 按周期自动拉取。
  - `substore_and_openclash`：同步 Sub-Store 后通过 SSH 触发 OpenClash 侧配置刷新，内置备份、语法校验与 2 分钟自动回滚保护。

## 目录结构

```text
.
├── cmd/
│   └── egress-guard/
│       └── main.go                 # CLI 入口
├── internal/
│   ├── common/                     # 节点键生成、UTC+8 时间、HTTP 与 Gotify 工具
│   ├── config/                     # YAML 配置加载与默认值
│   ├── guard/                      # 并发调度、主流程编排与熔断控制
│   ├── prober/                     # Mihomo sidecar 多槽位管理与多维探测
│   ├── state/                      # 纯 Go SQLite 状态机与防抖/恢复逻辑
│   └── syncer/                     # Sub-Store 同步、内置过滤脚本模板与 OpenClash 联动
├── config/
│   └── config.example.yaml         # 配置模板（复制为根目录 config.yaml 后使用）
├── deploy/                         # systemd timer/service 与发布脚本
├── docs/                           # 设计文档
├── Makefile                        # 构建、测试与交叉编译入口
└── go.mod
```

## 快速开始

### 1. 构建准备

- Go 1.24+（零 CGO，内置纯 Go SQLite 驱动 `modernc.org/sqlite`）
- 将兼容的 `mihomo`（Clash Meta）二进制放入 `bin/mihomo` 并赋予可执行权限（OpenWrt 可直接指向 `/etc/openclash/core/clash_meta`）。

```bash
# 编译当前平台单二进制
make build

# 或交叉编译 linux/amd64 与 linux/arm64
make build-all
```

### 2. 配置

```bash
cp config/config.example.yaml config.yaml
```

按实际环境编辑 `config.yaml`（`config.yaml` 已加入 `.gitignore`，切勿提交到仓库）：

- `substore`：Sub-Store 地址、后端路径与目标 Collection 名称
- `probe`：`include_pattern`、超时时间、`concurrency`（默认 `8`）、连续确认次数、受限地区码列表（`blocked_regions`）
- `gotify`：告警推送配置（可选）
- `sync_mode`：默认 `substore_only`

### 3. 运行与常用命令

```bash
# 仅探测并记录状态，不修改 Sub-Store（推荐首次上线先观察）
./bin/egress-guard --config config.yaml --dry-run

# 限制探测前 N 个节点（用于快速验证）
./bin/egress-guard --config config.yaml --dry-run --limit 5

# 正式运行（探测并同步 Sub-Store）
./bin/egress-guard --config config.yaml

# 强制同步当前数据库中的排除集合到 Sub-Store
./bin/egress-guard --config config.yaml --force-sync

# 查看所有已追踪节点的最新状态
./bin/egress-guard --config config.yaml --status
```

## 测试

```bash
go test -v ./...
```

## License

[MIT](LICENSE)
