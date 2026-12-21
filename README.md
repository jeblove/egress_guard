# Egress Guard

面向 Mihomo / OpenClash 与 Sub-Store 生态的旁路 AI 出口智能守卫与无感热切换工具：在独立 `mihomo` sidecar 旁路探测地区风控与限流状态的基础上，支持全量自动筛选规划 AI 节点池、多场景加权评分排序、Mihomo Controller 防抖零断连热切换，以及可选的严谨防泄露 `fail_closed` 保护。

Egress Guard is a concurrent sidecar prober, weighted router, and failover controller for Mihomo / OpenClash and Sub-Store. It detects geo-restrictions and `429`/`503` rate limits, ranks standby nodes by latency, residential/native attributes, region affinity, and shared exit IP congestion, and performs hysteresis-protected hot-switching without dropping healthy long-lived connections.

## 核心特性

- **三级运行模式总开关（`guard_mode`）+ 独立子模块开关**：
  - `exclude_only`：经典模式，仅排除 `BLOCKED_GEO` 风控送中节点（100% 向后兼容）。
  - `smart_rank`：在排除之外增加 `429`/`503` 限流识别、`TEMP_ERROR` 沉底/降级与加权排序（自动更新 Sub-Store / `proxy-provider` 排序，无需操作路由器 API）。
  - `smart_switch`：完整模式，在排序之外联动 Mihomo Controller 实现“健康零断连粘性 + 故障防抖热切换”。
- **异步双循环热备与快慢轨（`--daemon`）**：
  - **后台热备池收集**：定期在旁路 sidecar 并发探测候选池，提前计算评分与备用榜；可选启用 `discovery` 从全量订阅自动规划 Top-K AI 节点池，低频刷新、危机重筛，并支持通过 `PUT /providers/proxies/<name>` 热重载 provider，避免重启 OpenClash 内核。
  - **前台主用守卫**：默认每 `60s` 仅探测策略组当前生效节点 `now`（耗时数秒），确认异常或限流后直接切换到已预热的第 1 顺位备用节点，并发送 Gotify 通知。
- **多 AI 场景加权评分（`ranking.profiles`）**：
  - 内置 `balanced`（住宅略优先于同区）、`claude`（住宅强优先）、`gemini`（同区亲和优先）、`gpt` 四套权重模板，结合延迟、低倍率/下载节点拥挤惩罚、共享 `exit_ip` 拥挤度与近期限流冷却惩罚动态排序。
- **Google `429`/`503` 限流检测与可选分服务探测**：
  - 支持可配置 `probe.endpoint_checks`（例如 `google_daily_signaling`、`google_jetski_signaling`）识别 `429`/`503`、`/sorry/` 限流及 `User location is not supported` 地区封锁，单独归类 `RATE_LIMITED` 降权与切换，绝不误杀进 `BLOCKED_GEO` 黑名单。
  - 支持按需开启 `probe.services.openai` / `claude` 被动状态码/地区检测（仅被动检查响应状态）。
- **防抖零断连热切换、闲时切优 & 严谨防泄露（`fail_closed` + `audit_rules`）**：
  - 当前节点只要处于 `OK` 且未超延迟阈值就保持不动，绝不打断 WebSocket / 长连接；支持闲时低连接数下自动切回更高分优选节点（`idle_upgrade`）。
  - 启用 `fail_closed` 后：支持禁止落入 `DIRECT`（`forbid_direct`）、无合规健康节点时自动切入 `REJECT-DROP` / `REJECT` 熔断、切换或阻断时精准 `DELETE /connections/<id>` 切断旧节点残留连接，并在切换时执行 `audit_rules` 路由防漏审计。
  - 提供 OpenWrt `fw4` (`nftables`) 路由器级 Kill-Switch 模板（[openwrt-ai-killswitch.sh](deploy/killswitch/openwrt-ai-killswitch.sh)）应对内核重启空窗期，以及 AI 域名规则集模板（[ai-domains.yaml](deploy/rules/ai-domains.yaml)）。

> [!TIP]
> **防泄露最佳实践（Claude 等强风控 AI）**：建议在 OpenClash 的 AI 规则前置屏蔽 `UDP/443`（防止 QUIC/HTTP3 绕过或回退），策略组配置中不放 `DIRECT` 并保留 `REJECT-DROP` / `REJECT`，再搭配 `fail_closed.enabled: true` 与路由器 `fw4` Kill-Switch 脚本。

## 目录结构

```text
.
├── cmd/
│   └── egress-guard/
│       └── main.go                       # CLI 入口（支持单次运行与 --daemon 异步常驻）
├── internal/
│   ├── common/                           # 节点键、UTC+8 时间、Gotify、地区与住宅/原生标签解析
│   ├── config/                           # YAML 配置加载、guard_mode 与 Profile 权重解析
│   ├── controller/                       # Mihomo REST 客户端、防抖热切换与 fail_closed 守卫
│   ├── guard/                            # 单次编排、异步双循环 daemon 与熔断控制
│   ├── prober/                           # Mihomo sidecar 多槽位探测、限流检查与可选 AI 探测
│   ├── selector/                         # 加权评分引擎与全量 AI 节点池规划
│   ├── state/                            # 纯 Go SQLite 状态机（幂等列迁移、group_states、meta）
│   └── syncer/                           # Sub-Store Script Operator、排序防抖与 provider 导出
├── config/
│   └── config.example.yaml               # 完整配置模板（复制为 config.yaml 后使用）
├── deploy/
│   ├── ai-node-guard.service             # oneshot systemd unit
│   ├── ai-node-guard.timer               # systemd timer
│   ├── ai-node-guard-daemon.service      # --daemon 常驻守护 systemd unit
│   ├── deploy.sh                         # 编译与发布脚本
│   ├── killswitch/
│   │   └── openwrt-ai-killswitch.sh      # OpenWrt fw4/nftables 防泄露 Kill-Switch 模板
│   ├── openclash/
│   │   └── ai-egress-snippet.yaml        # OpenClash / Mihomo 通用最小接入片段模板
│   └── rules/
│       └── ai-domains.yaml               # ClashMeta / Mihomo AI 域名规则集模板（Claude/GPT/Gemini）
├── docs/
│   ├── design.md                         # 架构与状态机设计文档
│   └── setup-guide.md                    # 首次接入指南（Sub-Store + OpenClash / 无 Sub-Store）
├── Makefile
└── go.mod
```

## 快速开始

> [!NOTE]
> 如果你是首次接入 OpenClash + Sub-Store（或无 Sub-Store 纯本地模式），完整联动步骤与配置片段见：[首次接入指南](docs/setup-guide.md) · [OpenClash 最小配置片段](deploy/openclash/ai-egress-snippet.yaml)。

### 1. 获取二进制与 `mihomo` 内核

**方式 A：从源码编译（需要 Go 1.26+）**

```bash
git clone https://github.com/jeblove/egress_guard.git
cd egress_guard
make build          # 生成 bin/egress-guard（或 make build-all 交叉编译 amd64/arm64）
```

**方式 B：直接下载 Release 预编译产物**

从 GitHub Releases 下载对应平台的归档包（`linux` 的 `amd64`/`arm64`/`arm`、`darwin` 的 `amd64`/`arm64` 为 `.tar.gz`，`windows` 的 `amd64` 为 `.zip`，命名格式 `egress-guard-<tag>-<os>-<arch>.tar.gz|zip`，附 `checksums.txt`），解压后将 `egress-guard` 放到 `bin/egress-guard` 并 `chmod +x bin/egress-guard`（Windows 为 `egress-guard.exe`）。

**准备旁路探测内核 `mihomo`**：

将兼容的 `mihomo`（Clash Meta）二进制放到 `bin/mihomo` 并赋予执行权限（若直接运行在 OpenWrt 旁路由上，也可在 `config.yaml` 中将 `probe.mihomo_binary` 直接指向 `/etc/openclash/core/clash_meta`）。

### 2. 最小化配置（首次只需改 3 处）

```bash
cp config/config.example.yaml config.yaml
```

打开 `config.yaml`，首次试用建议先使用 **`guard_mode: smart_rank`**（无需改动路由器 API，只负责探测并更新节点池排序）：

1. **`substore`（数据源）**：填写你的 Sub-Store 地址 `base_url`、私有路径 `backend_path` 与聚合订阅名 `collection`（会自动向该 Collection 注入 Script Operator，无需手动写 JS）。
   - *无 Sub-Store 用户*：将 `source.type` 改为 `url`（填机场订阅链接）或 `file`，并开启 `output_provider.enabled: true` 导出标准 `proxy-provider` 文件。
2. **`discovery.enabled: true`（可选）**：开启后会自动从全量节点里筛选低延迟、非送中、优先住宅的 Top-K 节点打上 `[AI专用]` 标签；若你已在 Sub-Store 手动标好 `[AI专用]`，保持 `false` 即可。
3. **`controller`（进阶）**：仅当切换为 `guard_mode: smart_switch`（热切换）时，填写 OpenClash / Mihomo 的 `external-controller` 地址与 `secret`。

> `config.yaml` 已加入 `.gitignore`，切勿提交到仓库。

### 3. 验证与启动

```bash
# 第一步：演练模式（只探测并打印评分榜与拟操作，不修改任何线上配置）
./bin/egress-guard --config config.yaml --dry-run

# 第二步：确认无误后，单次执行同步
./bin/egress-guard --config config.yaml

# 第三步：常驻守护模式（后台维护热备池 + 前台 60s 主用守卫秒切）
./bin/egress-guard --config config.yaml --daemon
```

其他常用命令：

```bash
# 开启 discovery 时，立即触发一次全量重筛规划
./bin/egress-guard --config config.yaml --force-discovery

# 查看所有已追踪节点的池标记、评分、延迟、类型与状态
./bin/egress-guard --config config.yaml --status
```

## 测试

```bash
go test -v ./...
go test -race ./...
```

## License

[MITNC-1.0](LICENSE) (`LicenseRef-MITNC-1.0`) — derived from [the-shop/mitnc](https://github.com/the-shop/mitnc) (source-available, not OSI open source; excludes Anthropic, PBC and its affiliates/systems).
