# egress-guard

本项目用于定期旁路检测出口节点的地区风控/可用性状态，按节点真实 `(server, port)`（含 `ws-opts.headers.Host`）与 `exit_ip` 标识自动从 Sub-Store 排除异常节点并支持动态 IP 恢复，后续可扩展至通用节点与规则治理。

## 目录结构

- **核心源码**：`src/egress_guard/`
- **配置模板**：`config/config.example.yaml`（运行时复制为 `config.yaml`，已通过 `.gitignore` 排除）
- **部署模板**：`deploy/`
- **设计文档**：[docs/design.md](docs/design.md)
- **单元测试**：`tests/`

## 开发与提交规范

- **测试命令**：`python3 -m unittest discover -s tests -v`
- **Git Commit Message**：使用 `<type>(<scope>): <中文描述>` 格式（例如 `feat(guard): ...`、`fix(prober): ...`、`docs(repo): ...`），除专业术语外尽量使用中文。
- **公开仓库安全边界**：本项目计划后续在 GitHub 转为 Public，严禁将真实凭据、Token、个人域名、内网真实地址或运行时数据库提交到 Git；本地私有环境与拓扑信息统一记录在 `AGENTS.local.md`（已加入 `.gitignore`）。
