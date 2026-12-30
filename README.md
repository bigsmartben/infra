# infra

`infra` 是个人基础设施 Agent Skill、数据契约、运维工具与私有 CMDB 工作流模板的**唯一源码仓**。每个用户用本仓的 Skill 管理自己独立的私有 CMDB 实例仓（`<owner>/infra-cmdb`），源码仓本身只保留空种子与合成测试，**不存放任何个人资产、主机身份、部署路由或密文**。

## 文档 SSOT 索引

本仓库实行文档单一事实来源（SSOT）：每类规则只在唯一权威文档中定义和维护，其他文档仅通过相对链接引用，不跨文档复制正文。

| 主题域 | 权威文档（SSOT） | 说明 |
| --- | --- | --- |
| 仓库入口与安装 | [README.md](README.md) | 源码仓定位、`uvx` 安装、源码验证与本索引 |
| 源码维护规约 | [AGENTS.md](AGENTS.md) | 源码仓维护红线、SSOT 维护要求与验证步骤 |
| 全局架构蓝图 | [docs/architecture.md](docs/architecture.md) | 双仓职责、全局参考物理架构图、Runner 口径、两层契约与适配器蓝图 |
| 操作权限红线 | [policies/operations.md](policies/operations.md) | 权限来源、风险分级、凭据隔离与脱敏规则 |
| 数据与契约规范 | [contracts/README.md](contracts/README.md) | 当前生效契约规范（配合 `contracts/schema.json` 与 `contracts/examples.json`） |
| 跨项目 Skill 指引 | [skills/infra/SKILL.md](skills/infra/SKILL.md) | 安装至 `~/.agents/skills/infra/` 后的独立执行入口 |
| 运维总路由 | [runbooks/README.md](runbooks/README.md) | 按四场景导航至 Bootstrap、Upgrade、Ops 与 Project 权威手册 |
| 设施接入与换机（场景 1） | [runbooks/bootstrap.md](runbooks/bootstrap.md) | Bootstrap 两题、后台 SSOT Runner 托管、Windows/Linux/macOS 接入与退役 |
| 实例更新与同步（场景 2） | [runbooks/upgrade.md](runbooks/upgrade.md) | 本地 Skill 安装、实例原地升级与离线快照同步 |
| 设备互联与运维（场景 3） | [runbooks/ops.md](runbooks/ops.md)、[inventory/README.md](inventory/README.md) | 资产查询、实时状态探测、跨设备 SSH/SFTP 与真机诊断 |
| 凭据与签名恢复 | [vault/README.md](vault/README.md) | Vault 规范、Apple 开发/发布签名备份与隔离恢复 |
| 项目接入与执行（场景 4） | [docs/project.md](docs/project.md) | 工程发现、标准入口约定、本地/CI/SSOT Runner 全生命周期执行及恢复 |
| 实例模板与验收用例 | [templates/instance.md](templates/instance.md)、[templates/onboarding.md](templates/onboarding.md)、[features/README.md](features/README.md) | 私有实例说明模板、登记样例与 BDD 验收用例 |

## 安装与发现

仅收到仓库地址时先读 [操作权限](policies/operations.md)、[架构蓝图](docs/architecture.md)、[操作手册](runbooks/README.md) 和 [Skill](skills/infra/SKILL.md)，不安装或派发。在已授权的终端安装用户级 Skill（可在仓库地址后追加 `@` 和审查过的完整提交号）：

```powershell
uvx --from git+https://github.com/bigsmartben/infra install-skill
```

本地源码副本使用 `uvx --from . install-skill`，安装路径为 `~/.agents/skills/infra`。未向 PyPI 发布；重复安装会核对摘要并拒绝覆盖本地手改。直接读取源码时，以源码根目录替代 Skill 目录运行 `scripts/bootstrap.py`。

## 典型入口

- **Bootstrap（设施接入与换机）**：说「初始化我的基础设施」或「完成本机接入」，按 [bootstrap.md](runbooks/bootstrap.md) 发现/创建私有实例并完成节点接入。
- **Upgrade（实例更新与同步）**：说「升级私有 CMDB」或「刷新离线快照」，按 [upgrade.md](runbooks/upgrade.md) 预检、门禁合入并同步快照。
- **Ops（设备互联与日常运维）**：说「验证这两台设备的双向 SSH」或「从指定节点取回文件」，按 [ops.md](runbooks/ops.md) 与 [资产查询](inventory/README.md) 直连操作，无需 Actions。
- **Project（项目接入与全生命周期执行）**：说「为当前项目接入执行节点」或「在指定节点部署/启动当前项目」，按 [project.md](docs/project.md) 和 [Skill](skills/infra/SKILL.md) 执行。

## 升级与源码验证

- **实例升级**：升级本机 Skill 不会自动修改私有实例。实例原地升级与快照同步步骤见 [升级手册](runbooks/upgrade.md)。
- **源码验证**：在源码仓运行 `python scripts/infra.py check` 和 `python -m unittest discover -s tests -v`，并在隔离用户目录实测 `uvx --from . install-skill`。真实设备注册、业务部署、网络变更与锁屏验收均在私有实例与目标设备上独立留证，不属于源码单测。
