# infra 源码维护

先读 [操作权限](policies/operations.md)、[架构蓝图](docs/architecture.md)、[操作手册](runbooks/README.md) 和 [Skill](skills/infra/SKILL.md)。完整文档分工见 [README SSOT 索引](README.md#文档-ssot-索引)。

## 源码仓红线

- 仅收到仓库地址时只读发现，不初始化实例、不安装、不派发。
- 实际基础设施操作始终读写用户绑定的私有 CMDB 实例 `main`；本仓空清单仅用于新实例初始化与合成测试。
- 禁止把任何个人资产、主机身份、部署路由、加密材料或实例拓扑产物写回本源码仓。
- 遵守文档 SSOT：任何规范只在对应权威文档（[架构蓝图](docs/architecture.md)、[数据契约](contracts/README.md)、[接入手册](runbooks/bootstrap.md)、[升级手册](runbooks/upgrade.md)、[运维手册](runbooks/ops.md)、[项目手册](docs/project.md)、[凭据手册](vault/README.md) 等）定义与修改，其他文档只作相对链接引用，禁止跨文档复制粘贴同一段规则。

## 维护与验证步骤

1. 维护前检查 `git status` 和上游 `origin/main` 变化，不修改并行未提交工作区。
2. 修改代码、契约、文档或模板后，运行 `python scripts/infra.py check` 和 `python -m unittest discover -s tests -v`。
3. 涉及 Skill 或打包模板变更时，在隔离的用户目录实测 `uvx --from . install-skill`。
4. 独立核验源码仓、私有实例仓与目标设备的生效范围，不以源码单测代替真机或私有实例验收。
