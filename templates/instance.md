# 私有基础设施 CMDB

本仓库是当前用户的私有基础设施状态权威与 Actions 控制面。先读 [操作权限](policies/operations.md)、[架构蓝图](docs/architecture.md) 和 [操作手册](runbooks/README.md)。

- **唯一登记来源**：本库 `main` 下的 [资产清单](inventory/README.md)、[部署路由](inventory.json) 与 [凭据索引](vault/README.md)，规范见 [数据契约](contracts/README.md)。
- **跨项目调用**：仅收到仓库地址时只读发现；日常 Bootstrap、设备直连与项目 Workflow 统一通过用户级 `infra` Skill 驱动。
- **受管文件与安全红线**：实例身份与受管文件摘要记录在 `.infra.json`；禁止提交明文凭据、解密身份或未审查的工作流，禁止手改自动生成的派生视图。
