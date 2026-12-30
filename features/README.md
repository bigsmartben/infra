# BDD 验收用例

对外保持单一入口，对内按四个正交场景组织。详见[核心场景](agent.feature)与[架构蓝图](../docs/architecture.md#单入口与四场景正交划分)。用户只负责必要的登录和授权。

| 场景模块 | 用户目标 | 验收依据 |
| --- | --- | --- |
| **1. Bootstrap（设施接入与换机）** | 让设备、网络、后台 SSOT Runner、真机和证书成为可用底座 | [bootstrap.md](../runbooks/bootstrap.md)与[清单](../inventory/README.md)可定位资源、访问路径和实测结果，缺项可续补 |
| **2. Upgrade（实例更新与同步）** | 让本地 Skill、私有 CMDB 受管文件与离线快照保持版本对齐 | [upgrade.md](../runbooks/upgrade.md)预检、托管门禁合入与快照核验通过，不改资产与项目映射 |
| **3. Ops（设备互联与日常运维）** | 业务无关的跨设备状态查询、直连、服务与真机排查 | [ops.md](../runbooks/ops.md)按方向核对身份、签名、主机名与传输摘要，无需 Actions |
| **4. Project（项目接入与全生命周期执行）** | 业务仓零自建 Runner 接入，在指定节点跑通研发与交付闭环 | [project.md](../docs/project.md)经本地 / 原生 CI / SSOT Runner 完成 `build`/`deploy`/`start`/`stop`/`restart`/`status` 并返回统一回执 |

## 用例目录

各场景可分开使用，整体架构蓝图见[架构蓝图](../docs/architecture.md)。下表列出本仓全部 BDD 验收用例文件：

| 用例文件 | 功能 | 场景数 |
| --- | --- | --- |
| [agent.feature](agent.feature) | 单入口四场景收口、SSOT Runner 远程部署与启停基础能力及项目解耦 | 8 |
| [topology.feature](topology.feature) | 两层契约、自动生成物理拓扑与原子提交 | 4 |
| [device-onboarding.feature](device-onboarding.feature) | 新设备入网并打通 SSH 免密互访 | 5 |
| [diagnostics.feature](diagnostics.feature) | 查设备状态，定位网络或 SSH 访问故障 | 2 |
| [home-network.feature](home-network.feature) | 在外地访问家庭网络和 NAS，取回指定文件 | 2 |
| [development.feature](development.feature) | 初始化或重建开发环境 | 1 |
| [build-and-deploy.feature](build-and-deploy.feature) | 在指定 Runner 上执行任务并取回结果 | 8 |
| [credentials.feature](credentials.feature) | 备份和恢复密钥与开发者证书 | 2 |
| [operations.feature](operations.feature) | 部署基础服务并在故障后恢复 | 2 |
| [cloud.feature](cloud.feature) | 接入云服务器，核对费用和续期 | 2 |
| [domains.feature](domains.feature) | 为指定服务配置域名和 HTTPS 访问 | 1 |
| [retirement.feature](retirement.feature) | 设备遗失或退役后撤销访问 | 1 |
| [android.feature](android.feature) | 接入手机并验证远程调试 | 4 |
| [project-onboarding.feature](project-onboarding.feature) | 仓库接入｜业务仓库独立使用共享基础设施 | 5 |
