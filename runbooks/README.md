# 操作手册

先读 [操作权限](../policies/operations.md)，双仓分工与单入口四场景边界见 [架构蓝图](../docs/architecture.md)，数据结构见 [数据契约](../contracts/README.md)。缺失授权只请求一次，失败不换目标。

| 场景模块 | 权威手册 | 适用任务 |
| --- | --- | --- |
| **1. Bootstrap（设施接入与换机）** | [bootstrap.md](bootstrap.md)、[凭据手册](../vault/README.md) | 本机接入、双向 SSH 建信、后台 SSOT Runner 验收、前台遗留收口、真机 USB 绑定、换机证书恢复与设备退役 |
| **2. Upgrade（实例更新与同步）** | [upgrade.md](upgrade.md) | 核对 Skill 与实例版本差异、预检并门禁发布 `bootstrap.py upgrade`、刷新离线只读快照 |
| **3. Ops（设备互联与日常运维）** | [ops.md](ops.md)、[资产查询](../inventory/README.md) | 离线/在线状态查询、Tailscale / Runner / 服务实时探测、跨设备 SSH/SFTP 与真机 ADB 诊断 |
| **4. Project（项目接入与全生命周期执行）** | [project.md](../docs/project.md) | 工程发现与薄接入、本地执行、原生完整 CI、SSOT Runner `build`/`deploy`/`start`/`stop`/`restart`/`status`、APK 安装与任务恢复 |

修改远端配置前确认影响和恢复路径；汇报时分别列出已登记、已实测、未验项与 `main` 同步状态。
