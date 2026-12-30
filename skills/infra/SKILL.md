---
name: infra
description: 在任意工程构建、部署、启停、探活、运行完整 CI、接入项目、按指定设备执行、查询或恢复任务、核验历史产物及安装 APK。管理私有 CMDB、升级与同步实例、接入或续接 Windows、Linux、macOS、Runner、SSH、服务与签名凭据，支持仅凭仓库地址只读发现。
---

# infra

对外只保留本单入口。先读 `policies/operations.md`，按 `runbooks/README.md` 与下方四场景路由。只收到仓库地址时加读 `docs/architecture.md`，止于只读发现。以本文件所在目录为根，直接读源码时用源码根目录；用绝对路径调用根下脚本，保持业务目录不变。下文路径均相对该根。涉及私有资源才使用绑定，先核身，取 `commits/main` 的完整 SHA，再用同一 `?ref=$sha` 读实例 `AGENTS.md`、权限与对应手册。不要用安装包空清单替代实例。

**跨场景自动串联**：单次请求跨越多个场景时（例如“先接入本机再部署当前项目”“先升级实例再跑构建”），按依赖顺序 `Upgrade → Bootstrap → Ops / Project` 自动编排，互不串层，分段汇报各场景结果，不丢失原始目标。

## 1. Bootstrap（设施接入与换机）

用于“完成本机接入”“初始化我的基础设施”“新 Mac 恢复环境”“挂载测试手机”“退役旧设备”，详见 `runbooks/bootstrap.md`。区分仅发起任务与正式节点接入：用 `scripts/bootstrap.py discover` 只读发现，按授权绑定。正式接入或续接只问尚缺的角色，在专用实例副本操作。自托管 Runner 的安装与后台服务收口唯一归属 Bootstrap：在 Harness 中经用户交互确权（登录、补问尚缺角色、提权与冲突清理确认）后托管为系统无窗口后台服务（见 `docs/architecture.md`），日常运行零配置、零前台窗口。手机按手册用 `scripts/onboard.py --phone` 核对宿主及 USB/ADB。换机、签名与恢复见 `vault/README.md`，包括真实 Mac 隔离验收。

## 2. Upgrade（实例更新与同步）

用于“升级私有 CMDB”“同步最新模板”“刷新离线快照”，详见 `runbooks/upgrade.md`。核对本地 Skill 与私有实例版本差异，在干净实例 `main` 克隆外执行 `scripts/bootstrap.py upgrade --checkout` 预检并审查 diff 与迁移报告；获准后在全新克隆加 `--publish` 经托管 `consistency` 门禁原地合入实例 `main`。实例升级不改资产事实与项目映射。变更后用 `scripts/bootstrap.py snapshot --checkout` 刷新本机离线只读快照。

## 3. Ops（设备互联与日常运维）

用于**业务无关**的跨设备直连、状态查询、文件传输、服务访问与真机诊断（如“查设备/Runner 状态”“把文件传到某台机”“验证双向 SSH”“抓手机 logcat”），详见 `runbooks/ops.md`、`inventory/README.md` 与 `contracts/README.md`。区分登记、实测与实时可用性，用 `scripts/infra.py status/capabilities/route/get/put/exec` 按方向取证并核对 SHA-256。离线快照仅用于只读查询，不得据此执行或派单。

## 4. Project（项目接入与全生命周期执行）

用于“接入当前项目”“构建当前项目”“在指定设备上构建/部署/启动/停止/重启/探活当前项目”“跑一下完整 CI”“把刚才的包安装到手机”“恢复上次任务”，详见 `docs/project.md`。

1. 查进度、找回执或“把刚才的包安装到手机”先定位原运行或原产物；仅安装需额外核实安装权限。按 `docs/project.md` 使用 `scripts/workflow.py recover`、`scripts/infra.py fetch-build` 或指定宿主的 `scripts/infra.py install-apk` 验收原任务。
2. 在原工程读指令和 Git 状态，用 `scripts/workflow.py inspect` 发现工程入口，涉及私有能力再加 `--private`。判断“接入当前项目”、首次任务、增量或已有能力，只补缺项并登记极薄映射后继续原请求；严禁在工程或用户目录私自安装、前台启动 `run.cmd` / `run.sh`。
3. 按 `docs/project.md` 选路执行：本地工程入口或 `scripts/workflow.py local`、业务原生 Actions `scripts/workflow.py ci`，或经授权 SSOT Runner 的 `scripts/infra.py build`、`deploy`、`start`、`stop`、`restart`、`status --component`，返回包含版本、目标节点、运行记录、产物摘要与存活/健康状态的统一回执。
