# 场景 4：Project（项目接入与全生命周期执行）

本文是场景 4 的权威文档，统一规范业务仓接入、标准生命周期入口约定、薄映射登记、执行选路（本地 / 原生 CI / SSOT Runner）、任务恢复与 APK 安装验收。权限边界见[操作权限](../policies/operations.md)，两层职责与零业务 Runner 口径见[架构蓝图](../docs/architecture.md)。

## 1. 工程发现与接入范围判断

在原业务目录先读适用的 `AGENTS.md`、项目说明、工作区和子模块配置，私下核对 Git 根目录、远端、分支、HEAD、暂存和未提交改动，保留原目录、分支和用户修改。运行安装目录下的 `python scripts/workflow.py inspect` 只读列出工程线索（不执行业务代码）。需要核对私有能力时追加 `--private` 只读对照绑定 `main` 的项目记录：`active` 逐项比对操作、组件、目标和完整提交；`unregistered` 表示无匹配记录；`review_legacy` 需审查原记录；`revoked` 停止。

| 用户意图 | 要完成的范围 |
| --- | --- |
| 接入当前项目 | 分析整个工程，按需补工程说明、标准生命周期入口、验收和业务仓工作流；只有需要私有资源时才单独核对薄映射授权 |
| 首次具体任务 | 只补该任务缺项，保留最初版本与产物要求，授权满足后继续原任务 |
| 新增能力 | 只追加新平台、操作或目标，回归已有能力，不得重写无关配置 |
| 已接入 | 直接使用既有入口，核查本次变化与前提，失败只恢复未完成部分 |

新增正式节点或托管后台 Runner 唯一归属[接入手册](../runbooks/bootstrap.md)（严禁在业务工程或用户目录私自安装、前台拉起 `run.cmd` / `run.sh`）。撤销某个项目授权不应影响其他工程或设备自检。业务仓改动、私库登记及执行结果分开汇报。

## 2. 业务仓标准入口约定与薄映射登记

业务仓在自身提交内维护标准生命周期入口脚本（支持 `.py`、`.sh`、`.ps1`），零业务专属 Runner、零硬编码到 `infra` 底座。执行器在隔离源码树与净化后的环境变量中调用入口，通过标准 `INFRA_*` 环境变量传入请求上下文：

- 输入变量：`INFRA_OPERATION`（`build` / `deploy` / `start` / `stop` / `restart` / `status`）、`INFRA_PROJECT`、`INFRA_COMPONENT`、`INFRA_TARGET`、`INFRA_KIND`（`service` / `desktop` / `mobile`）、`INFRA_PLATFORM`、`INFRA_REVISION`、`INFRA_ARTIFACT`、`INFRA_OUTPUT_DIR`、`INFRA_BUNDLE_DIR`、`INFRA_DEPLOY_DIR`、`INFRA_STATE_DIR`、`INFRA_LAUNCH`、`INFRA_RESULT_FILE`。
- `build`：向 `INFRA_OUTPUT_DIR` 写入产物文件（含声明的 `artifact`）或兼容在源码根目录产出单文件 `artifact`；执行器统一打包为 `bundle.zip` 并生成逐文件 SHA-256 清单。
- `deploy`：执行器先将已核验的 `bundle.zip` 的 `bin/*` 解压到 `INFRA_BUNDLE_DIR`，再调用业务入口完成投递/安装/更新并记录部署状态。若 `launch=true` 且探活未报存活，继续执行 `start`。
- `start` / `stop` / `restart` / `status`：业务入口执行对应动作并向 `INFRA_RESULT_FILE` 写入 JSON 对象（至少含布尔字段 `alive`、`healthy`，可选 `probe` 摘要，禁止包含秘密）。执行器要求 `start`/`restart` 后 `alive=true` 且 `healthy=true`，`stop` 后 `alive=false`，`status` 如实上报。
- 移动端 `mobile`：`build` 仍由业务仓在构建宿主产出 APK；`deploy`、`start`、`stop`、`restart`、`status` 可直接复用基础设施的 USB/ADB 通用实现（需在授权记录提供 `package` 与 `activity`）。

私有实例 `inventory.json` 的薄映射字段与事务登记命令（`scripts/transaction.py`）见[数据契约](../contracts/README.md#私有项目授权-v1)。

## 3. 执行选路

先分离查询、规划、下载历史产物和恢复请求。新任务按以下优先级选路，唯一匹配直接执行，有实质歧义只问影响结果的选项：

1. **本地工程入口**：单项本地任务在原工作区运行审查过的工程命令，包含本次未提交内容；报告工作树状态，不能把修改后的产物标为纯 HEAD。需要自动核对输出时用：
   `python scripts/workflow.py local --artifact 相对路径 --state 仓外回执路径 [--installer 产品名 版本] -- <原工程命令>`
   加 `--plan-only` 只检查路径不执行。MSI/MSIX/AppX 可单独用 `python scripts/workflow.py installer 文件 --product 产品名 --version 版本` 只读核验；普通 `.exe` 不算安装包。包装器过滤常见令牌变量，不提供账户隔离，禁止用于不受信代码及 Runner。
2. **业务原生完整 CI**：使用业务仓自己的工作流与 `gh` API。用 `gh workflow list -R OWNER/REPO --all` 与 `gh workflow view 文件名 --ref 分支 -R OWNER/REPO --yaml` 审查原流程后执行：
   `python scripts/workflow.py ci ci.yml --ref 分支 --sha 完整提交 --require 作业名 --step 作业名::步骤名 [-f 名称=非敏感值]`
   明确执行加 `--dispatch --state 仓外独立回执路径`。指定自托管执行器时先核实原 YAML 调度条件能唯一命中，再加 `--runner 名称` 预检在线标签。跳过必要步骤、取消或排队都不能报通过。
3. **SSOT Runner 通用全生命周期**：通过绑定的 `infra-cmdb` 通用工作流 `.github/workflows/deploy.yml` 派发至唯一后台 Runner（移动端真机自动经登记的 `via` 宿主执行，桌面端经通用桌面会话桥执行），全部支持 `--plan-only` 只读预检、指定 `--state` 独立回执与 `--rebuild` 显式重建：
   - 构建：`python scripts/infra.py build [目标] --component 组件 [--revision 完整SHA] [--plan-only | --download 空目录]`
   - 部署：`python scripts/infra.py deploy [目标] --component 组件 (--from-build 构建回执 | --artifact-id ID) [--revision 完整SHA] [--launch]`
   - 启停：`python scripts/infra.py start|stop|restart [目标] --component 组件 [--revision 完整SHA]`
   - 探活：`python scripts/infra.py status [目标] --component 组件 [--revision 完整SHA]`
   执行前检查业务仓身份、该版入口、适配器 Git 对象号、目标/宿主 Runner 在线状态及出站授权；禁止代推、换版、换机。

### 可选的 Linux 离线容器构建适配

仅当实例需要 rootless Podman 离线容器构建时，按[升级手册](../runbooks/upgrade.md)使用 `--build-image 镜像名@sha256:完整摘要` 启用。需专用非特权账户、`gh`、Git、Python 3.11+、Tailscale、已配置的 rootless Podman、本地固定摘要镜像和仅可读指定业务仓的 `INFRA_PROJECT_READ`。容器只挂载临时源码树，禁用联网和镜像拉取；依赖与工具链须预置。

## 4. 结果回执与统一字段

所有生命周期任务交付脱敏回执，至少包含：`project`、`operation`、`component`、`kind`（适用时）、`source_commit`、`cmdb_commit`、`target`、`executor_node` / `runner`、`path`、`run` 与 `attempt`（适用时）、`conclusion`、`bundle_sha256` / `bundle_files`（适用时）、`alive` / `healthy` / `probe`（启停与探活时）以及 `pending` 未验项。构建不隐含部署，部署不隐含启动（除非显式 `--launch`）。

## 5. 原任务恢复、历史产物与重建

为远程任务保留仓外 `--state` 文件（私有命令未指定时使用 `~/.cache/infra/runs/`）。该文件只保存请求身份与运行线索，不能作为授权来源；不要删除失败或不确定的回执。

- `python scripts/workflow.py recover 回执路径 [--attempt 尝试号 --artifact-id 产物ID --download 空目录]`：只读复核本地回执、原生 CI 或 SSOT Runner 生命周期运行，不重发。派发丢失运行号时仅在唯一匹配时定位，否则保留待查。
- 业务仓原有 `push` / `pull_request` 运行可用 `workflow.py ci ... --run 运行号 --event push|pull_request` 查询。
- 只有明确要求重建才加 `--rebuild --state 全新路径` 另行发起。排队、超时、失败、回执丢失、过期和验包失败均不得自动重发。
- 私有构建回执全部丢失但运行与目标明确时，用 `python scripts/infra.py fetch-build 目标ID --project 项目ID --component 组件 --revision 原业务提交 --run 运行号 --attempt 尝试号 --artifact-id 产物ID --download 空目录` 从原私库提交复核历史证据与产物。

## 6. 安装已有 APK

针对已核实的原 APK 或 `bundle.zip`，也可不经 Actions 直接在 `via` 宿主（或经授权 SFTP+SSH 暂存转发）执行安装或复核：

`python scripts/infra.py install-apk 手机ID APK文件 [--via 宿主ID] --project 项目ID --component 组件 --revision 完整提交 --sha256 文件摘要 [--replace | --verify-only] [--remote-dir 宿主暂存目录]`

校验宿主、USB 路径、登记序列号、授权和包名，安装后复查同一部手机的 `versionCode`、`versionName`。已安装时须先核实原版本并获覆盖授权才加 `--replace`；`--verify-only` 仅复核不安装。跨宿主暂存要求同一连接同时允许 `sftp.put` 与 `ssh.exec`（Windows 使用形如 `/C:/stage` 的 SFTP 路径），传输后结果不明时按报告路径核验原安装，不重传。
