# 场景 1：Bootstrap（设施接入与换机）

本文是场景 1 的权威手册，负责让机器、网络、后台 SSOT Runner、USB 真机与签名证书成为可用底座；不依赖业务项目，也不承接项目构建或部署。权限边界见[操作权限](../policies/operations.md)，Runner 托管原则见[架构蓝图](../docs/architecture.md#runner-统一口径)。

## 仅发起任务

工程本地执行及业务 CI 见[项目执行](../docs/project.md)。需要私有资源时检查 Python 3.11+、Git、已登录 github.com 的 `gh` 和 Skill，缺登录由本人处理。使用安装目录下的 `python scripts/bootstrap.py discover`，核对已有绑定或本人可访问实例。确认身份与授权后 `bind --repo OWNER/NAME`，切换实例需明确指定。无需接入网络或安装 Runner。

## 正式节点初始化

明确要求初始化或完成本机接入时才用 `bootstrap.py init`，优先复用已有实例，指定库用 `--repo OWNER/NAME`。创建结果不明先核查，不覆盖已有内容。绑定私库 `main`，核对仓库和本人数字 ID、管理员权限、工作流权限和网络归属。初始化包含通用生命周期工作流 `deploy.yml`、一致性门禁 `consistency.yml`、Windows 的 `runner-check.yml` 与 `device-access.yml`，以及 Linux 的 `linux-check.yml`。实例升级见[升级手册](upgrade.md)。

## 只问两题

1. 设备角色单选：7×24 开发主力机、7×24 服务器、移动开发机。
2. 网络角色：普通节点为默认；出口节点、中继节点、子网路由节点可兼任。

已有答案跳过。手机、外围设备按关联资产登记。三类正式节点都必须有常驻后台 SSOT Runner、SSH Server、Client、Agent 和本机独立设备密钥。`desired` 记录期望，`verified` 仅记实测。网络角色不授予路由、转发或凭据权限。特殊网络角色按实际平台核实授权网段、访问范围、回退方案，经批准配置，再从独立客户端实测。缺授权只留待办。

## Windows x64

1. 在独立干净实例 `main` 克隆操作。工具缺失且获准时使用 `scripts/windows/bootstrap.ps1` 补齐，按需让本人登录 GitHub 和 Tailscale。运行 `python scripts/onboard.py` 只读预检，对照设备 ID、主机、用户、稳定节点、后台服务以及非 Session 0 的前台控制台 Runner 进程（`foregroundRunners`）和登录弹窗启动项（`loginTasks`）。拒绝覆盖异机注册、旧密钥或冲突的服务。
2. 核实设备接入授权，示例 `python scripts/onboard.py --apply --role 移动开发机 --network 普通节点`。若预检发现前台控制台 Runner 或登录启动项，先在 Harness 向本人列出对应目录、仓库与启动项并获明确确认，再追加 `--retire-foreground` 停用空闲前台进程、禁用控制台自启项并解绑同库旧前台注册（运行中作业不强杀，用户目录文件不删除；即使旧前台进程已停止，也会从启用态自启项解析并解绑旧注册），收口为遵循[架构蓝图](../docs/architecture.md#runner-统一口径)的无窗口后台系统服务。特殊角色重复 `--network`。续接已登记设备省略已有答案。首次固定本人 tailnet，提权仅运行已审查脚本。配置 OpenSSH、Agent、独立设备密钥和限制来源的入站权限。登记 `windows` 的 `client_key`、`client_fingerprint`、`host_key` 和 `tailscale` 的 `host_fingerprint`，均为公开信息，私钥留本机。使用校验摘要的官方 Runner 包、独立目录、Network Service、专属 SID、自动延迟服务及固定个人任务（含通用桌面会话桥 `DevInfra-<repo_id>-Bridge`）。已有服务核对仓库、标签、助手摘要后复用。
3. 主动枚举授权设备。仅限 `active`、`windows.trust` 为 `authorized` 且支持 SSH 的受管端，排除自己、退役、撤销、拒绝及无关设备。核对同一用户、tailnet、稳定 ID、地址、DNS、主机、双方公钥和指纹。VPN 可见性不授权。按来源→接收端列差异，`review` 只在目标端批准该来源，保留其他密钥和规则。拒绝或审批结果不明写入接收端 `blocked_from`，停止该方向。经本人明确重新授权并核查已有运行后方可清除。身份变化先停查，移动开发机离线保留待补，上线重跑 `--apply`。
4. 真实 Runner check 验服务、主机和指定私库提交。无对端时 `self` 通过个人会话实际签名自检，标为无对端。每个已批准方向由来源 Runner 用固定任务验证个人 Agent 签名、严格主机指纹、仅公钥身份非交互 `hostname`。检查实际运行 ID、退出状态、身份、提交和摘要。`python scripts/onboard.py --verify --record` 主动复验，不新增授权。直接互联可用 `python scripts/onboard.py --verify 对端ID --record`，反向单独验证。
5. 登录一次保持唤醒。获准后运行 `python scripts/onboard.py --verify --locked --record` 等本人 Win+L。签名前后均锁定才算锁屏证据。不得自行锁屏、注销、重启或更换凭据。退出 2 表示待验，其他非零表示失败。检查 `.git/onboard-*` 与远端 run，核实唯一 ID 后恢复，不盲目重发。脚本通过事务提交相关分档与派生拓扑。若推送竞争，按[并发处理](../contracts/README.md)复核合并，不强推。

## 已登记手机补验

在 `via` 宿主的专用实例副本使用 `python scripts/onboard.py --phone 手机ID --serial 已确认的设备序列号`。既有序列号可省略。要求已登记 USB 连接并授予 `adb.shell`，调用本机 ADB 可能启动本地服务。对照本人确认的设备核实 USB 路径和系统序列号，不自动选择或覆盖。要将缺失的身份写入私库，获准后加 `--record` 经事务门禁同步。此操作不增加连接或安装授权。后续[安装原包](../docs/project.md#6-安装已有-apk)或移动端生命周期部署另行验收。

## macOS、Linux 与换机

Linux 自动接入适用于使用 `systemd`（PID 1）的 x86_64 节点。按[架构蓝图](../docs/architecture.md#runner-统一口径)核对 WSL 的身份与 `[boot] systemd=true`，拒绝未托管的前台 `run.sh` Runner 进程。先核对主机名和工具，完成本人 Tailscale 登录。首台节点在身份核实后随登记保存网络归属。执行 `python scripts/onboard.py` 预检，获准后用 `--apply` 补齐服务并由 `linux-check.yml` 验收。对端授权须逐向确认，按已登记连接复验。登记前用设备公钥执行 `ssh-add -T`，成功后才记录签名实测。自检通过只证明本机能力。Linux 锁屏验收尚未支持，完整接入报告单列未验并返回 2。其他已通过的检查可复用。

先核对平台、服务管理方式和权限。Windows 模板仅适用 Windows。其他平台需按同一契约审查专属固定任务和工作流，由 Bootstrap 经本人确权安装或核实系统 SSH 服务、Client、Agent、设备独立密钥和无窗口官方 Runner 后台服务。核对来源、自动启动、专属账户、锁屏下签名与私库读取。没有对应的平台适配器时明确标为待接入，不得借用 Windows 标签或退化为前台终端启动 Runner。设备间日常 SSH 可沿用已有授权。

新 Mac 仍只问两题。设备登记后读[凭据手册](../vault/README.md)，按账户、设备、用途和项目发现可恢复身份。macOS 的 `onboard.py --apply` 先核对 Tailscale 身份、登记角色和网络，再进入签名恢复阶段。原生 Runner、SSH 和锁屏未验收时仍返回待验。复用 GitHub 原生授权和 Actions 环境 Secret，优先实测本地签名，缺失时按设备公钥自动恢复单份开发身份与描述文件。无需额外问卷、口令或独立审批。云托管及不可导出身份按需重新登录并验证权限。开发签名不代表发布授权。项目工具链、业务工作流和部署验收见[项目手册](../docs/project.md)。

## 设备退役

按节点 ID 确认目标，列出受影响的连接、Runner、服务、共享和凭据。经授权后停止接单、撤回节点注册和对应登录公钥，在 CMDB 通过事务将设备标记为 `retired` 并撤销相关连接（派生拓扑自动移除节点与路径，保留历史记录），检查仍需轮换的凭据。离线设备的本地文件和未验证授权单列，不要把移除登记当成撤销权限。
