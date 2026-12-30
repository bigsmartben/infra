# 架构蓝图

本文是 `infra` 体系的全局架构单一事实来源（SSOT），统一定义两层架构边界、物理网络与执行器拓扑、对外单入口与对内四场景正交划分、两层契约演进及协议适配器边界。当前已落地的字段与校验细则以[数据契约](../contracts/README.md)为准，操作红线见[操作权限](../policies/operations.md)。

## 两层架构边界划分

Agent Harness 通过唯一的 `infra` Skill 理解上下文、按场景路由并调用工具按目标交付。体系明确划分为职责正交的两层：

### 1. 基础设施基础能力层（`infra` 源码 + `infra-cmdb` 实例）

面向所有业务仓库复用的通用执行底座，**完全业务无关、零业务硬编码**：

| 仓库 / 位置 | 角色定位 | 持久化内容与职责 | 边界约束 |
| --- | --- | --- | --- |
| 技能与引擎源码仓（`infra`） | 契约、工具、模板与 Skill 源码 | 架构蓝图、契约 Schema、采集/验证/写入与拓扑生成工具、协议适配器、通用生命周期工作流模板与桌面会话桥、合成数据测试集 | 不存放任何个人资产、主机身份、部署路由、凭据密文、业务项目硬编码或实例拓扑；不承接设备与业务 Actions 任务；因早期提交含历史私有数据必须保持 Private |
| 私有实例仓（`<owner>/infra-cmdb`） | 基础设施事实与授权权威、设备操作控制面 | `main` 持久化 CMDB 事实分档（`inventory/*`、`inventory.json`）、`vault/` 凭据索引与密文、派生物理拓扑 `topology/physical.json`；承载唯一一套 SSOT 自托管 Runner、通用受控工作流与 `main` 门禁 | 仅允许受控工具校验后更新 `main`，禁止手改派生文件或提交明文凭据；工作流模板与会话桥不包含具体业务项目名或组件名 |
| 本机配置与只读快照 | 实例绑定与离线只读缓存 | `~/.config/infra/cmdb.json` 仅存实例绑定身份；`~/.cache/infra/<owner_id>/<repo_id>/snapshot.json` 缓存同一 `main` 提交的只读快照 | 禁止写入令牌或私钥；离线快照仅用于只读查询，不得据此变更、授权或派单 |

通用生命周期原语（跨项目复用，覆盖常驻后台服务、桌面端应用与移动端真机三类运行形态）：

- **`build`**：在指定执行节点隔离构建并归档校验 `bundle.zip`。
- **`deploy`**：核验已归档产物摘要并投递、解压、安装或覆盖更新至目标节点。
- **`start` / `stop` / `restart`**：远程启停常驻后台服务、桌面端进程或移动端 App。
- **`status`**：执行进程、服务或业务探活检查并返回统一结构化回执。

### 2. 项目仓库接入层（业务仓自身 + `infra-cmdb` 极薄映射）

由各业务仓库独立维护工程语义，**不自建 Runner，不维护设备拓扑**：

- **组件与工程入口**：在业务仓内定义各组件（后台服务、桌面端、移动端等）的构建、打包、安装/更新、启停与探活标准入口脚本及工具链约定。
- **产物与运行形态**：由业务仓定义产物格式、部署路径、服务/进程形态及健康判定条件。
- **原生 CI 编排**：业务自身的测试、检查与打包流水线留在业务仓，GitHub Actions YAML 是唯一持久化业务流程编排。
- **目标节点映射（薄路由）**：仅在需要私有设备执行时，于私有实例 `inventory.json` 声明“组件 ↔ 业务标准入口 ↔ 目标逻辑节点”的映射关系，直接复用 `infra` 的 SSOT Runner 与基础能力原语。

## 全局参考物理架构图

架构图明确区分为两类：

1. **设计蓝图参考图（本文，位于源码仓）**：使用抽象角色节点对齐网络边界、连接方向、派发方向、两类 Runner 与双仓关系，不含任何个人资产标识。
2. **实例物理拓扑视图（位于私有实例仓）**：由拓扑生成器产出 `topology/physical.json` 供 Agent 与工具直接消费，并可按需从同一份 JSON 渲染只读 Mermaid 视图，保证真实资产全景零手绘、不漂移。

下图中**实线表示真实网络或本地总线连接方向**，**虚线表示逻辑控制、同步或任务派发流向**：

```mermaid
flowchart TB
    subgraph GH["GitHub 云端平台 (external)"]
        INFRA["技能与引擎仓 · infra\n(Schema / 适配器 / Skill / 通用模板)"]
        CMDB["私有实例仓 · infra-cmdb\n(main: CMDB 事实 + topology/physical.json + Vault)"]
        APP["业务仓 · 工程入口和原生工作流"]
        ACT["GitHub Actions 控制面\n(HTTPS 443)"]
        HRUN["GitHub 托管 Runner\n(ubuntu-24.04 · 临时隔离执行\nCI 拓扑防漂移 / 证书恢复 / 路由选择)"]
    end

    subgraph TS["个人 Tailscale 私网 (加密 Mesh)"]
        subgraph DEV["开发机 · Node (操作发起端)"]
            AGENT["Agent + 本地 Skill + 离线快照"]
            SAGENT["ssh-agent (命名管道)"]
            DRUN["自托管 Runner 进程\n(本机后台服务 + 通用会话桥)"]
            DSSH["sshd (TCP 22 · SSH/SFTP)"]
        end

        subgraph BLD["构建机 · Node (远端 Windows/Linux)"]
            BSSH["sshd (TCP 22 · SSH/SFTP)"]
            BRUN["自托管 Runner 进程\n(本机后台服务 + 通用会话桥)"]
            WSL["WSL / 本地 CLI (本地端点)"]
        end

        subgraph SRV["云服务器 · Node (Linux)"]
            SSSH["sshd (TCP 22)"]
            DB["数据库 / HTTPS 服务\n(TCP 5432 / HTTPS 9200)"]
        end
    end

    subgraph ATTACH["宿主挂载设备 · Node"]
        PHONE["测试手机\n(ADB · USB 端点)"]
    end

    INFRA -.->|"uvx 安装 Skill"| AGENT
    INFRA -.->|"bootstrap upgrade 同步受管模板"| CMDB

    AGENT -->|"HTTPS 443 · 读拓扑 / 推候选分支"| CMDB
    CMDB -.->|"候选提交触发 CI 逐字节重建校验"| HRUN
    HRUN -.->|"校验通过后合入 main"| CMDB

    AGENT -->|"直连: SSH(exec) / SFTP"| BSSH
    AGENT -->|"直连: SSH / 只读查询"| SSSH
    AGENT -->|"直连: TLS 数据库 / API"| DB
    DEV -->|"USB 直连 (无网络端口)"| PHONE

    AGENT -->|"读工程约定，在本地调用原入口"| APP
    APP -->|"完整 CI 运行原 Workflow"| ACT
    CMDB -->|"按需调用通用生命周期工作流"| ACT
    DRUN -->|"HTTPS 443 主动出站拉取任务"| ACT
    BRUN -->|"HTTPS 443 主动出站拉取任务"| ACT
    ACT -.->|"逻辑派发作业"| BRUN
    ACT -.->|"逻辑派发作业"| DRUN
    BRUN -->|"本机调用"| WSL
```

## Runner 统一口径

Runner 本质上都是 GitHub Actions 的任务执行器，仅按运行位置分为两类：

- **自托管 Runner（Self-hosted）**：安装在自有正式节点上的系统后台服务，仅主动向 GitHub 发起 HTTPS 443 出站连接拉取作业，不在本机监听入站端口；用于需要本机环境、私网权限或 USB 真机的任务。自托管 Runner 的安装、升级与异常实例收口**唯一归属 `infra` Bootstrap**，由 Agent 在 Harness 中与用户交互确权（登录、角色选择、系统提权与冲突清理确认）后完成；日常运行必须保持**用户零配置、零感知、零前台窗口**——无需用户判断或配置“开机自启还是登录后自启”，由平台适配器自动托管为系统原生无窗口后台服务（Windows 为 Session 0 自动延迟系统服务，Linux 为 `systemd` 系统服务配合 `linger`，macOS 为 `launchd` `LaunchAgents` 登录后静默后台服务）。严禁在任何目录（含业务仓或 `%LOCALAPPDATA%` 等用户目录）直接启动交互式 `run.cmd` / `run.sh` 或注册会弹出前台终端窗口的登录启动项。手机通过已登记宿主的 USB 端点操作，可在宿主本地执行或经已授权的 SSH/SFTP 交接。WSL 发行版只有在启用 `systemd` 且拥有独立 Tailscale 身份、SSH 服务、设备密钥和自己的后台 Runner 时才作为独立 Linux 节点接入，否则只作为宿主的本地环境，不单独建模。
- **GitHub 托管 Runner（Hosted）**：GitHub 云端按需启动的临时隔离虚拟机（如 `ubuntu-24.04`、`macos-26`），用于不依赖私网机器的中立任务，例如 CI 拓扑防漂移校验、证书隔离重加密、目标执行器路由选择和云端工具链验证。

每台正式节点只绑定一套属于用户私有 `infra-cmdb` 的自托管 Runner；源码仓与业务仓均不挂载各自独立的自托管 Runner。

## 单入口与四场景正交划分

对外仅暴露唯一入口 [`skills/infra/SKILL.md`](../skills/infra/SKILL.md)，对内正交拆分为四个互不串层的场景模块；跨场景请求按依赖序 **`Upgrade → Bootstrap → Ops / Project`** 自动串联并分段汇报结果：

| 场景模块 | 权威入口 | 职责边界 | 独立产出 |
| --- | --- | --- | --- |
| **1. Bootstrap（设施接入与换机）** | [bootstrap.md](../runbooks/bootstrap.md)、[vault/README.md](../vault/README.md) | 让机器、网络、后台 SSOT Runner、USB 真机与证书成为可用底座 | `inventory/*`、`topology/physical.json`、验收记录 |
| **2. Upgrade（实例更新与同步）** | [upgrade.md](../runbooks/upgrade.md) | 让本地 Skill、私有 CMDB 受管文件与本机离线只读快照保持版本对齐 | 实例受管模板/脚本同步与本地 `snapshot.json` |
| **3. Ops（设备互联与日常运维）** | [ops.md](../runbooks/ops.md)、[inventory/README.md](../inventory/README.md) | 业务无关的跨设备状态查询、SSH/SFTP 直连、服务诊断与真机 ADB 排查 | 瞬时状态报告、传输摘要与诊断结果 |
| **4. Project（项目接入与全生命周期执行）** | [project.md](project.md) | 业务仓零自建 Runner 接入、薄映射登记、本地/原生 CI/SSOT Runner 全生命周期执行与任务恢复 | 业务仓标准入口、`inventory.json` 薄映射与统一执行回执 |

### 四场景边界约束

1. **Bootstrap 不依赖业务项目**：设备接入、SSOT Runner 验收、换机恢复和退役独立完成。
2. **Upgrade 不混入业务改动**：实例升级只同步受管契约、脚本与通用模板，不改资产事实和项目映射。
3. **Ops 不感知业务代码**：只处理节点、通道、服务、文件和真机本身，不耦合具体项目逻辑。
4. **Project 不动基础设施底座**：业务仓只维护组件入口、产物形态和原生 CI，复用统一 SSOT Runner 与基础原语。

业务 CI 与 CMDB 的通用设备操作独立，不能要求串联两次派发。业务仓没有私库记录也可使用自身工程入口和 CI。业务流程不进入 CMDB 或物理拓扑。

## 两层契约、协议适配器与防漂移（开发阶段原地升级）

当前处于开发阶段，演进采取**原地升级、零历史兼容包袱**原则（不保留旧版无 Schema 整表读取或历史冗余兼容投影）。字段、生成规则与写入流程的生效细则只在[数据契约](../contracts/README.md)维护，本节只定义结构：

1. **两层契约同库同 commit 发布**
   - **CMDB 事实契约**（写入口）：唯一事实来源，保留设备、网络、服务、端点启用子系统、按来源细分的有向授权、凭据引用、期望配置及实测证据（退役节点保留历史）。
   - **物理拓扑契约 `topology/physical.json`**（Runtime 读入口）：仅由拓扑生成器从完整候选事实确定性生成（逐字节可复现、记录规范化输入摘要，严禁手改），只保留 **`Node`、`Endpoint`、`Connection`** 三类对象；能力与凭据不升格为顶层对象；退役节点与撤权路径自动退出可用拓扑。
   - **本地离线快照**：同步纳入同一 `main` 提交的 `topology/physical.json`，支持离线只读查询直接读图而无需现场重建。
2. **协议适配器与操作推导**
   - 协议适配器统一定义通用操作、采集探测、参数约束、成功条件和脱敏回执；同一端点（如 TCP 22 上的 SSH 与 SFTP）可按来源与启用子系统分别授予不同操作（例如仅开放 SFTP 时允许授权路径传输并核对 SHA-256，拒绝命令执行）。
   - 连接可执行操作集合由 `适配器支持的操作 ∩ 端点已启用功能 ∩ 有向连接授权范围` 推导，执行前由工具二次核验实时身份与权限。
3. **原子提交与 CI 防漂移门禁**
   - 所有事实与凭据变更收口至统一事务写入层：本地校验事实 → 触发拓扑生成器 → 校验两层一致性 → 将事实变更与 `topology/physical.json` 作为单一提交推送至临时候选分支 → GitHub Hosted Runner（`ubuntu-24.04`）独立重建并逐字节比对通过后 fast-forward 合入 `main`，配合 `main` 分支门禁从服务端拒绝漂移。并发写入先三方合并事实，再重建拓扑并经 CI 校验合入。
