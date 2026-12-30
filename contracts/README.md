# infra 的数据契约

本文定义当前代码与测试已落地生效的数据契约（参见 [JSON Schema](schema.json) 和 [合成样例](examples.json)）；双仓职责、物理网络与两层契约的设计蓝图见[架构蓝图](../docs/architecture.md)。

私有 GitHub 仓库的 main 是唯一持久权威。GitHub Actions 调度，Runner 执行，Tailscale 组网，SSH 传输，Agent 负责操作。结构由 Draft 2020-12 定义，scripts/cmdb.py、topology.py、transaction.py、infra.py、runtime.py、adapters.py、credentials.py 和 onboard.py 负责语义和跨记录检查。实例绑定的 schema 1 与资产布局版本独立。

## CMDB 事实契约 v3

inventory/GROUP/ID.json 一资源一档，封装为 `{schema: 3, id, data}`，稳定 ID 不随主机名变化。分组固定为 devices、tailscale、windows、services、runners 和 connections，出现其他分组即拒绝。inventory/assets.json 只含 schema 与跨设备设置 windows_policy、hosted_targets、cloud、domains，不携带任何资源投影。项目和部署路由在 inventory.json，凭据索引在 vault/index.json。旧布局（无 schema 整表、v2 分档或投影）一律拒读，只能由 `bootstrap.py upgrade` 一次性原地迁移。

- **devices** 以 platform 和 targets 标识平台与部署范围，已知主机名记入 hostname。正式节点接入时登记 desired 的设备角色和网络角色，实测结果写入 verified，network_on 和 signature_on 使用实际验收日期。外部平台与附属设备无需虚构正式节点偏好。Android 真机通过 via 指向宿主，使用 USB 安装时还需在设备事实中登记唯一 adb_serial，不能从地址或显示顺序推断。存量设备缺少偏好或证据时保留缺项，待后续接入或实测补齐。status 只有 active 与 retired，退役记录保留历史。外部平台登记为 platform external，必须提供 hostname，不得加入 tailnet 或承接部署目标。
- **services**：引用 device。对外提供访问的服务带 endpoint：protocol（ssh、https、postgresql、adb、ssh-agent）、transport（tcp、named-pipe、unix-socket、usb、local）、features（该端点已启用的子系统，如 ssh 的 exec、sftp、git）。tcp 端点必须有 port 与 interface（tailscale、public、loopback、lan），本地、管道与 USB 端点禁止填写端口。守护进程类服务可无 endpoint。
- **connections**：按来源细分的有向授权，`from` 设备 → `service` 端点，`to` 必须等于端点所属设备。route 为 tailscale、public、git、local、usb 或 outbound；local 只在同一节点内，usb 必须来自登记的 `via` 宿主，outbound 与 git 只指向外部节点。operations 是显式授予的操作集合，必须被「适配器支持的操作 ∩ 端点已启用功能」覆盖。ssh 网络连接必须登记 user、client_fingerprint、host_fingerprint；paths 仅用于 SFTP 授权的绝对路径范围；credential 只引用 vault 条目 ID。status revoked 保留记录但退出拓扑。反向连接单独登记，正向成功不产生反向授权。服务的 allow_from 是服务端来源范围，tailscale 连接不得超出。
- **runners**：引用 device，独立 Runner 命名为 `infra-设备ID`，其出站路径登记为到 GitHub Actions 端点的 outbound 连接。

连接中的 host_key_type 记录主机公钥类型。设备直连仅接受 ssh-ed25519。只有到外部 Git 端点、route 为 git、check 为 git-auth 且仅授予 git.fetch 或 git.push 的记录可使用 ssh-rsa。该元数据不改变 SSH 客户端算法或信任配置。

`python scripts/infra.py check` 拒绝悬空引用、路径重定向、重复身份、失配指纹、越权授权与拓扑漂移。托管 consistency 必须运行 `python scripts/infra.py check --schema`，用 jsonschema 分别校验每份分档封装、服务端点、连接数据和提交的整张拓扑。仅网络可见不构成授权。

## 私有项目授权 v1

`inventory.json` 中 `projects` 按项目 ID 索引，见 [project 合成样例](examples.json) 和 [Schema](schema.json)。仅申请私有能力时登记。项目保存 schema 1、repository 与数字 repo_id、active 或 revoked 状态、grants 和按需保留的签名授权。未版本化的旧项目只供审查，不能推导新授权。原 devices 映射继续服务既有适配器。

每项授权由 `operation`、`component`、完整 `revision` 与物理节点 `target` 唯一确定。`operation` 支持 SSOT Runner 通用生命周期原语（`build`、`deploy`、`start`、`stop`、`restart`、`status`）以及直连 USB 安装（`install`）。可选字段 `kind` 标注运行形态（`service`、`desktop`、`mobile`）。`entry` 指工程中已审查的相对入口；`artifact` 在 `build`/`deploy`/`install` 必填（移动端 `deploy`/`install` 须为 `.apk`），在 `start`/`stop`/`restart`/`status` 可选。SSOT Runner 操作的 `adapter` 固定私库 `deploy.yml` 与 `scripts/execute.py` 的 Git blob ID、作业（`execute`）与执行步骤（`Execute lifecycle operation`）；Android `install` 或移动端生命周期操作需指定 `package`（`start`/`restart` 还需 `activity`），且 `install` 不带 `adapter`。Android 目标的 `build` 必须在非 Android 构建节点执行，生命周期动作经其活跃 `via` 宿主执行。`defaultTarget` 仅在同操作、组件和版本下唯一。缺 `evidence` 代表待验，已验证时记录具体证据 SHA-256，Actions 证据同时带 `run` 和 `attempt`。凭据按原契约另行授权。禁止保存命令、任意地址、工作流正文和个人凭据。

在核身的专用实例克隆运行 `python scripts/transaction.py 项目ID 仓外单项目JSON --base 已审查的main提交`，先核对记录和前后摘要。增量接入用 `--append`，输入仅为新 grant，保留原记录并拒绝同范围冲突。确认差异后加 `--publish` 走候选门禁，纯授权变更只提交 inventory.json 并验证已有物理拓扑。并发变更停止重审，超时按原请求续查。回退在新基线上提交上一份已审查记录，首次登记可提交 revoked 禁用。旧项目迁移按 `bootstrap.py upgrade` 的待审查清单逐个处理，保留私库自定义手册和执行端，不推断权限或替换适配器。

## 物理拓扑契约 v1

`topology/physical.json` 由 `scripts/topology.py` 从完整事实确定性生成，禁止人工维护。只含 nodes、endpoints、connections 三类对象及 inputs（契约版本与规范化事实 SHA-256），按键稳定排序、UTF-8、LF、无时间戳，相同事实和生成器逐字节一致。生成规则：退役设备及其端点、连接退出；revoked 连接与 Windows 信任未授权设备的连接退出；连接 operations 取 `适配器支持的操作 ∩ 端点已启用功能 ∩ 有向授权`，为空即不出现。能力与凭据不升格为顶层对象，凭据只以引用出现。`topology.py verify` 重建并逐字节比对，`topology.py render` 从同一份 JSON 输出只读 Mermaid 视图。

Runtime 读图时校验字段、生命周期、端点归属、传输方式、主机指纹、路径和操作授权。读图无需重新拉取事实。事实摘要与拓扑字节是否一致由发布门禁和快照同步时的重建比对确认。

## 事务写入 v1

事实与凭据索引的所有写入都经 `scripts/transaction.py`：在干净专用 main 克隆上计算变更，校验事实，生成并校验拓扑，把分档变更与 `topology/physical.json` 打包为单一提交，推送到 `cmdb/candidate/提交前缀` 临时分支；托管 Runner 上的 `consistency` 检查独立重建拓扑、运行 check 与实例测试，通过后以快进方式推进 main 并删除候选分支。设备恢复公钥和验签证据属于设备事实，随拓扑更新。仅新增 Vault 备份时，事务校验现有拓扑，将索引、证书及密文作为同一候选提交，拓扑字节不变时无需重复写入。无差异不产生提交。任何一步失败都丢弃本地提交与候选分支，main 保持上一完整版本。检查超时时保留 `.git/infra-transaction.json`，重跑同一命令只续查原提交，不重复提交。main 已前进时按记录对共同祖先、本地与远端事实做三方合并，再重新生成拓扑并重新过检，同一记录冲突即停止，禁止手工合并派生文件。回退用新提交同时恢复两层。实例 main 的 Ruleset 禁止直推、强推和删除，并要求 `consistency` 检查通过。

## Runtime Status v1

`python scripts/infra.py status` 查询本机 Tailscale，`status --source github` 查询实例 Runner，`status --source agent` 查询本机 ssh-agent，可附加 --resource ID。SSH 用 onboard.py --verify 对端ID。本机受管后台服务（Windows 服务或 Linux systemd 单元）用 `status --source service --resource 服务ID` 核对运行状态。应用层仍需在授权端运行登记的只读健康检查，用 runtime.observation(ID,"service","ready") 封装实际返回值。来源限定查询范围。在线不能证明服务、签名或设备就绪。结果含 UTC 时间、60 秒有效期和脱敏原因。过期用 current 重算，离线、未知、无权限和身份异常分别报告。不要写心跳到 Git。

Runtime 只读已提交的拓扑：实例克隆内读 HEAD 的文件，其余目录经绑定读取 main 同一提交，`--offline` 读快照。`infra.py capabilities 名称 [--live]` 报告来源提交、入站与出站路径、可执行操作、验证日期和缺项；`route 目标 --op 操作` 只选择唯一授予该操作的连接，缺连接或缺授权时返回阻塞点与现有授权，不换路径、不扩权。`get`、`put`、`exec` 执行前核对本机节点、登记的客户端公钥指纹、Agent 签名及主机公钥指纹。`--source` 可用于规划其他来源，执行时须与本机一致。SFTP 按 paths 限制传输范围，仅授予 SFTP 的连接拒绝命令执行。`--expect-sha256` 用于核对下载结果或上传前的本地文件，摘要不符时删除本次下载或停止上传。`put` 返回本地摘要，`remote_sha256_verified=false` 表示远端内容仍需单独核验。端口可达不证明任何操作。

## Cache v3

从安装目录运行 `python scripts/bootstrap.py snapshot --checkout 专用实例路径`，用已绑定账号、仓库 ID、干净 main SHA、完整资产、vault 与逐字节复核过的拓扑校验后原子替换 ~/.cache/infra/用户ID/仓库ID/snapshot.json。缓存清单、路由、凭据索引元数据和同一提交的 `topology/physical.json`。校验摘要用于发现损坏，不能证明授权。离线用 `python scripts/bootstrap.py offline` 或 `infra.py capabilities 名称 --offline` 读取，报告来源、同步时间、年龄及是否超过 24 小时。不得据此推送、增加信任、换密钥、解密、派单、执行适配器操作或判定实时状态。失败保留上次完整快照，损坏或跨库时拒用。

## Verification v1

工作流回执核对 run、main SHA、工作流、操作者、Runner、服务身份、主机、节点、方向、公钥指纹和日志摘要，签名后只运行固定 hostname。成功才更新带时间的 checks，锁屏证据另存 locked。首节点 self 不产生 SSH 链接。保留旧证明原样，不补造时间。直接 SSH 的测量记录在设备 verified.ssh。重试不得覆盖拒绝登记。

## Credential v1

参见 [凭据操作](../vault/README.md)。独立 ID 按版本登记，授权引用包含设备、身份、团队、项目及操作范围。未带 schema 的既有 vault 项仍按原权限读取。项目发布授权必须独立核实。示例均为合成数据，不能作为真实授权。

infra-apple-v1 封装用于单份签名身份，自动恢复仅限开发身份，发布身份必须显式指定授权项目和目标设备。索引中 recipients 必须只有 github-recovery-v1，profile_sha256 按次序核对密文中关联的描述文件。恢复目标是登记且在用的本人 Mac 设备，目标公钥来自对应设备的 recovery_public。可按 device 或 platform 限定授权范围。主机 ID、仓库数字 ID、提交、单次 run 和目标接收方绑定到交付密文。设备归档或凭据撤销立即排除。只读快照没有恢复能力。旧版 age 密文缺少新接收方时报告未覆盖。独立签名证据见对应设备的 verified.signing。

开发身份的隔离恢复证据单独位于 devices/ID.json 的 data.verified.recovery_tests.凭据ID。成功回执要求真实 run、完整提交 SHA、设备与证书匹配、带时区的验收时间、operation 为 isolated-recovery、result 为 passed、cleanup 为 true。未清理或仅复用已有身份的结果不写为恢复成功。
