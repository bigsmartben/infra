# 场景 3：Ops（设备互联与日常运维）

本文是场景 3 的权威手册，涵盖**业务无关**的跨设备状态查询、直连命令执行、文件传输、私网服务诊断与宿主机真机 ADB 排查。Ops 不感知业务代码，不修改项目授权或设备拓扑。资产查询命令与输出口径见[资产查询](../inventory/README.md)，权限边界见[操作权限](../policies/operations.md)。

## 1. 状态与路径查询

- **登记事实与物理拓扑**：使用 `python scripts/infra.py list`、`lookup <ID或主机名>`、`access <设备ID>`、`capabilities <设备> [--live]`、`route <目标> --op <操作>` 与 `topology render`；可加 `--offline` 读取本地只读快照。
- **实时状态探测**：`python scripts/infra.py status` 查本机 Tailscale 节点、`--source github` 查实例 SSOT Runner 在线/忙碌状态、`--source agent` 查本机 `ssh-agent`、`--source service --resource <服务ID>` 查本机受管后台服务（Windows 服务或 Linux `systemd` 单元）。在线不代表服务健康或签名可用；不要把心跳或瞬时状态写入 Git。

## 2. 跨设备 SSH 执行与 SFTP 传输

直连执行与传输以已提交的 `topology/physical.json` 为权威，无需 GitHub Actions：

- **命令执行**：`python scripts/infra.py exec <目标> "<单行非交互命令>"`（连接须同时启用 `exec` 并授予 `ssh.exec`）。
- **下载 / 上传**：`python scripts/infra.py get <目标> <远端绝对路径> <本地路径> [--expect-sha256 <摘要>]` 与 `put <目标> <本地路径> <远端绝对路径> [--expect-sha256 <摘要>]`。
- 执行前工具强制核对本机节点 ID、客户端公钥指纹、Agent 签名及目标主机指纹；SFTP 严格限定在授权 `paths` 范围内，仅授予 SFTP 的连接拒绝命令执行。`get` 摘要不符立即删除本地下载；`put` 返回 `remote_sha256_verified=false` 表示远端内容仍需独立核验。
- 验证双向 SSH 须分方向取证；连接验收可用 `scripts/onboard.py --verify <对端ID> [--record]`，详见[接入手册](bootstrap.md)。

## 3. 私网服务访问与故障诊断

- 访问数据库、HTTPS API、NAS 或云主机前，按[资产查询](../inventory/README.md)核对所属设备、监听地址、端点协议、认证方式与凭据引用（参见[凭据手册](../vault/README.md)）。
- 按顺序排查：网络可见性（`tailscale` 状态与节点过期）→ 认证身份（客户端指纹与主机指纹）→ 进程/服务状态（`status --source service`）→ 端口监听与业务只读健康响应。
- 仅在明确授权后重启服务或修改访问规则；变更后重复健康检查，失败时保留现场并报告最后正常状态与恢复路径。

## 4. 真机 USB/ADB 诊断

- 手机必须通过登记的 `via` 宿主操作；先在宿主核对 `adb devices -l` 与 `scripts/onboard.py --phone <手机ID>` 确认 USB 路径与系统序列号匹配，不自动选机。
- 定向日志排查：`adb -s <序列号> shell pidof <包名>` 后执行 `adb -s <序列号> logcat --pid=<进程号> -d -t 100`，对外汇报仅包含必要的脱敏片段。
