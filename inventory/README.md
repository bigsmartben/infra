# 资产查询

在任意工作目录用 Skill 脚本的绝对路径运行 `python scripts/infra.py list`、`lookup <ID或主机名>`、`access <设备ID>` 只读登记事实。路径与能力以已提交的 `topology/physical.json` 为准：`python scripts/infra.py capabilities <设备>` 列出来源提交、入站与出站连接、可执行操作、验证日期和缺项，`route <目标> --op <操作>` 解析唯一授权路径，`topology render` 输出只读 Mermaid 视图。安装版核对绑定身份后固定 main 提交，专用实例副本中的只读检查读取已提交的 HEAD。list、lookup、access 和 status 的 meta 标注来源和提交，result 返回结果。list、lookup、access、capabilities、route 和 topology render 可加 `--offline` 读取快照。缓存不能用来查询实时状态或实际执行。

用 `python scripts/infra.py status` 核对本机 Tailscale 视角的节点 ID、名称、地址、过期和在线状态，`status --source github` 查实例 Actions Runner 的专属标签、online 和 busy，`status --source agent` 查本机 ssh-agent，或用 `capabilities <设备> --live` 合并查询。手机必须在登记的宿主确认实际连接。字段与规则见[数据契约](../contracts/README.md)，双仓分工见[架构蓝图](../docs/architecture.md)。不要向 Git 写入实时状态，事实变更只经事务写入并同步生成拓扑。
