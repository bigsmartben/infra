# 场景 2：Upgrade（实例更新与同步）

本文是场景 2 的权威手册，负责让本地 Skill、私有 CMDB 实例的受管模板/脚本与本机离线只读快照保持版本对齐。升级过程**不修改资产事实和项目授权映射**，也不替代设备接入或业务执行；边界定义见[架构蓝图](../docs/architecture.md#单入口与四场景正交划分)。

## 1. 升级本机用户级 Skill

在确认源码版本后于授权终端执行：

```powershell
uvx --from git+https://github.com/<owner>/infra install-skill
```

本地源码副本使用 `uvx --from . install-skill`，安装路径为 `~/.agents/skills/infra`。重复安装会核对 `.installed.json` 摘要并拒绝覆盖本地手改。升级本机 Skill 不会自动修改私有 CMDB 实例。

## 2. 预检与发布私有 CMDB 实例升级

在干净的专用私有实例 `main` 克隆之外，使用安装版（或源码根目录）脚本运行预检：

```powershell
python <Skill根目录>/scripts/bootstrap.py upgrade --checkout <专用实例克隆路径>
```

- 检查输出的迁移报告（包含契约升级覆盖率、`adopted_managed`、`projects_pending_review` 等）以及 `git diff`，确认未覆盖实例自有 `custom` 文件、资产事实或项目授权。
- 若实例需要可选的 rootless Podman 离线 Linux 构建适配，可追加 `--build-image 镜像名@sha256:完整摘要`；常规升级保留已有镜像设置。
- 若升级涉及受管文件与遗留定制冲突，工具会停止并报 `Review customized file before upgrade`；经本人审查处理后再继续。
- 预检会同步运行 `scripts/infra.py check` 和实例单元测试。审查通过且获准发布后，在相同基线的全新干净克隆追加 `--publish`：工具通过事务层提交至 `cmdb/candidate/<提交前缀>` 临时分支，经 GitHub Hosted Runner 上的 `consistency` 门禁校验通过后 fast-forward 合入 `main`。
- 若因托管检查超时留下 `.git/infra-transaction.json`，重跑同一命令只续查原提交，不重复提交。

## 3. 同步节点辅助脚本与桌面会话桥

实例 `main` 完成升级后，若受管节点脚本有变更：

- **Windows**：在对应已登记节点拉取最新 `main`，经管理员提权运行 `scripts/windows/install.ps1 -Upgrade` 更新受管辅助脚本与通用桌面会话桥 `DevInfra-<repo_id>-Bridge`（并自动停用遗留硬编码客户端任务），再用 `scripts/windows/probe.ps1` 核对 `versionOk == true`。
- **Linux**：在对应节点审查变更后按[接入手册](bootstrap.md#macoslinux-与换机)更新 `/opt/infra-<repo_id>/` 下辅助脚本并核对 `versionOk == true`。

## 4. 刷新与读取本地离线快照

从安装目录运行：

```powershell
python <Skill根目录>/scripts/bootstrap.py snapshot --checkout <干净实例main克隆路径>
```

校验逻辑与只读限制见[数据契约](../contracts/README.md#cache-v3)。离线查询运行 `python scripts/bootstrap.py offline` 或在[资产查询](../inventory/README.md)命令后加 `--offline`；离线快照**严禁**用于变更、授权、派单、执行适配器操作或判定实时状态。
