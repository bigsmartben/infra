# 私有实例凭据

源码只保留空索引。实际操作在受信设备的私有实例里按用途、设备、指纹、有效期选择 index.json 的记录。优先用当前用户已授权的 Agent 或系统工具。使用 `python scripts/vault.py --help` 检查 seal、verify、restore 参数。单项加密后核对接收方与回读结果，只提交密文、公开证书及索引。明文、个人令牌和解密身份留在 Git 工作区外的受保护位置。禁止在共享 Runner 批量解密。修改接收方或吊销前核对授权。

## 开发身份与换机恢复

GitHub 是唯一应用层授权来源。复用 gh 登录和原生权限，不另设 Infra 账户、口令、MFA、审批或恢复问卷。遵从 GitHub、macOS 和 Apple 自身的登录及安全要求。私库读取权限不代表 Actions 写权限或 Secret 访问权限。相关规范见[五类契约](../contracts/README.md)、Apple 的[身份同步](https://developer.apple.com/documentation/xcode/sharing-your-teams-signing-certificates)和[云托管](https://developer.apple.com/help/account/certificates/cloud-managed-certificates/)。

### 首次备份

- 在本人已登记的 Mac 和受信用户会话内执行。核实指定身份的 Team ID、Apple 当前撤销状态、有效期和可导出性。需要 gh、Git、Tailscale、age、Python 3.11+、cryptography 45+ 和 Apple 命令行开发工具。仅限审查过的私库 main。不得让 Runner 访问本机钥匙串。
- 由 Agent 根据公开证书和契约示例准备一份库外的非敏感元数据。使用新凭据 ID、实际团队、证书类型、用途、登录名、有效期和证书 DER 的 SHA-256 小写十六进制。仅在明确备份该身份的任务内执行 `python scripts/credentials.py backup --id developer-v1 --metadata 外部元数据路径`，按需重复 --profile 指定已核实的描述文件。仅选中指纹对应的一份本地身份，系统钥匙串可能请求原生授权。随机 PKCS#12 密码和私钥通过内存管道处理，连同描述文件一起 age 加密。Git 只保存公开证书、索引、密文。不得手工提交 PKCS#12、密码、恢复私钥或解密身份。
- 首次备份为私库配置只允许 main 分支的 infra-recovery Environment。仅此环境的 Actions Secret INFRA_RECOVERY_KEY 持有恢复身份，公开接收方记作 github-recovery-v1。环境不支持、缺权限、已有同名 Secret 无匹配记录或 Secret 缺失时停止，绝不覆盖或降级成普通仓库 Secret。核对 .git/infra-recovery-public 可恢复中断时的公开记录。必须保护 main 及其工作流写权限，禁止其他工作流引用该环境。GitHub 环境隔离依赖可信 main，不能防止有权修改 main 的人更改工作流。
- 备份工具校验清单、执行单测并仅推送所选记录、公开证书和密文。只有一次真实恢复验签才算端到端通过。legacy_uncovered 统计旧密文未覆盖项，不自动扩展历史接收方。旧服务专属凭据继续按原范围使用。

### 新 Mac

正式节点按[接入手册](../runbooks/bootstrap.md)完成设备身份与网络登记。在专用实例 main 副本用 `python scripts/credentials.py discover` 查询，`python scripts/credentials.py bootstrap` 自动处理一份适用身份。macOS 的 onboard.py --apply 调用此阶段。多个候选按任务用途用 --purpose 收敛，或 restore --id 精确选择一份，禁止批量解密。

1. 先用匹配的本地身份签署和验签临时副本，核对叶证书。已有能力时跳过导入。否则生成或复用本机独立的 age 身份，仅将公开接收方写入设备分档。新机不依赖旧机在线。不得把设备 SSH 私钥当作迁移对象。
2. 按当前 main SHA 派发 recover-development.yml。仅限本人从受信 main 手动触发，GitHub 托管环境校验脚本摘要、仓库、运行、目标设备、范围、密文和接收方。恢复 Secret 仅注入固定步骤，不检出项目、不运行 PR。仅返回为已登记 Mac 重加密的一份密文，保留一天。客户端核对提交、run ID、目标、密文哈希、证书和私钥，使用系统钥匙串导入并验证签名。描述文件逐项核对哈希、团队、证书、UUID 和期限，不覆盖冲突文件。证据按设备写入 verified.signing。
3. 超时先核对 .git/infra-delivery-* 和实际运行，避免重复派发。拒绝身份变化、失效证书和受损材料，保留原钥匙串。recovery-rehearsal 与 synthetic 是隔离演练专用输入，只测一次性密钥，不访问环境 Secret。
4. 云托管或不可导出的身份只登记公开材料与方式，按 Apple 原生授权恢复。Apple Distribution 必须另有明确的授权任务，backup 与 restore 需指定 --project 和 --id，恢复还需项目 signing_grants 和目标设备级范围。不进入自动开发恢复。开发签名不能推断正式发布授权。轮换采用新 ID、版本和 supersedes，停用旧引用。撤销或退役后禁止恢复。Git 历史密文不能召回，泄漏后还须在颁发端撤销并换密钥。退役设备不删除共享资产。

### 隔离验收与日常恢复

日常 bootstrap 优先复用已验证的本地身份。验收新机恢复时，使用已登记且已登录的隔离 Mac 用户环境，确认旧机无需参与、已备份一份可用的 Apple Development 身份，并核对当前授权、证书状态和受信 main。仅运行 `python scripts/credentials.py verify-recovery --id 凭据ID`。禁止指定发布项目。该操作需要真实 Actions 权限及已配置的环境 Secret，首次可登记本机专用公开接收方。

此入口强制获取绑定当前设备的真实投递，忽略登录钥匙串中可复用的身份。导入时指定新建的临时钥匙串，在该钥匙串中核对身份，仅用它签署临时副本、严格验签并核对叶证书。描述文件只在临时目录恢复。完成后删除临时钥匙串和测试文件，复核默认钥匙串、搜索列表与原有签名身份未变。失败或清理不完整时停止，禁止删除原有钥匙串。核查已有 run 后继续，避免重复派发。

成功证据写入设备 verified.recovery_tests 下的凭据 ID，包含运行编号、私库提交、公开证书指纹、验证时间和清理结果。该字段只证明隔离恢复路径通过，日常签名能力另看 verified.signing。模拟测试、rehearsal、单独登录或本地已有身份签名成功都不构成真实恢复证明。
