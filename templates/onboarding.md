# 接入模板

以下为[资产清单](../inventory/README.md)的聚合示例。每个对象单独写入 inventory/类别/ID.json 的 data，外层含 schema 3 和同名 id。只通过事务写入工具登记，它会同步生成 `topology/physical.json`。下列键名均为示例。按实测填写，未核实字段用 `null`，不要提交示例值。

```json
{
  "devices": {
    "lab": {
      "role": "development",
      "hostname": null,
      "platform": null,
      "targets": [],
      "environment": {"observed_on": null}
    }
  },
  "tailscale": {
    "lab": {
      "node_id": null,
      "node": null,
      "fqdn": null,
      "address": null,
      "ipv6": null,
      "dns_suffix": null,
      "client_version": null,
      "ssh_alias": null,
      "host_fingerprint": null,
      "credential": null,
      "verified_on": null
    }
  },
  "services": {
    "example": {
      "device": "lab",
      "start_method": null,
      "health_check": null,
      "logs": null,
      "recovery": null,
      "endpoint": {"protocol": "ssh", "transport": "tcp", "port": 22, "interface": "tailscale", "features": ["exec", "sftp"]}
    }
  },
  "connections": {
    "admin--example": {
      "from": "admin",
      "to": "lab",
      "service": "example",
      "route": "tailscale",
      "operations": ["sftp.get"],
      "paths": ["/srv/exchange"],
      "user": null,
      "client_fingerprint": null,
      "host_fingerprint": null,
      "verified_on": null
    }
  }
}
```

- 每台设备一个稳定 ID。真机用 `via` 指向宿主机。已接入的目标从[路由清单](../inventory.json)取机器名、型号和平台，避免复制。仅作发起机时保留空的 `targets`。托管执行器登记在 `hosted_targets`。
- 承接任务的设备在 `runners` 登记服务、启动方式、服务账户、工作目录、独立检查运行号与摘要。按[接入手册](../runbooks/bootstrap.md)与[数据契约](../contracts/README.md)记录签名身份、对端主机、私库提交及锁屏验收证据。
- Tailscale 映射按设备 ID 索引，`credential` 引用[凭据登记](../vault/index.json)中的条目 ID。SSH 主机指纹和登录公钥指纹分别核实。在 `connections` 按来源、目标端点、获准操作、路径范围和实际验收结果登记单向连接，反向单独登记。
- 云资源在 `cloud` 登记提供方、资源 ID、区域、用途、访问方式、计费和恢复约束。域名在 `domains` 登记 DNS 管理方、目标服务、续期时间和证书 ID。
- 新项目按[项目手册](../docs/project.md)从工程文件提取信息，明确构建、部署、启停、探活、逆向恢复、签名与验收步骤。按实际结果逐项记录已验能力。

## 正式节点核对项

角色选项、必选组件、锁屏验签与凭据边界以[接入手册](../runbooks/bootstrap.md)、[架构蓝图](../docs/architecture.md)和[数据契约](../contracts/README.md)为准；登记时不得填入任何明文秘密。
