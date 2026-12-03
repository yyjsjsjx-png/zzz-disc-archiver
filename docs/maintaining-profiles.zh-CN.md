# 游戏协议维护指南

v0.1.0 启用的协议目录是 `zzz-3.4`。社区维护者可从源码更新内置资料，用自己的客户端验证，再提交变更。

原仓库停止维护时，可以从已验证的提交 fork 出自己的维护分支。保留许可证和第三方声明，记录各份协议资料的来源，并在 fork 中公布实测范围。下文的文件路径以源码仓库为准。

## 更新协议资料

从[上游协议资源](https://github.com/AleXu224/zzz_packet_capture/tree/f86c1876ae03b2ffe6ccd4b043a944d11c8dfb8d/assets)入手，找到与目标游戏构建对应的上游提交，对照当前资料逐项检查，并在变更说明中记录来源和本地验证结果。当前资料包含本地验证过的映射，替换文件前先看差异。另见[第三方声明](../THIRD_PARTY_NOTICES.md)。

| `src/zzz_disc_archiver/assets/` 下的文件 | 检查项 |
| --- | --- |
| `profiles/<profile>/manifest.json` | 将 `version` 设为实际测试过的游戏协议版本。导出和恢复会话使用它作为 `protocol_version`。 |
| `profiles/<profile>/datamine.json` | `xorSeeds` 中的初始种子，以及登录、库存全量和增量同步的命令号和字段映射。 |
| `profiles/<profile>/nap.json` | Protobuf 定义，包括命令号、字段编号、类型和适用的字段 XOR 值。与 `datamine.json` 一起核对。 |
| `client_key.xml`、`ec2b_tables.json` | 共用的客户端协议资源。对应的上游资料和本地测试都确认变更后再更新。 |
| `catalog.json`、`disc_sets.json`、`stat_map.json` | 驱动盘模板、属性成长、稳定标识和显示名称。按需补充新套装和属性。 |

遇到种子变更时，先从更新后的客户端推导，再用 `--seed REGION=HEX` 试跑。登录成功且回放库存一致时，可以只更新 `xorSeeds` 中对应的条目。登录成功后全量或增量仍解码异常，就核对新版命令号和 Protobuf 字段。另见[种子推导说明](seed-derivation.zh-CN.md)。

在 [paths.py](../src/zzz_disc_archiver/paths.py) 中更新 `DEFAULT_PROFILE`，启用已核对的目录，发行包只带当前协议。更新协议数据时保持原生 JSON 和 CSV 的字段语义稳定。只有输出发生不兼容变更时才提升快照 Schema 版本。另见[快照字段与事件](schema.md)。

## 验证与交接

在仓库根目录运行。实时抓包需要使用 64 位 Windows 的管理员终端，录制文件和导出目录请使用新路径。

~~~powershell
uv sync
uv run pytest
uv run zzz-disc-archiver live --out outputs/profile-live --record work/profile-check.pcapng --json
uv run zzz-disc-archiver replay work/profile-check.pcapng --out outputs/profile-replay --json
uv run zzz-disc-archiver summary outputs/profile-replay/snapshot.json --json
uv run zzz-disc-archiver schema
uv run zzz-disc-archiver --version
~~~

1. 先启动抓包，再登录自己的游戏账号。看到 `session_ready` 和库存事件中的 `discs_full` 后，核对区域、`complete: true` 以及已收到全量数据的 `last_full_sync` 条目。
2. 切换一张盘的锁定状态，再穿戴或卸下一张盘。核对驱动盘和代理人的增量事件，并检查快照的锁定状态和穿戴关联是否与游戏一致。如果改到了音擎或材料消息，用游戏内已知值核对。停止录制，回放到新目录，比较实时和回放的最终库存、标识和计数。
3. 确认 `protocol_version` 与协议清单一致，`schema_version` 与 `schema` 一致，`generator` 中的工具版本与 `--version` 一致。用 `uv build` 构建源码分发包和 wheel，再按[打包说明](../README.md#build-a-windows-executable)构建 Windows 可执行文件。用 EXE 执行 `--version`、`schema` 和同一份离线回放，比较结果。

在变更说明中写明客户端构建和渠道、区域、上游提交，以及握手、全量和增量的验证结果。3.4 已有国服实包和亚洲服合成测试。国际服实包和 B 服按目标构建的实际证据填写。公开测试请使用合成数据。原始抓包、库存导出、会话缓存和账号标识应留在本地。
