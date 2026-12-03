# 游戏协议维护指南

v0.1.0 启用的协议目录是 `zzz-3.4`。游戏更新可能重新编排命令号、Protobuf 字段号和 XOR 值，也可能重命名消息。推断依赖登录与会话仍能解开，以及相同账号有足够多的库存实例能按 ID 配对。

本指南说明如何只用自己的抓包和上一版本的导出来更新协议资料。上游项目可以作为可选的交叉核对，但更新流程不依赖它们。在 fork 中接手维护时，请保留许可证和第三方声明。另见[第三方声明](../THIRD_PARTY_NOTICES.md)。

## 各份资料的来源

| `src/zzz_disc_archiver/assets/` 下的文件 | 每次更新是否变化 | 不依赖上游的来源 |
| --- | --- | --- |
| `profiles/<profile>/datamine.json`、`nap.json` | 会变 | `infer-profile` 以更新前导出的快照为已知明文，从你的抓包推导命令号、字段号和 XOR 值。 |
| `datamine.json` 中的 `xorSeeds` | 有时会变 | `seed --online` 读取本机客户端，通过官方网关推导。见[种子推导说明](seed-derivation.zh-CN.md)。 |
| `profiles/<profile>/manifest.json` | 会变 | 将 `version` 设为游戏协议版本。导出和会话缓存用它作为 `protocol_version`。 |
| `catalog.json`、`disc_sets.json`、`stat_map.json` | 有新内容时 | 新套装会显示为"未知套装（ID）"，名称和稳定键需要手工补充。 |
| `client_key.xml`、`ec2b_tables.json` | 目前未变过 | 共用的客户端协议资源。种子正确但登录仍然解不开时，先核对录制是否从登录前开始，以及登录和全量同步是否完整。确认登录方案有变化后需另行适配。 |

上游 [zzz_packet_capture](https://github.com/AleXu224/zzz_packet_capture) 的协议资料是用 GracefulDumper 从运行中的客户端导出的。新版本有对应资料时，可以拿来与推断结果对照。

## 更新前

在当前版本运行一次 `live`，等登录时的全量库存同步完成，然后保存一份 `complete: true` 的 `snapshot.json`。它就是下次更新的基准，必须来自同一个账号。

## 更新协议资料

在仓库根目录运行。`live` 需要 64 位 Windows 的管理员终端。即使当前协议目录解不开新版本，实时抓包也会照常录制。

~~~powershell
uv sync
uv run zzz-disc-archiver seed --online
uv run zzz-disc-archiver live --out outputs/probe --record work/new-build.pcapng
uv run zzz-disc-archiver infer-profile work/new-build.pcapng --baseline baseline/snapshot.json --out src/zzz_disc_archiver/assets/profiles/zzz-3.5 --game-version 3.5
~~~

1. 对比 `seed --online` 与内置种子。有变化的种子用 `--seed REGION=HEX` 传给 `infer-profile`。
2. 先开始录制，再登录游戏，等全量同步完成。然后锁定再解锁一张盘，穿上再卸下一张盘，给一把音擎喂一点经验但不要升级，消耗一种材料。只更换装备的音擎不会推送音擎数据，只会更新代理人，因此覆盖不了音擎路径。如果需要覆盖删除路径，再分解一张盘和一把音擎；再切换一次出战队伍，用来覆盖编队面板的更新。每个操作都为一条增量同步路径提供证据。漏做的操作可以在游戏保持登录时另录一段，把两份抓包一起传入即可，第二段会沿用第一段恢复出的会话密钥。
3. 运行 `infer-profile`。它可以同时接收多份抓包，缺少的操作可以另录一次补上。它会写出 `manifest.json`、`datamine.json`、精简版 `nap.json`，以及记录证据的 `inference.json`，然后用新资料回放抓包做核对。请确认没有一致性问题，并且驱动盘数量与游戏一致。
4. 查看 `inference.json` 中的 `unresolved`。缺少的增量路径会注明需要补做的操作。基准中没有证据的可选字段会保持未映射，例如基准里没有任何 NEW 标记的盘时，`is_new` 无法确定；所有代理人的潜能都处于激发状态时，激发开关也无法确定。更新前尽量关掉一个代理人的激发潜能，并保留一张带 NEW 标记的盘。带 `encoding_ambiguous` 的字段需要实际取值变化来区分普通 varint 和 ZigZag。报告省略抓包文件名和登录 UID 的 XOR，但仍含区域和库存汇总。
5. 在 [paths.py](../src/zzz_disc_archiver/paths.py) 中更新 `DEFAULT_PROFILE`，发行包只带当前协议。切换之前，可以先在任何命令上用 `--profile DIR` 试用新资料。

更新协议数据时保持原生 JSON 和 CSV 的字段语义稳定。只有输出发生不兼容变更时，才提升快照 Schema 版本。另见[快照字段与事件](schema.md)。

## 验证与交接

~~~powershell
uv run pytest
uv run zzz-disc-archiver replay work/new-build.pcapng --out outputs/profile-replay --json
uv run zzz-disc-archiver summary outputs/profile-replay/snapshot.json --json
uv run zzz-disc-archiver schema
uv run zzz-disc-archiver --version
~~~

1. 核对区域、`complete: true` 和 `last_full_sync` 条目。抽查几张盘、几把音擎、代理人的技能等级和穿戴关系，与游戏内对照。
2. 用另一段录制核对锁定、穿戴、升级、材料和删除事件。若增量改用不同的字段布局或只发送局部变更，需要核实更新语义后才能依赖生成的资料。
3. 确认 `protocol_version` 与协议清单一致，`schema_version` 与 `schema` 一致，`generator` 中的工具版本与 `--version` 一致。如需[本地构建 Windows 程序](../README.md#build-a-windows-executable)，可把该程序的 `--version`、`schema` 和回放结果与源码运行结果对照。

在变更说明中写明客户端构建和渠道、区域，以及 `inference.json` 的摘要。3.4 已有国服实包和亚洲服合成测试。国际服实包和 B 服按目标构建的实际证据填写。公开测试请使用合成数据。原始抓包、库存导出、会话缓存和账号标识应留在本地。
