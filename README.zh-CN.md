# 绝区零驱动盘归档器

[English](README.md)

从本机《绝区零》流量归档自己的驱动盘、音擎、代理人和材料数量。内置 3.4 协议资料，登录时自动尝试国服、亚洲、美洲、欧洲和港澳台的种子。国服有实包验证。国际服仍属实验性支持，B 服渠道尚未验证。

## 从源码运行

在仓库根目录用 Python 3.10 或更高版本执行 `uv sync`。实时抓包需要在 64 位 Windows 10（2004 或以上）或 Windows 11 上打开管理员终端。工具使用系统自带的 Packet Monitor。

```powershell
uv run zzz-disc-archiver live --out outputs/live --lang zh
```

先开启抓包，再登录游戏并进入主城，等驱动盘全量同步。游戏内库存变动后，导出会随之刷新。按 Ctrl+C 停止。使用同一输出目录可以恢复仍在线的游戏会话。如果停抓期间改动过库存，重新登录可刷新全量库存。

## 命令

| 命令 | 用途 |
| --- | --- |
| `live --out DIR --json` | 实时落盘，并将事件以 NDJSON 输出。 |
| `live --record FILE` | 同时录制到新的 PCAPNG 文件。 |
| `replay FILE --out DIR` | 离线回放 PCAPNG，支持 `--json`。 |
| `seed --json` | 离线查看内置种子。 |
| `seed --online --game-dir DIR` | 读本地客户端配置，向该客户端对应的官方网关查询并推导种子。 |
| `schema` | 输出快照的 JSON Schema。 |
| `summary SNAPSHOT --json` | 读取快照中的库存计数和同步状态。 |

`live` 和 `replay` 支持 `--region REGION`，也支持用一个或多个 `--seed REGION=HEX` 指定种子。`--lang zh` 或 `--lang en` 控制命令行提示和 CSV 的语言。另见[种子推导说明](docs/seed-derivation.zh-CN.md)。

## 导出

- `snapshot.json` 包含库存详情和同步状态。`complete: true` 表示当前账号已收到过全量驱动盘列表。
- `discs.csv` 每行一张盘，支持中英文表头和标签。
- `zod.json` 是交换格式，包含全部驱动盘及其归档套装键。快照和 CSV 均可直接使用。

Zenless Optimizer `1.15.0+zo` 可导入它已支持的套装，但会把 3.4 的「赤翼夜曲」和「星之碑」显示成「静听嘉音」。需要核对 3.4 全量库存的套装名称时，请以快照或 CSV 为准。 [Zenless Optimizer](https://frzyc.github.io/zenless-optimizer/)

请在本地保管导出、`last_session.json` 和录制文件。快照可能包含玩家和装备标识，缓存用于恢复本地解码。实时抓包和回放都是被动操作。只有 `seed --online` 会主动联网。另见[字段和事件说明](docs/schema.md)。

## 打包

可在 64 位 Windows 上用 PyInstaller 构建单文件程序，见[英文构建命令](README.md#build-a-windows-executable)。直接运行 EXE 默认进入实时抓包，可能弹出 UAC 提示。在脚本里使用 `live --json` 时，请从已提权的终端启动。

## 相关项目

- 上游协议和抓包实现。 [AleXu224/zzz_packet_capture](https://github.com/AleXu224/zzz_packet_capture)
- 另一个抓包扫描工具。 [pingwinekZ/zzz_packet_capture_0delay](https://github.com/pingwinekZ/zzz_packet_capture_0delay)
- 驱动盘导出工具。 [Treageer/zzz-drive-exporter](https://github.com/Treageer/zzz-drive-exporter)
- 游戏对白和语言学习工具。 [Firebird55/Game-immersion-toolkit](https://github.com/Firebird55/Game-immersion-toolkit)

[MIT 许可证](LICENSE) · [第三方声明](THIRD_PARTY_NOTICES.md)
