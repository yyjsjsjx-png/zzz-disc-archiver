# 初始 XOR 种子

项目附带的 3.4 协议配置包含国服（CN）、亚服、美服、欧服以及港澳台服的初始种子。解码器会在登录握手时逐个尝试配置中的种子，根据匹配结果识别服务器。每次登录随后会使用独立的会话密钥。

## 查看和在线查询种子

```console
zzz-disc-archiver seed
zzz-disc-archiver seed --online --game-dir "path/to/ZenlessZoneZero Game"
```

第一条命令离线读取项目附带的种子。第二条命令读取已安装的 PC 客户端中的 `ZenlessZoneZero_Data/resources.assets`，再通过 HTTPS 查询对应的官方调度服务。省略 `--game-dir` 时会检查 Windows 上的常见安装位置。如果同时安装了两个客户端，请指定要查询的那个目录。

国服客户端查询大陆调度服务。国际服客户端根据区域列表分别获取亚服、美服、欧服和港澳台服的种子。各区独立查询，命令会报告查询失败的区域。查询结果不会写回项目附带的配置。B 服尚未验证。

## 查询流程

1. 客户端内置配置给出发行渠道，以及对应的 `DispatchVersion`、`DispatchSeed` 和 `Token`。
2. 官方调度接口返回各区网关地址。程序使用已安装版本的参数请求各区网关。请求和重定向仅访问 `juequling.com` 或 `zenlesszonezero.com` 的 HTTPS 子域名，请求中不含玩家账号凭据。
3. 程序使用项目附带的客户端协议密钥解开网关响应，从里面的 Ec2b 配置推导出 64 位初始 XOR 种子。命令输出不包含查询参数、网关响应或 Ec2b 数据。
4. 解码器用初始种子读取登录握手并识别服务器。登录握手提供推导会话密钥所需的数据，后续读取驱动盘消息时使用该会话密钥。

游戏更新后，如果种子有变化，可使用更新后的客户端重新查询。在线获取新种子不会更新消息命令号或 protobuf 定义，解码器仍需要匹配游戏版本的协议配置。

国际服区域查询和 Ec2b 流程参考 [AleXu224/zzz_packet_capture](https://github.com/AleXu224/zzz_packet_capture/blob/f86c1876ae03b2ffe6ccd4b043a944d11c8dfb8d/src/dispatch/dispatch.hpp)，实现见 [dispatch.py](../src/zzz_disc_archiver/dispatch.py)。
