# 必读 · IDA 实证：`networkapi_device_profile` / `serviceslist` **不是**云端指派接口（自证伪）

> 建立：2026-11-13 09:3x
> 触发：用户「是：networkapi_device_profile / serviceslist 是『云端下发服务器指派』的同类接口，脱壳后看到它的响应字段结构，可以给 configinfonew 提供新候选来源。我们模拟器开着也有 IDA PRO 你看一下吧。如果没有东西就算了」
> 手段：**IDA Pro 9.5 headless**（`idat.exe -A -S ida_sl_profile.py`），分析智生活版 `lib/armeabi/libNetworkAPI.so`（280,128 B，MD5 `52b8fa47b619bef60462bfdc946d6c4c`）。
> 产物：`sl_libNetworkAPI.so`（提取件）、`sl_profile_work.so`（IDA 工作副本）、`ida_sl_profile.py`（脚本）、`sl_profile_ida_report.txt`（122 KB 反编译报告）、`sl_profile_ida_run.log`。
> **未脱壳、未装 APK、未联网、未下发任何 on/off。** 模拟器 `emulator-5554 device` 在线但本次未用上（这两个函数在 native so 里，不需要动态）。

---

## 0. 结论先行：这条线索关闭，且**更正我上一轮的判断**

🔴 **我 09:0x 说的「`networkapi_device_profile` / `serviceslist` 是云端下发服务器指派的同类接口，脱壳后其响应字段结构可作 `configinfonew` 新候选」——错了，作废。**
这两个是 **JNI 本地设备档案接口**：读本地 `.bl` 文件 → 解密出 Lua → 调 Lua 的 `devInfo()` / `lua_services_list()` → 把结果包成 JSON 返回给 App。
**全程无网络、无 HTTP、无云端下发**；既不经过 `configinfonew`，也不属于 `sgcall` 链。**没有产生任何 `configinfonew` 新候选。**

---

## 1. IDA 实证

### 1.1 `networkapi_device_profile` @ `0x0000E420`

```c
Object = BLJSON_CreateObject();
sub_83D4(a1, v29);                              // 取设备上下文
j_snprintf(s, 0x100, "%s%d.bl", globalpath, v29[3]);   // ← 拼本地 .bl 路径
j_access(s, 0);                               // 文件必须存在，否则 "parse file not exist"
sub_8798(s, v28, &v27);                        // ← 解密 .bl → Lua 源码
if (v28[0] <= 0x3E9) → "parse file not support(version too low)"
luaL_newstate(); luaL_openlibs();
luaL_loadbufferx(L, v27, len, "broadlink", 0); lua_pcallk(...);
lua_getglobal(L, "devInfo"); lua_callk(L, 0, 1, ...);   // ← 调 Lua 的 devInfo()
v18 = BLJSON_Parse(v14);
BLJSON_AddItemToObject(Object, "profile", v18);
→ {"code":0, "msg":"success", "profile": <devInfo 的 JSON>}
   失败时 {"code":-1064312832, "msg":"invalid profile"}
```

即：**本地 `.bl` → Lua `devInfo()` → 设备能力档案**，返回 `code/msg/profile`。纯本地。

### 1.2 `networkapi_device_serviceslist` @ `0x0000CC38`

同样的骨架（`%s%d.bl` → `sub_8798` 解密 → Lua），差别在调用：
```c
lua_getglobal(L, "lua_services_list");
lua_pushstring(L, a2); lua_pushstring(L, v27);
lua_callk(L, 2, 2, ...);        // → (string, number)
→ {"code": <number>, "msg": <string>}
```
即：**本地 Lua 的 `lua_services_list()` 返回服务清单**，也是纯本地。

> 对照：这正是我们 2026-11-12 在智电生活版里挖过的 `.bl`/`.pat` 两层 AES-128-CBC + Lua 体系（`必读_10038_bl解密突破与Lua真实帧.md`）。**同一套机制在智生活版里复用**，与云端配置无关。

### 1.3 `mserv` / `bserv` 的真相（唯一有点意思的东西）

`.rodata` 里确有 `mserv` / `mserv not a string` / `bserv` / `bserv not a string` / `timertask` / `timertask not a number`，但 xref 全部落在 **`networkapi_device_send`**（`0xDE50`–`0xE038`），而不是 profile/serviceslist：

```c
v17 = BLJSON_GetObjectItem(v52, "mserv");   // 必须是 string
v19 = BLJSON_GetObjectItem(v52, "bserv");   // 必须是 string
v21 = BLJSON_GetObjectItem(v52, "timertask");// 必须是 number
v23 = BLJSON_GetObjectItem(v52, "data");    // 偶数长度 hex → sscanf("%02x")
...
v35 = bl_device_send_data(v63, v53, v64, &v59, v56, v57,
                          v33 /* = mserv */, v34 /* = bserv */, v58);
```

→ `mserv`/`bserv` 是 **App 主动下发给设备的「主/备服务器地址」参数**，经 `bl_device_send_data` 走**本地通道**（博联 9527 / `.bl` Lua 体系），不是云端 HTTP 响应体。
这是博联版 `setRoute`（指派服务器）的等价物，但**走本地下发**，与设备固件向 `smartplug.sgcall.cn:7788` 拉 `configinfonew` 是两条完全不同的路。

**能否当 `configinfonew` 新候选？** 字段名 `mserv`/`bserv`/`timertask` 确实没在 26 候选里试过，但：
1. 它是**博联体系**的参数，我们这台是 A-Box / `sgcall` 体系（真实 schema 来自 `serverProduct.php` 的 `error/ip/port/domain`）；
2. 26 候选里**平台自己的真实 schema 都被拒**（D 组 9 个全试过），换一套异体系字段名命中概率极低；
3. 方案 B 已证 122 次请求全无可观测行为变化，主因指向**响应签名/加密门禁**或**判据可能错**，不是字段名。
→ **不值得再为它跑一轮现场**。这条线索按「没有东西就算了」关闭。

### 1.4 顺手确认的其它字段（备查，非新线索）

`lanaddr` / `devaddr` / `gatewayaddr`（`networkapi_device_probe` / `easyconfig`）、`address` / `servertime` / `featurelist`（`device_state` / `device_control` / `batch_onserver`）、`product_id` / `vendor_id` / `magiccode` / `msgtype` / `rid` / `wid` / `mac` / `ssid`、`userlicense` / `typelicense` / `license`、`POST /license HTTP/1.0`、`HOST: openauth.broadlink.com.cn:80`。
**全部是博联 App↔云 / App↔本地设备的字段，无 `ip`/`port`/`domain` 组合、无 `configinfonew`、无 `sgcall`。**

---

## 2. 这次核查对项目的净影响

| 项 | 结果 |
|---|---|
| 新增 `configinfonew` 响应格式候选 | **0 个** |
| 新增开关命令字 / 本地控制面 | **0 个** |
| 新增可用云端地址 | 博联云域名表（上一轮已有），与 `sgcall` 链无关 |
| 更正的错误结论 | **1 条**（我 09:0x 的「profile/serviceslist 是云端指派同类接口」） |
| 对 T0 云门 | **无任何推进**，26 候选 / 122 次请求全拒的现状不变 |

**已作废的原文位置**：
- `必读_智生活原厂APK静态核查_同族插座与云端配置_20261113.md` §5 表格末行「`networkapi_device_profile/serviceslist` 的响应 schema 可能提供同类字段结构」及 §0 第 3 点相关表述 → 以本档为准。
- 总纲结论 14 中「唯一边际价值是 `networkapi_device_profile/serviceslist` …」→ 作废。
- 对话 09:0x 里我给用户的「下一步 1：脱壳 + 静态反编译看 profile 解析代码」→ **不必做**（native 层已看完，脱壳看不到更多）。

---

## 3. 边界

- 本次是 **native so 静态逆向**，不是脱壳、不是动态分析；模拟器虽在线但未用。
- 360 壳内的 **Java 层**仍未看过；但 `profile/serviceslist` 属 native JNI，Java 层只是调用方，不会有新的响应格式。**为这条线脱壳没有收益。**
- 未写代码驱动设备、未改包、未装 APK、未下发任何 on/off。
