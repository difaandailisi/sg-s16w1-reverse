# 必读 · 第一步静态扫描：APK 资源 + 多 so 协议层（2026-11-12 11:4x）

> 触发：用户指出之前只分析了 `libABIoTSDK.so` 和 dex，漏了 APK 资源、其他 so、App 私有目录、云端完整响应。
> 本轮只做**纯本地静态扫描**（不碰设备/不抓包/不碰 220V），回答"配置文件/命令字藏在哪"。
> 结论：**设备控制协议核心是 `libBLNetwork.so`（BroadLink blnetwork）+ `libIOTCAPIs.so`（TUTK IOTC P2P），不是之前分析的 `libABIoTSDK.so`（ABox 那套只是配网/云链之一）。**

---

## ⚠️ 2026-11-12 15:xx 更正（本档是 11:4x 的静态推断档，原文保留供追溯）

> 本档的价值在「第一次把 9 个 so 的归属扫出来」，但下面这些**结论性推断**经后续 IDA 实证 / 调档核查后已作废或已完成：

1. 🔴 **开头「设备控制协议核心是 `libBLNetwork.so` + `libIOTCAPIs.so`」→ 未验证推断，不是实证结论**。静态字符串 ≠ 运行时被调用；SG-S16W1 是否走 BroadLink 通用协议栈无证据，实机抓包从未出现 `iotcplatform.com` 流量。这两个库后来都只被定性为「通用栈 / TUTK 摄像头通道」。
2. 🔴 **§3「`broadlink_request_dispatch` 就是 App 点开关时最终调用的 native 函数」→ 归属未验证**。该**函数本身已反编译**（`step1_result.md` / `blnetwork_ida_report.txt`：`@0x8BD4` → `get_request_attr_and_dispatch @0x143E0`，按 `api_id` 路由），但「它就是开关通道」没有 `System.loadLibrary` hook 或 Dex 调用点证据，不当结论。
3. 🔴 **§4「libBLNetwork AES key 未知（需 IDA/动态提取）」→ 已实证**：`562e17996d093d28ddb3ba695a2e6f58`（IV 同 key）；`sub_9D90` 用 MAC + 时间 + 常量做 MD5 认证。见 `step1_result.md`。
4. 🔴 **§5「`broadlink_1request_1dispatch` 的命令字/参数布局未解」「`assets/10002.zip` 等 .bl 包待解压」→ 均已完成**：dispatch 已反编译；`assets_unpacked/10038/` 已解出 `.bl`/`.pat`，`.bl` 已解密为 399 行 Lua + 5 条真实查询帧。见 `必读_10038_bl解密突破与Lua真实帧.md`。
5. 🔴 **§6 下一步 1/2 已完成**，不必再执行。
6. ✅ **§1 资源层「没有默认服务器地址表 / 命令字表明文」仍成立**，且被 14 库全库扫描进一步坐实（`configinfonew`/`sign=`/`devID`/`sID` 全无明文）。

> **库层已到顶**；当前唯一执行入口仍是 `必读_章程_重新上线全景监听与物理按键信号.md`。

---

## 1. APK 资源文件（assets / res）

| 文件 | 发现 | 是否配置相关 |
|---|---|---|
| `res/xml/config.xml` | Cordova/WebView 壳配置（id=`com.hr.platform`，name=`BDTJ`），`<access origin="*"/>` | ❌ 前端壳，无关设备协议 |
| `assets/.appkey` | `efd53b6a7959932d`（16 字节） | ⚠️ App 级 API key，待验证是否参与设备签名 |
| `assets/config.xml` | **不存在**（之前误记；真实 config.xml 在 res/xml） | — |
| `assets/area.json` / `province_data.xml` | 地区/省份数据 | ❌ 业务数据 |
| `assets/demandResponse/`、`sceneController/`、`timer/` | 需求响应/场景/定时 **前端 HTML+CSS+JS** | ⚠️ 功能存在（定时/场景），但是 UI 层，逻辑在 so/dex |
| `assets/10002.zip` / `10038.zip` / `10108.zip` / `Copy of 10002.bl` | BroadLink 协议模板（`.pat` 结构定义 + `.bl` 加密块） | 🔴 15:xx：~~🔍 **待解压分析**~~ → ✅ **已解包**（`assets_unpacked/10038/`），`.bl` 已解密为 399 行 Lua |
| `com.tencent.open.config.json` | 腾讯开放平台配置 | ❌ 第三方 SDK |

→ **资源层没有"默认服务器地址表/命令字表"明文**。真正的协议在 so 里。

---

## 2. 多 so 协议层归属（关键纠正）

| so | 大小 | 命中关键字 | 角色 |
|---|---|---|---|
| **`libBLNetwork.so`** | 381KB | `broadlink`、`tcp_cmd_send`/`udp_cmd_send`、`aes_setkey_enc/dec`、`aes_crypt_ecb/cbc`、`BLMD5Init`、`Get sp2 last 24hour power`、`entry_send` | **★ 设备控制核心**：BroadLink blnetwork 库，含 AES + MD5 + 命令发送 + 功率查询 |
| **`libIOTCAPIs.so`** | 101KB | `IOTC_*`、`m1~5.iotcplatform.com`、`LanSearch`、`DP_`、`Session`、`P2P` | **★ P2P 通道**：TUTK IOTC 平台，局域网搜索(LanSearch)+P2P 中继 |
| `libsimpleconfiglib.so` | 33KB | `AES_SetKey` | 配网加密库（wanqian 分支对应） |
| `libNetworkAPI.so` | 281KB | `broadlink`、`encrypt/decrypt`、`status` | 网络 API 封装 |
| `libCloudCondition.so` | 89KB | `broadlink`、`udp_sendto`、`status` | 云端条件/场景 |
| `libAVAPIs.so` | 37KB | `IOTC`、`payload` | A/V P2P（与 IOTCAPIs 同源 TUTK） |
| `libABIoTSDK.so` | 29KB | `9527`、`ABSocket`、`encrypt/decrypt`、`AmazingBOXMEMBER` | **之前只看了这个**：ABox 云链/配网库，AES key=`AmazingBOXMEMBER` |
| `libbdpush_V2_7.so` | — | encrypt/decrypt | 百度推送 |
| `libp7zip.so` | — | encrypt/switch | 压缩 |

**纠正旧结论**：之前"on/off 命令字在 ABox SDK 里不存在 → 只能走云端 1112"是**不完整的**。
ABox 那套（9527/setRoute/AmazingBOXMEMBER）只是协议栈之一；**BroadLink blnetwork 库（libBLNetwork.so）才是真正的设备本地控制层**，里面有 `tcp_cmd_send`/`udp_cmd_send` + 自己的 AES（非 AmazingBOXMEMBER），且 smali 里设备控制大概率走 `cn.com.broadlink` 包（被 360 加固隐藏，需从 shell_classes.dex 或动态分析取）。

---

## 3. 关键函数入口（下一步动态/IDA 目标）

- `Java_cn_com_broadlink_blnetwork_BLNetwork_broadlink_1request_1dispatch`（libBLNetwork.so）
  → 统一命令分发入口；内部调 `get_request_attr_and_dispatch` → `aes_setkey_enc`/`aes_crypt_ecb`。
  🔴 **15:xx 作废**：原写「**这就是 App 点开关时最终调用的 native 函数**」是**归属未验证的推断**——函数本身已在 `step1_result.md` 反编译过，但「是不是开关通道」无 `System.loadLibrary` hook / Dex 调用点证据，不当结论。
- `libIOTCAPIs.so` 的 `IOTC_Session_Read`/`IOTC_Session_Check` + `LanSearch` → 局域网设备发现/P2P 命令收发。
- `libBLNetwork.so` 的 `broadlink_smart_config_v2` / `broadlink_advanced_smart_config_v2` / `broadlink_mix_send` → 配网发包（对应已抓的 wanqian pcap）。

---

## 4. 加密体系（两套并存）

| 体系 | 库 | 算法 | 密钥 |
|---|---|---|---|
| ABox 云链 | libABIoTSDK.so | AES-128-CBC | `AmazingBOXMEMBER`（已实证，解 setRoute 帧成功） |
| **BroadLink 设备控制** | **libBLNetwork.so** | **AES-ECB/CBC + MD5（BLMD5）** | ~~**未知（需 IDA/动态提取）**~~ → ✅ **已实证 `562e17996d093d28ddb3ba695a2e6f58`**（IV 同 key，见 `step1_result.md`；15:xx 更正） |

→ 之前拿到的 `AmazingBOXMEMBER` 对 **BroadLink 设备控制帧无效**（那是 ABox 体系的）。⚠️ 15:xx：本段「得先提 libBLNetwork.so 里的 AES key」**已完成**；但「这就是真开关通道」仍是未验证归属推断。

---

## 5. 诚实边界 / 未做 — 🔴 15:xx：前三条已完成，以下原文保留供追溯

- ~~未解 `libBLNetwork.so` 的 AES key~~ → ✅ 已实证 `562e17996d093d28ddb3ba695a2e6f58`。
- ~~未解 `broadlink_1request_1dispatch` 的命令字/参数布局~~ → ✅ 已反编译（`@0x8BD4` → `get_request_attr_and_dispatch @0x143E0`，按 `api_id` 路由）。
- ~~未解 `assets/10002.zip` 等 .bl 包内容~~ → ✅ 已解包（`assets_unpacked/10038/`），`.bl` → 399 行 Lua。
- 未 pull App 私有目录 `shared_prefs`/`databases`（第二步）。
- 未存档云端 1113 完整响应（第四步）。
- smali 引用计数为 0 是因为 360 加固：真实 `classes.dex` 在 `shell_classes.dex` 或运行时解密，需从 `dump_full/*.dex` 或动态提取。

---

## 6. 下一步（用户已授权模拟器 ROOT/IDA/反编译）— 🔴 15:xx：1/2 已完成，不必再执行

> 见顶部更正说明：第 1 条「IDA 提 `libBLNetwork.so` 的 AES key + 反编译 dispatch」**已完成**（`step1_result.md`，key=`562e…`）；第 2 条「解 `assets/10002.zip` / `.bl`」**已完成**（`assets_unpacked/10038/` + 399 行 Lua）。以下保留原文供追溯。

1. **IDA 提 `libBLNetwork.so` 的 AES key** + 反编译 `broadlink_1request_1dispatch`（对照之前 IDA 提取 ABox 密钥的做法）。
2. **解 `assets/10002.zip` / `Copy of 10002.bl`** 看是否含设备配置模板。
3. **pull 模拟器 App 私有目录** `shared_prefs` + `databases`（第二步静态）。
4. 回头把你抓的 9527 广播包（`00000000` 开头）和 libBLNetwork 的字符串对照，看是不是 BroadLink 的发现协议。
