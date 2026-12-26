# 必读 · 已 ROOT 动态分析 + 反编译的协议列表

> 本文件是「智电生活」App 内**所有已被确认过（ROOT 动态分析 / frida 运行时 hook / 反编译字节码 / pcap 抓包 / so 符号表解析）的协议的总清单**。
> **标题必读：任何涉及配网、控制、加密、设备分类的讨论，动手前必须先读本文件，禁止凭记忆重新"发现"结论。**
> 更新日期：2026-11-12（本次按内部类反编译补齐 `zhixian`/`jingyi` 底层协议，并把「不是 SG-S16W1」改为「未排除」）

---

## 0. 为什么有这份文档

历史上曾多次出现「重大发现 / 真相浮出水面 / 决定性转折」，但实际上是在**重复发现同一个结论**，端口也从 15000 → 18864 → … 反复横跳。根因是：

**App 同时集成了博联（Broadlink）、瑞昱（Realtek）、乐鑫（EspTouch）、精易、智信等多套协议**，每次抓到不同的库就误判为"真相"。本文件把每套协议的**证据等级**一次性固化，避免再次误判。

---

## 1. 协议总表（按证据等级排序）

| 协议 | 对应库 / 类 | 用途 | 证据等级 | 关键参数 |
|---|---|---|---|---|
| **博联 EasyConfig（配网）** | `libNetworkAPI.so` → `networkapi_device_easyconfig` | **`broadlink` 分支**配网（SG-S16W1 是否属此分支**未排除**） | ✅✅✅ 字节码+pcap 双铁证 | 端口 **15000**，同步包 **5/25**，3bit 长度编码 `L=50+8i+v` |
| **博联 NetworkAPI（控制）** | `cn.com.broadlink.networkapi.NetworkAPI` | 设备控制/发现/配对 | ✅✅ JNI 导出函数完整枚举 | `networkapi_device_control/pair/probe/request` 等 |
| **瑞昱 SimpleConfig** | `com.realtek.simpleconfiglib.SCLibrary` + `libsimpleconfiglib.so` | **`wanqian` 分支**配网（ABox/新版插座；SG-S16W1 是否走此分支**未排除**） | ✅✅ smali 明文 + so 符号表 | 端口 **18864**，PIN **"57289961"**，AES-KW 加密 |
| **精易 EasySdk** | `yhq.jad.easysdk.EasySdk` / `AESLib` / `UdpSocket` | **`zhixin`（智芯）分支**实际用的 SDK（分类名交叉） | ✅✅ 本轮字节码还原 | `EasySdk.Start(data,len)`；组播 `228.<i>.<b1>.<b2>:12345`，包长 150，AES-ECB 固定密钥，魔数 55555 |
| **乐鑫 EspTouch** | `EsptouchTask` / `EspTouchRunnable` / `UdpReceiverRunnable` | **`jingyi`（精易）分支**实际用的 SDK + `startBound()` 独立入口 | ✅✅ 本轮字节码还原 | `executeForResults(1)`；UDP 7788 收回包；120 s |
| **中信/智信** | `addZXDevice` | 智信设备添加（字节码已定位；是否独立发包未确认） | ⚠️ 部分 | `bolianbaocun()` → `$16` → `probeList()`；`addZXDevice()` 位于 `main_activity_dump.txt` 第 653 行 |
| **博联红外** | assets `10002/10038/10108.zip`（.bl/.pat） | 红外设备控制码库 | ⚠️ 资源存在 | 数字=博联设备类型 ID |
| **TUTK P2P** | `libAVAPIs.so` / `libIOTCAPIs.so` | 摄像头视频流 | ✅✅ so + 字符串 | 中继 `m1–m5.iotcplatform.com` |
| **百度推送** | `libbdpush_V2_7.so` | 消息推送 | ✅ so 存在 | — |

---

## 2. easyConfig / `broadlink` 分支的协议（SG-S16W1 是否属此分支**未排除**）

> ⚠️ **适用范围**：本节证明的是「`broadlink` 分支 / `easyConfig` 方法 = 博联」。
> 「SG-S16W1 属于 `broadlink` 分支」是**未验证前提**（App 内无型号字符串，静态无法确定），
> 详见 `配网协议_权威结论.md` 第 0.1 节与 `必读_ROOT抓到配网页的插座型号分类与配网流程.md` 第 6 节。

### 2.1 `easyConfig` 方法 = 博联 EasyConfig（字节码铁证）

`SmartelectriclifeRquipmentAppendActivity.easyConfig(ssid, pwd, type, dialog)` 真实字节码：

```java
void easyConfig(String ssid, String pwd, int type, CommonLoadingDialog dialog) {
    JsonObject v2 = new JsonObject();
    v2.addProperty("ssid", ssid);
    v2.addProperty("password", pwd);
    v2.addProperty("timeout", 75);                        // 超时 75 秒
    v2.addProperty("gatewayaddr", WifiCameraUtils.getewayIp());  // 网关 IP
    String json = v2.toString();

    String result = mBlNetwork.deviceEasyConfig(json);     // ← 博联 NetworkAPI！
}
```

- `deviceEasyConfig` → native `networkapi_device_easyconfig(String)`（`libNetworkAPI.so`）
- 与最初 tcpdump 抓到的 `{"ssid":"<TEST_WIFI_SSID>","password":"<TEST_WIFI_PASSWORD>","timeout":75,"gatewayaddr":"172.16.1.2"}` 完全吻合。

### 2.2 博联 EasyConfig 协议参数（pcap 逐字节验证正确）

| 参数 | 值 |
|---|---|
| 目标端口 | **15000**（唯一） |
| 同步包 | payload **5 和 25** 交替，每轮 4 包（5,25,5,25） |
| 数据编码 | 长度信道 `L = 50 + i*8 + v`（i=组索引 0..66，v=3bit 值 LSB-first） |
| body 格式 | `[总长, 校验和, SSID, 0, PWD, 0]` |
| 校验和 | `(总长 + sum(SSID) + sum(PWD)) & 0xFF` |
| 超时 | 75 秒 |
| 目标 IP | 网关 IP（非组播） |

> 详细编码见 `broadlink_control/博联easyconfig配网_实测修正版.py`，编码已验证正确。

---

## 3. 瑞昱 SimpleConfig（`wanqian` 分支；SG-S16W1 是否走此分支**未排除**）

虽然 `libsimpleconfiglib.so` 存在且符号完整，但 **`easyConfig` 方法体根本没调用它** —— 它由
`wanqian_peizhi()` → `ABSimpleConfig.startConfig()` → `SCLibrary.rtk_sc_start_config` 调用。
以下参数已从 smali 明文 + so 符号表完整还原。

> ⚠️ **修正（2026-11-12）**：旧版写「**不是** SG-S16W1 的配网协议」「勿用于 SG-S16W1」，
> 依据是「`easyConfig` 没调它」——但那只能证明「`broadlink` 分支不用它」，不能证明 SG-S16W1 不走 `wanqian`。
> App 内无型号字符串，`eletype` 静态不可达，**5 条分支全部未排除**，瑞昱也要进试单矩阵（编号 ③）。
> 详见 `必读_配网章程_全分支协议与逐项试单.md`。

| 参数 | 值 |
|---|---|
| 组播/广播端口 | **18864** (`0x49b0`) |
| 组播源端口 | 8863 (`0x229f`) |
| 单播端口 | 8864 (`0x22a0`) |
| 组播地址前缀 | **239.x.x.x** (`0xef`) |
| 默认 PIN | **"57289961"** |
| 加密 | AES-KW（RFC 3394）+ HMAC-SHA1 + MD5 |

### 3.1 加密算法（frida 运行时实测验证）

`Crypt` 类 3 个 native 方法，so 符号地址：

| 函数 | 地址 | 结论 |
|---|---|---|
| `Java_..._Crypt_AESWrap` → `AES_WRAP` | 0x3a15 | = 标准 RFC 3394 AES-KW ✅ |
| `Java_..._Crypt_HmacSha1` → `hmac_sha1` | 0x5211 | 标准 HMAC-SHA1，但 **key/msg 顺序是 `HmacSha1(key=buffer, msg=md5_digest)`** |
| `Java_..._Crypt_MD5` | 0x5d59 | 标准 MD5 ✅ |

**GenerateKey 正确算法（frida 实测，曾读反 smali 参数顺序）：**
```
buffer = MAC(6字节) + PIN("57289961") + McastUDPBuffer + random(4字节)
md5_digest = MD5(buffer)
buffer += Name("sc_mcast_udp")
key = HMAC-SHA1(key=buffer, msg=md5_digest)[:16]   # 注意 key 是 buffer，msg 是 md5！
```

**AESWrap 真实签名（8 参数，非 7）：**
```
AESWrap(plain, plain_len, iv, iv_len, key, key_len, out, out_len)
// IV = 8 字节 0xA6，即标准 AES-KW 的 0xA6A6A6A6A6A6A6A6
```

> 注意：`libsimpleconfiglib.so` 的 `.text` 段被**指令级混淆**（静态反汇编是垃圾指令，运行时才解密），所以以上算法只能靠 **frida 运行时 hook** 验证，不能静态反汇编。

---

## 4. 设备分类 × 协议对照表（2026-11-11 按 `onClick` 字节码修正）

> ⚠️ **修正记录**：本表旧版把「智能插座 10A / 16A」合并写成「博联 ✅✅✅」，依据是
> `strings.xml` 里 `config_broadlink*` 文案前缀——那是**文案复用，不是分流依据**，证据等级写高了。
> 反编译 `RquipmentAppendJDActivity.onClick` 字节码（`jd_activity_methods.txt` 第 701-729 行）后按**实际调用**重写如下。

| 分类（App 内名称） | 点「配置」实际调用 | 协议（按 2026-11-12 字节码更正） | 证据 |
|---|---|---|---|
| 智能插座10A | `bolian_peizhi()` → `easyConfig()` | **博联 EasyConfig（15000）** | ✅✅✅ 字节码 |
| **智能插座16A** | **`zhixian()` → `zhiXinConfig()`** | **精易 EasySdk**（分类名叫「智芯」，非博联） | ✅✅✅ 本轮内部类反编译 |
| 智能红外插座10A | `jingyi_peizhi()` → `jingYiBound()` | **乐鑫 EspTouch**（分类名叫「精易」，交叉） | ✅✅✅ 本轮内部类反编译 |
| 智能红外插座16A | 精易系 `addJYDevice` | 精易 EasySdk（⚠️ 仅类名，底层未单独反编译） | ⚠️ 类名 |
| 智能红外插座（`wanqian` 图标） | `wanqian_peizhi()` → `ABSimpleConfig.startConfig()` | **瑞昱 SimpleConfig（18864）** | ✅✅ 字节码 |
| 红外设备 | `HWBldevicePair()` / `BLInfrared()` | 博联红外 | ⚠️ 类名 |
| 插座 / 插排 / 墙壁插座开关 / 空调 / 热水器 / 窗帘 | 主配网页 `broadlink` 分支 | 博联 EasyConfig | ⚠️ 文案（未逐类反编译） |

> ⚠️ **分类名与实际 SDK 是交叉的**（2026-11-12 内部类反编译）：「智芯」分支底层是**精易 EasySdk**，
> 「精易」分支底层是**乐鑫 EspTouch**。判断协议只能看 `eletype → *_peizhi()` → 底层 Runnable，
> 不能看分类中文名。详见 `必读_配网章程_全分支协议与逐项试单.md` 第 1 节。

> **规则**：判断协议只能看 `onClick` 的 `eletype → *_peizhi()` 分流，不能看 `strings.xml` 文案 key 前缀。
> 详细分流表见 `必读_ROOT抓到配网页的插座型号分类与配网流程.md` 第 3 节。

> ⚠️ **SG-S16W1 属于上表哪一行，静态无法确定**（App 内无型号字符串）。
> 因此本文第 2 节「SG-S16W1 走博联」结论带未验证前提，见 `配网协议_权威结论.md` 第 0.1 节。

---

## 5. 历史误判记录（避免重犯）

1. **「纯博联」→「纯 RTL8710」→「瑞昱配网」** 反复横跳：根因是 App 集成多协议，每次抓不同库就误判。
2. **端口 15000 → 18864**：15000 是 `broadlink` 分支（博联 EasyConfig），18864 是 `wanqian` 分支（瑞昱 SimpleConfig）。
   旧版写「15000 是 SG-S16W1 正确 / 18864 是另一类设备」属于带未验证前提的推断，**已撤回**：
   两者都只是分支，SG-S16W1 走哪条静态无法确定，5 条全部未排除。
3. **HMAC key/msg 顺序**：一开始读反（key=md5），实测纠正为 key=buffer, msg=md5。
4. **型号 S16W1 → S16WA**：正确是 **SG-S16W1**（北京国电通，瑞昱 RTL8710AF，16A/4000W）。
5. **按 `strings.xml` 文案前缀推断分类协议**：旧版把「智能插座 10A/16A」都归博联，并写
   「所有蓝灯快闪类统一归博联」。字节码证明 **16A 走 `zhixian()`（智芯）**，
   `wanqian` 类走瑞昱 SimpleConfig。文案 key 只是 UI 复用，**不能当分流依据**（见第 4 节修正记录）。
   **2026-11-12 补充**：本轮内部类反编译确认「智芯」分支底层 = 精易 EasySdk，
   「精易」分支底层 = 乐鑫 EspTouch（分类名交叉，见章程第 1 节）。
6. **把「hook `easyConfig` 抓到 15000」当成「用户点配置就走博联」**：RPC 调用绕过了
   `onClick` 的 `eletype` 分流，只证明该方法本身是博联（见 `配网协议_权威结论.md` 第 0.1 节）。
7. **按「说明书长按 Reset / 用户按圆形开关」排除 `zhixian`**（2026-11-12 撤销）：
   说明书是 UI 文案不是协议判据，圆形按钮可能兼作 Reset，现实中这条一次没试过。
   → **5 条分支全部未排除**，`zhixian` 回到试单矩阵编号 ②；详见 `必读_配网章程_全分支协议与逐项试单.md` 第 6 节。

---

## 6. 关键环境事实

- 型号 **SG-S16W1**，芯片瑞昱 RTL8710AF，WiFi 2.4G b/g/n，16A/4000W。
- 配网控制都走局域网，**不依赖云服务器**（`zdsh.sgcall.cn` 已死，只影响登录/云绑定）。
- 360 壳对 `.so` 做签名校验，重打包重签名必崩；但配网/控制协议本身与 App 无关，可直接用脚本实现。
- 电脑存在多网卡（WiFi <HOST_IP> + 有线 192.168.1.15）时，SmartConfig 广播包可能从有线网卡发出，进不了 WiFi 空口 → **配网前先拔网线**。

---

## 7. 相关权威文档索引

| 文档 | 内容 |
|---|---|
| **`必读_配网章程_全分支协议与逐项试单.md`** | **当前执行入口**：5 条分支底层方法 + 逐项试单矩阵 + 脚本清单 |
| `配网协议_权威结论.md` | 博联配网协议 + easyConfig 字节码铁证 + 适用范围 |
| `必读_配网页快速调入与四协议分流实测.md` | 页面元素 / 运行时实测 / 快速调入 SOP / 已踩坑清单 |
| `必读_ROOT抓到配网页的插座型号分类与配网流程.md` | 截图 / 图标 / 中文分类 / 说明书图对应关系 |
| `inner_branch_dump.txt` / `main_activity_dump.txt` / `easysdk_dump.txt` / `absimpleconfig_dump.txt` | 2026-11-12 内部类反编译原始产物 |
| `broadlink_control/配网逐项试单.py` + `试单记录.csv` | 逐项试单调度器与结果记录 |
| `report.md` | 360 壳 + 服务器端点 + 崩溃分析（纯静态阶段） |
| `插座接入方案_v3.md` | 两层技术栈 + python-broadlink 直控方案 |
| `免登录方案_最终定性结论.md` | 登录态 / 签名校验墙结论 |

> 本文件是「协议列表」的唯一汇总源，其余文档负责各自专题的细节；
> **当前该干什么以 `必读_配网章程_全分支协议与逐项试单.md` 为准**。
