# 必读 · T6 本地控制通道逆向 + configinfonew 门禁判定

> 目标：让物理插座（SG-S16W1 / RTL8710AF）动起来。本文件记录 T6 路线 2 的逆向结果。
> 上一档：`必读_本地服务器方案与T6计划.md`（Tier1 已交付、T6 黑盒第一轮 8 候选体全失败）。
> 配网权威：`配网协议_权威结论.md`（注意：无 `必读_` 前缀，原名写错）。
> 控制阶段权威：⚠️ **`必读_配网成功后_本地控制协议与权限清单.md`（2026-11-12 03:2x）已推翻本文件多处设想**，本文件仅作历史记录，下次动手前以控制文档为准。
> 360/脱壳：`必读_360加固问题与对策.md`。

> 🟢 **configinfonew 敲门策略**：`必读_假服务器系统化试配置策略.md`（方案 B sign 验证已算=含 secret；方案 A 20 候选穷举矩阵 + 安全骨架脚本 `假服务器_configinfonew系统穷举.py`）。

> 🔴 **2026-11-12 更正（重要）**：本文件 §4「路径 B：AP 配网模式」是**无证据的推断，已证伪/未验证**：
> ① `ABApConfig` 类仅存在于 SDK 包清单，**从未反编译其字节码**（全项目无 `abapconfig_dump.txt`）；
> ② 控制文档 §1.1 实证本设备实际配网 = **瑞昱 SimpleConfig 广播（端口 18864，③wanqian 命中）**，**不是 AP 模式**；
> ③ 控制文档 §1.2 实证本机唯一本地通道 = **ABox 9527 setRoute**（T2 已抓帧、设备静默），未提 AP 模式。
> → 「长按重置进入 AP 模式、自己开本地服务」不成立。正确下一步是控制文档的 **T3**（用已抓的 setRoute 帧把设备 serverIp/port 指到本机 `<HOST_IP>:7193`，观察设备上报），**不是 AP 模式**。本文件 §4 路径 B 作废。

---

## 0. 一句话结论（重要，修正此前设想）

**本机对设备 `<PLUG_IP_1>` 的 TCP 9527/7788/80/443/10000 全部 closed/filtered（仅 ping 通）。**
→ 设备此刻是纯客户端（每 6s 去连云 7788 做 configinfonew），**9527 本地控制端口要等 configinfonew 成功后才打开**。
→ **`libABIoTSDK.so` 里的 9527/组播/AES 是「配置成功之后」的本地直控协议，不是绕过 configinfonew 的捷径。configinfonew 响应格式仍是真正门禁。**

---

## 1. 路线 2 实际挖到了什么（libABIoTSDK.so 静态逆向）

文件：`apk_reverse/libs/libABIoTSDK.so`（29KB，ARM，machine=0x28）。
**它不含** `configinfonew`/`smartplug`/`sgcall`/`9527-as-URL` 任何字符串 → 证明 configinfonew 的**响应解析在设备固件（RTL8710AF），不在 App 的 .so 里**。

但挖到了**本地控制通道**的钥匙（这些是「门后面」要用的）：

| 来源 | 内容 |
|---|---|
| `.rodata` 字符串 | **`9527`**（设备本地监听端口）、**`239.5.2.7`**（局域网组播发现地址）、`XOBA`/`AmazingBOXMEMBER`（疑似协议魔数/标识） |
| 导出函数（JNI） | `Java_..._ABSocketPacket_packCommand` / `unpackCommand`（**打包/解包指令**）、`Java_..._ABSocketRequest_sendSocketCommand` / `closeSocket`、`createTcpClientSocket`/`create_inet_stream_socket`(TCP)/`create_inet_dgram_socket`+`create_multicast_socket`(UDP/组播)、`getMD5`、`AES128_ECB_encrypt` |
| 加密 | **AES128_ECB**（符号 `ASE128_KEY`），MD5 用于设备指纹（`getDeviceId`/`getSignatures`/`ro.serialno`） |

→ App 控设备的本地通路 = **组播 `239.5.2.7` 发现设备 → TCP/UDP 到设备 `:9527` → `ABSocketPacket.packCommand` 组包（AES128_ECB）→ `sendSocketCommand` 发出**。

---

## 2. Java 封装层（脱壳 dex `dump_full/hook_7506264.dex`，用 `dump_inner_classes.py` 提取）

类清单（`cn.com.abox.iotsdk`）：
`ABIotSdk`（主 SDK）、`request/ABSocketRequest`（发指令）、`request/ABSocketPacket`（包）、`request/ABConstants`(+`$Type`)、`request/ABApConfig`（**AP 配网模式**）、`request/simpleconfig/ABSimpleConfig`（瑞昱 SimpleConfig）、`common/ConvertUtil`。

### 2.1 `ABSocketPacket` 字段（来自 `ABSocketRequest.<init>` 709–740 行）
| 字段 | 类型 | 含义 |
|---|---|---|
| `cmd0` / `cmd1` | B | **命令字（两字节）** |
| `mac` | [B | 设备 MAC |
| `deviceType` | I | 设备类型 |
| `destIp` | String | 目标 IP（设备 IP） |
| `destPort` | I | 目标端口（=**9527**） |
| `productorId` | I | 厂商 ID |

### 2.2 `sendSocketCommand` 签名（native）
```
ABSocketRequest.sendSocketCommand([B payload, int, int, byte, byte, [B key, int,
                                   String, String, int, boolean, int) -> ABSocketPacket
```
入参含 **`payload [B`（指令明文）** 与 **`key [B`（AES 密钥）**；加密在 native 内完成。

### 2.3 `ABSocketPacket.parsePacket([B)`（990 行，设备**响应**解析）
- `deviceType = resp[9] + 0x2200`（8704）
- 读 `mac`（6 字节）
- 字节 40/41… 处 4 字符状态字段（待完整解析）
→ 这是设备回包的解析逻辑，给了我们**响应结构**的线索（门后面验证开关是否生效时要用）。

### 2.4 `ABConstants$Type` 是**空枚举**（仅 `<init>`）→ 命令字不在枚举里，而在 `cmd0/cmd1` 字节（具体值待动态提取，见 §4）。

---

## 3. 当前网络实测（2026-11-12 07:2x）
- 设备 ping 通（在线）。
- TCP `9527/7788/80/443/10000` 全 closed/filtered（Test-NetConnection 确定性结果）。
- 本机 `<HOST_IP>` 未占用 9527。
- **判定：设备处于「未配置」态，9527 未开。必须先过 configinfonew。**

---

## 4. 下一步：两条可选子路径（均需用户拍板再深挖）

### 路径 A：拿到设备固件，逆向 configinfonew 解析器（最正统）— ❌ 2026-11-12 实测已失效
- 设备固件 RTL8710AF，OTA 通道疑似 `118.178.88.245`（早期记录）。
- **实测证伪**：① 所有 `sgcall.cn` 域名 `Resolve-DnsName` 全部失败（"DNS 名称不存在"）→ 公司域名已注销；② `118.178.88.245:80` 仅返回 tengine 默认欢迎页（无固件）、`:8080` 返回 404 → 该 IP 已不分发 SGCall 固件（IP 回收/服务器清空）。
- → **无法再从 OTA 取得固件**，本路径作废（除非走硬件串口/JTAG dump 固件，未做、工作量极大）。
- 替代：仅剩路径 B（见下）。

### 路径 B：AP 配网模式本地直控 —— 🔴 **作废（2026-11-12 更正，无证据且已有反证）**
- 原设想：`ABApConfig` 类表明 App 支持「设备 AP 模式」：设备长按重置进入 AP 模式，**自己开一个本地服务**让 App 直连配网+控制。
- **作废理由**（见顶部红字）：① 该类从未反编译；② 本设备实测配网=瑞昱 SimpleConfig 广播(18864)，非 AP；③ 仅本地通道=9527 setRoute(已抓帧/设备静默)。
- **替代**：按控制文档走 T3（setRoute 指向本机假服务器），见顶部更正说明。

### 路径 C（已证伪，排除）
- 「本地 9527 绕过云」：端口扫描证明 9527 在 configinfonew 成功前不开 → 不可行（本文件 §0）。

---

## 5. 复用脚本速查（详见 `必读_脚本目录与热点记录.md`）
- `analyze_strings.py`（扫 `libs/` 找域名/密钥）、`elf_inspect.py <so>`（看导出/段）→ 已用于 §1。
- `dump_inner_classes.py --dump <类名> -o out.txt`（androguard，用 `c:/python314/python.exe`）→ 已用于 §2。
- `设备7788配置响应探测.py`（黑盒喂 configinfonew 响应，只读）→ T6 黑盒第一轮已跑（8 候选全失败）。
- `临时网关观察.py`（DNS 抢答+单播 ARP 只骗插座）→ 已验证 C 方案。

## 6. 诚实边界
- 本文件**未**解出 configinfonew 精确响应（它在设备固件，不在 App .so）。
- 本文件**未**实际下发任何开关指令；端口扫描与只读探测均不触碰 220V。
- `cmd0/cmd1` 的具体开关值、AES 密钥字节，待 §4 任一路经落地后由运行时抓取。
