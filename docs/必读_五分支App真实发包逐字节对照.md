# 必读 · 五分支 App 真实发包逐字节对照（补上「缺少的那一步」）

> 更新日期：2026-11-12
> 背景：用户指出「你写的代码毫无用处，没有一个能连上的，是不是缺少了什么步骤」。
> **承认并补做**：此前只有 `easyConfig()`（博联）用 frida RPC + pcap 验证过真实发包，
> 其余 4 条分支的 Python 脚本全是静态反编译推断，**从未让 App 自己的 native 库发一遍包再对照**。
> 本轮把 5 条分支逐条冷启动、frida RPC 触发底层方法、`tcpdump -i any` 抓包、pull pcap、逐字节解析。
>
> 与其它文档的关系：
> - **不推翻** `配网协议_权威结论.md` 的博联协议参数，只补充「目标 IP」这一处差异。
> - **修正** `必读_配网章程_全分支协议与逐项试单.md` 里「④⑤ PC 脚本未实现 / ③ 瑞昱算法已实测」的状态描述。
> - 试单执行入口仍是 `必读_配网章程_全分支协议与逐项试单.md`，本文件是**证据层**。
>
> ⚠️ 本文不宣称「找到配网失败根因」。只陈述 pcap 里观测到的事实、脚本与事实的差异、以及据此做的修正。

---

## 0. 一句话结论

**5 条分支的真实发包全部抓到了；逐字节对照后，只有「智芯」分支的核心算法完全对得上，
博联有一处目标 IP 差异，瑞昱的发包结构与脚本完全不同，乐鑫两条首次拿到真实参数。
脚本已按 pcap 修正，但现实插座走哪条分支仍需干净环境重跑试单判定。**

**2026-11-12 收尾补做**：此前 5 份 pcap 全是测试 WiFi，本轮用真实 WiFi 凭据重抓了瑞昱 pcap，
确认凭据确实进包、一轮包数随凭据长度变化（49 → 65），并修掉 `--replay` 硬切 49 包
与调度器 ③ 未带 `--replay` 两个确定 bug。**仍未验证的前提**：蓝灯快闪是否为 SoftAP 模式。

---

## 1. 抓包方法（可复现）

### 1.1 工具

| 文件 | 作用 |
|---|---|
| `apk_reverse/抓分支真实发包.py` | 逐分支冷启动 App → frida RPC 触发底层方法 → tcpdump 抓包 → pull pcap |
| `apk_reverse/对照真实发包.py` | 独立 pcap 解析器（只用标准库），支持 `LINUX_SLL` / `EN10MB` / `SLL2` / `RAW`，输出目的 IP、端口、载荷长度、载荷 hex、IP 出现顺序 |

### 1.2 命令

```bash
cd apk_reverse
python 抓分支真实发包.py <分支> <TEST_WIFI_SSID> <TEST_WIFI_PASSWORD> 15   # 证据复现用固定测试凭据
#   配自己的 WiFi（③ --replay 必须用真实凭据重抓）：
#   python 抓分支真实发包.py wanqian "<WIFI_SSID>" "<WIFI_PASSWORD>" 12
#   分支：easyConfig | zhiXinConfig | jingYiBound | wanqian | startBound
#   输出：branch_<分支>.pcap

python 对照真实发包.py branch_zhiXinConfig.pcap --ip-seq
python 对照真实发包.py branch_zhiXinConfig.pcap --verify-zhixin <TEST_WIFI_SSID> <TEST_WIFI_PASSWORD>
python 对照真实发包.py <pcap> --port 18864 --all
```

### 1.3 本轮修掉的抓包脚本坑（否则 pcap 全是空的）

1. **pcap 链路层**：雷电 `tcpdump -i any` 生成 `LINUX_SLL`（linktype 113，头 16 字节），
   原内嵌解析器只认 Ethernet → 首轮误报「UDP 包总数: 0」。已改为调用独立解析器。
2. **脱壳环境控件全 null**：`initUI` 抛 `ClassCastException`，`editText_wifiId` /
   `editText_wifiPWDId` 为 null，`wanqian_peizhi()` / `jingYiBound()` / `startBound()`
   读 `getText()` 直接 NPE。→ RPC 里反射补两个 `EditText` 实例。
3. **frida `setText()` 多重载解析失败**：传 JS 字符串、`.overload('java.lang.CharSequence')`
   都报 `argument types do not match`。→ 最终用两参数重载
   `setText(java.lang.String, TextView$BufferType.NORMAL)` 成功（输出 `setEdit: ssid=true pwd=true`）。
4. **frida RPC 线程无 Looper**：`wanqian_peizhi()` 内部创建 Handler/Dialog 抛
   `Can't create handler inside thread that has not called Looper.prepare()`。
   → 用 `Java.scheduleOnMainThread` 把需要 UI 的分支调度到主线程。
5. `adb forward tcp:27042` 每次补，避免 frida-server 端口被清空。

---

## 2. 五分支真实发包参数总表

| 分支 | pcap | 源端口 → 目的端口 | 目的 IP | 载荷长度 | 载荷内容 | 轮次 |
|---|---|---|---|---|---|---|
| ① `easyConfig` 博联 | `branch_easyConfig.pcap` 9.3 MB / `cap_real.pcap` 8.9 MB | 随机 → **15000** | **网关 `172.16.1.2`**（24921 包）；开头 4 个 `224.0.0.251`；另有 874 个 `*.224` | 同步 **5/25**；数据 **51~578** | 基本全 0 | **351 轮** |
| ② `zhiXinConfig` 智芯/精易 EasySdk | `branch_zhiXinConfig.pcap` 397 KB | **25001**（数据）/ **25000**（魔数） → **12345** / **55555** | `228.4.5.6`；`228.<i>.<b1>.<b2>`；`255.255.255.255` | **20 / 2 / 150 / 30 / 16** | 全 0；魔数 `@LT_EASY_DEVICE@` | 106 轮 |
| ③ `wanqian` 瑞昱 SimpleConfig | `branch_wanqian.pcap` 79 KB | **8863 → 18864** | **`239.<i>.<b1>.<b2>`，i=0..48** | **严格 = i（0..48）** | 全 0 | 20 轮 |
| ④ `jingYiBound` 乐鑫 EspTouch | `branch_jingYiBound.pcap` 304 KB | 随机 → **7001** / **60001** | `234.k.k.k`（k=1..100）、`239.1.2.110` | **515/514/513/512**；数据 40~272 | 全部 `0x31` 填充 | — |
| ⑤ `startBound` 乐鑫独立入口 | `branch_startBound.pcap` 453 KB | 随机 → **7001** / **60001** | 同 ④ | 同 ④ | 同 ④ | — |

> ④⑤ 发包模式一致（同一套 EspTouch）：先 `234.1.1.1`~`234.100.100.100:7001`
> 每个地址发 515/514/513/512 四包，再往 `239.1.2.110:60001` 发长度编码数据包。
> 两者只是入口不同，包数差异来自抓包时长/轮次。

---

## 3. 逐条对照结果与修正

### ① 博联 `easyConfig` — 编码对，目标 IP 不一致

**pcap 实测（两份独立抓取一致）**：

```
每轮 71 包 = 4 同步(5,25,5,25) + 67 个【乱序】长度编码包
同步包位置：0, 71, 142, 213, 284 ...
长度范围 51~578，符合 L = 50 + 8*i + v (i=0..66, v=0..7)
24921 个包全部发往【网关 172.16.1.2】；仅开头 4 个同步包发 224.0.0.251
```

**对照结论**：

- ✅ 脚本 `build_body()` / `build_lengths()`（`L=50+8i+v`）、`random.shuffle` 乱序、
  5/25 同步、15000 端口 **全部与真实发包一致**。
- ❌ **v2 脚本对 3 个目标（定向广播 / 网关 / 224.0.0.251）各重发一整套**，
  同一长度序列重复 3 次，与 App 只发网关不符。
- ⚠️ **`.224` 信道**：两份 pcap 都有（本轮 874 / `cap_real.pcap` 966），
  目的形如 `95.6.9.224`、`73.136.0.224`，**集中在长度编码包开始之前**。
  但 `cap_real.pcap` 当初仅靠网关长度信道就完整还原了 `<TEST_WIFI_SSID> / <TEST_WIFI_PASSWORD>`，
  说明长度编码信道自洽。**它是否为必需同步前导尚无定论**，不据此宣称是配网失败根因。

**已改** `broadlink_control/博联easyconfig配网_实测修正版.py`（v3）：
默认 `STRICT_APP=True` → 只发网关单目标；第 4 参数传 `multi` 可切回旧三目标冗余。

### ② 智芯 `zhixian()` → `zhiXinConfig()` — ✅ 核心算法逐字节一致

**验证命令与结果**：

```bash
cd apk_reverse
python 对照真实发包.py branch_zhiXinConfig.pcap --verify-zhixin <TEST_WIFI_SSID> <TEST_WIFI_PASSWORD>
```

```
data=b'<TEST_WIFI_PASSWORD>\x00<TEST_WIFI_SSID>' (22 字节)   psk_len=32
e_psk=e3904e7e10262f1059b44e8743c5fc7fa805b80bc43953a69725a87a12df3fa3
期望 16 个数据 IP，真实 16 个 —— 16/16 全部 OK
  228.1.227.144  228.2.78.126  ...  228.16.63.163
结论: ✅ 核心算法逐字节一致（AES 密钥/ECB/data/psk_len/IP 编码全对）
```

这是**唯一一条核心算法经 App 真实发包逐字节验证通过**的分支。
（AES 密钥 `342a072c1c393c56202c092f1b603631`、AES/ECB/NoPadding、
`data = pwd + 0x00 + ssid`、psk_len 分档、`228.<i>.<b1>.<b2>` 编码全部正确。）

**同一份 pcap 暴露的 3 个发包细节错误（旧脚本错，已修）**：

| # | 旧脚本 | App 真实 | 修正 |
|---|---|---|---|
| 1 | 结束 30 字节包发到 `228.4.5.6` | 发到**最后一个数据包的 IP** `228.16.63.163` | `send_round()` 记录 `last_ip` 并复用 |
| 2 | 魔数用 25001 端口发 | 从 **25000** 端口发（`172.16.1.15:25000 → 255.255.255.255:55555`） | 独立 `boad` socket bind 25000，兼收设备回包 |
| 3 | 魔数每轮发一次 | **约 1 秒一次独立节奏**（24 次/25 s，间隔 0.933~1.199 s，平均 1.039 s） | `MAGIC_INTERVAL=1.0`，不跟轮次绑定 |

其余已确认一致：先导 20/2 重复 2 轮、150 字节数据包、10 ms 间隔、载荷全 0、源端口 25001、目的端口 12345。

### ③ 瑞昱 `wanqian` — 旧脚本结构与真实发包完全不同

**pcap 精确序列（已验证）**：

```
源端口集合 {8863}，目的端口集合 {18864}
【测试凭据 `<TEST_WIFI_SSID>/<TEST_WIFI_PASSWORD>`】每轮 49 包，i=0..48
（真实凭据版为 65 包，见下方「③ 补充」；N 不是固定值）：
  239.0.161.0       len=0
  239.1.160.0       len=1
  239.2.157.2       len=2
  ...
  239.48.75.38      len=48
长度严格 = i：True    IP 第 2 段严格 = i：True    载荷全 0
第 2 轮首包 t=0.9047  → 一轮约 0.9 s，18 s 抓到 20 轮
```

**旧脚本**：9 个同步包 + 按密文长度发 N 个包，**固定 1 字节载荷**，
`239.<mac[3]>.<checksum>.<data>` 且 sync/data 分段 —— 与真实发包不符。

**已改** `broadlink_control/瑞昱simpleconfig配网.py`：
- 按 pcap 重写为「N 包/轮、源 8863、目的 18864、载荷长度 = i、IP `239.<i>.<b1>.<b2>`」；
  **N 随凭据长度变化**（49 / 65），`replay_rounds()` 按 IP 第 2 段自动检测轮长。
- 新增 `--replay <pcap>`：直接从 pcap 提取真实序列重放（自检：测试凭据 942 包 → 49 包/轮、
  真实凭据 656 包 → 65 包/轮，长度 / IP / 端口规律全对）。

**⚠️ 诚实边界**：49 个包里的 `b1/b2` 是 native 加密后的数据，
**无法从 pcap 反解出「SSID/密码 → b1/b2」的算法**；脚本内保留的 AES-KW / TLV 只是源码推断，
从未与 App 真实密文对照过。所以推荐路径是：

```bash
# 1) 用 App 自己发一遍「你的 WiFi」的包
cd apk_reverse
python 抓分支真实发包.py wanqian "<WIFI_SSID>" "<WIFI_PASSWORD>" 10
# 2) 精确重放（不靠猜测）
python ../broadlink_control/瑞昱simpleconfig配网.py "<WIFI_SSID>" "<WIFI_PASSWORD>" --replay branch_wanqian.pcap
```

#### ③ 补充（2026-11-12 收尾）：用真实 WiFi 凭据重抓，确认凭据确实进包

此前 5 份 pcap **全部用 `<TEST_WIFI_SSID> / <TEST_WIFI_PASSWORD>` 抓**。`--replay` 若直接重放，
等于让插座去连一个不存在的测试 WiFi。本轮按上面「推荐路径」补做了一直没执行的第 1 步：

```bash
cd apk_reverse
cp branch_wanqian.pcap branch_wanqian_TEST.pcap     # 保留测试凭据对照
python 抓分支真实发包.py wanqian "<WIFI_SSID>" "<WIFI_PASSWORD>" 12
```

**逐位对比两份 pcap 的一轮目的 IP 序列**：

| pcap | 凭据 | 一轮包数 | 前 3 个 IP | 首个不同 | 末包 |
|---|---|---|---|---|---|
| `branch_wanqian_TEST.pcap` | `<TEST_WIFI_SSID> / <TEST_WIFI_PASSWORD>` | **49**（i=0..48） | `239.0.161.0 / .1.160.0 / .2.157.2` | — | `239.48.75.38` |
| `branch_wanqian.pcap`（新） | `<WIFI_SSID> / <WIFI_PASSWORD>` | **65**（i=0..64） | 同上（完全相同） | **第 4 个**：TEST `239.3.109.49` / REAL `239.3.93.65` | `239.64.133.220` |

两条观测结论（不引申）：

1. **凭据确实进了 App 的 native 加密**：只有前 3 包是固定前导，第 4 包起全部随 SSID/密码变化，
   注入 `EditText` 生效，`--replay` 这条路成立。
2. **一轮包数 N 不是固定 49，随凭据长度变化**（49 → 65）。这暴露了脚本里一个确定 bug：
   `replay_rounds(seq, n=49)` 硬切 49 包，重放真实凭据 pcap 会丢掉后 16 个密文包，插座必然解不开。

**已修 `瑞昱simpleconfig配网.py`**：`replay_rounds()` 改为按目的 IP 第 2 段（= i，从 0 严格递增）
自动检测轮长。验证：TEST pcap → 49 包、REAL pcap → 65 包，两份都满足
「载荷长度=i / IP 第 2 段=i / 端口全 18864」，`py_compile` 通过。

**同时修 `配网逐项试单.py`**：此前编号 ③ 只传 SSID / 密码 / 可选 WLAN_IP，
**不带 `--replay`**，跑的是「结构推断」模式（AES-KW / TLV 密文从未与真实对照过）——
这是用户试 ③ 失败的一个实在原因。现改为自动附加 `--replay <真实凭据 pcap>`；
启动时 SSID/密码与 pcap 抓取时不同会明确告警并要求重抓。

> ⚠️ `branch_wanqian.pcap` **现在已是真实凭据版**（重放它 = 配 `<WIFI_SSID>`）。
> 换 WiFi 必须重新执行上面抓包命令，别只改命令行参数就以为换了凭据 —— 重放与参数无关。

### ④ ⑤ 乐鑫 EspTouch — 首次拿到真实发包参数

```
阶段 1（引导）：234.1.1.1 ~ 234.100.100.100 : 7001
                每个地址 4 包，长度 515 / 514 / 513 / 512
阶段 2（数据）：239.1.2.110 : 60001
                长度 40~272（如 160/152/83/106/161/150/...），重复 20~160 次
载荷：全部 0x31（ASCII '1'）填充，不是全 0
```

- `jingYiBound` 与 `startBound` 模式一致 → 证实章程里「④⑤ 底层同为 EspTouch，只是入口不同」。
- **PC 脚本仍未实现**（标准 EspTouch 由 App 的 `EsptouchTask` 执行）。
  参数已全部落盘，后续可按 EspTouch 标准长度编码算法补一个实现，
  或直接按 `234.*:7001` + `239.1.2.110:60001` 的长度序列做 pcap 重放。
- 云绑定服务器 `180.150.187.99` / `zdsh.sgcall.cn` 已死，但配网本身走局域网，不依赖服务器。

---

## 4. 修正汇总（改了什么，被什么顶着改）

| 文件 | 修正 | 证据 |
|---|---|---|
| `博联easyconfig配网_实测修正版.py` | v3：默认只发网关单目标（`multi` 可切回旧三目标） | `branch_easyConfig.pcap` 24921 包全部发网关 |
| `智芯EasySdk配网.py` | 结束包目标 = 最后一个数据 IP；魔数改从 25000 发；魔数节奏改为 ~1 s | `branch_zhiXinConfig.pcap` |
| `瑞昱simpleconfig配网.py` | 按 pcap 重写发包结构（N 随凭据变化）；新增 `--replay` 精确重放、轮长自动检测 | `branch_wanqian.pcap` |
| `抓分支真实发包.py` | SLL 解析、控件注入、setText 两参数重载、主线程 Looper 调度 | 本轮 5 次抓包调试输出 |
| `对照真实发包.py`（新建） | 独立 pcap 解析器 + `--verify-zhixin` 逐字节验证 | — |
| `瑞昱simpleconfig配网.py`（再修） | `replay_rounds()` 按 IP 第 2 段自动检测轮长，不再硬切 49 | 两份凭据 pcap 逐位对比：49 / 65 包 |
| `配网逐项试单.py`（再修） | ③ 默认附加 `--replay` 真实凭据 pcap；凭据不符时告警并要求重抓 | 旧版 ③ 走未验证的推断密文 |

**同时撤销的旧表述**（不是新结论，是被证据顶着改）：
- 「③ 瑞昱算法 frida 实测」→ 应表述为「密钥派生算法 frida 实测过，但**发包结构与密文编码未验证**」。
- 「④⑤ 参数已全部还原」→ 补充「PC 侧发包脚本仍未实现」。

---

## 5. 仍然没解决 / 诚实标注

| 项 | 状态 |
|---|---|
| 铭牌 `SG-S16W1` → 哪个 `eletype` / App 分类 | ❌ App 内无型号字符串，静态不可达，**只能靠试单反推** |
| 博联 `.224` 信道是否为必需同步前导 | ❓ 两份 pcap 都有，集中在长度编码前；长度信道本身自洽，未定论 |
| 瑞昱 `b1/b2` 与 SSID/密码的加密算法 | ❌ 已加密，pcap 反解不出；用 `--replay` 绕过 |
| `--replay` 的 pcap 是否含真实 WiFi 凭据 | ✅ 本轮已补：`branch_wanqian.pcap` 改为真实凭据版（65 包/轮）；**换 WiFi 必须重抓** |
| 蓝灯快闪 = SmartConfig 嗅探模式，还是插座自开 SoftAP 热点 | ❓ **从未验证**。若是 SoftAP，5 条 SmartConfig 分支原理上全部不适用，需先扫 SSID 基线对比 |
| 乐鑫 EspTouch PC 发包脚本 | ❌ 未实现，参数已落盘 |
| `jingYiBound` / `startBound` 抓包是否覆盖完整数据阶段 | ⚠️ 15 s 抓包，观察到引导+数据循环；更长流程（120 s）未抓 |
| 现实插座到底走哪条分支 | ❌ **仍需干净环境重跑逐项试单** |
| 云绑定 | `zdsh.sgcall.cn` 已死，不影响局域网配网与控制 |

> 本轮修的是「让脚本按 App 真实发包去发」，**不保证配上网**。
> 若干净环境下仍全失败，问题不在脚本层，要回到物理层（多网卡 / AP 隔离 / WPA3 / 5GHz / 插座是否真进配网模式）。

---

## 6. 现在该做什么（按章程重跑试单）

前置（每条试之前都做）：

0. **先确认蓝灯快闪不是 SoftAP 模式**（本轮新增，此前从未验证）：插座未快闪时扫一次
   SSID 基线，长按到快闪后再扫一次。若多出 `SG-*` / `Realtek*` / `ESP_*` / `AI-THINKER*`
   之类新 SSID，说明插座开了自己的 AP 热点，下面 5 条 SmartConfig 分支**原理上全都不适用**，
   别再白试。命令：`netsh wlan show networks | Select-String 'SSID'`。
   本轮已存基线（插座未快闪）：只看到 `<WIFI_SSID>`，无其它 SSID。
1. 只留 WLAN：跑 `配网逐项试单.py` 的 `[6]`（或 `python 网卡环境.py config`）自动检测并禁用
   `vEthernet (Default Switch)` 与「以太网」；配完用 `[7]` 恢复正常上网。当前两张卡已是 Disabled。
2. **重新长按圆形开关到蓝灯持续快闪**（用户实测事实，快闪有时限会自己退出）。
3. 一次只跑一条，跑完认真选 `a` / `b` 记录，别再选 `c`「未完成」。

建议顺序（按证据硬度）：

| 顺序 | 分支 | 脚本 | 本轮状态 |
|---|---|---|---|
| 1 | ① 博联 | `博联easyconfig配网_实测修正版.py` | 编码 pcap 验证 + 目标已修 |
| 2 | ② 智芯 | `智芯EasySdk配网.py` | **核心算法逐字节验证通过**，3 处细节已修 |
| 3 | ③ 瑞昱 | `瑞昱simpleconfig配网.py --replay ../apk_reverse/branch_wanqian.pcap` | **pcap 已是真实凭据版**（65 包/轮），轮长自动检测已修；调度器 ③ 会自动附加 |
| 4 | ④⑤ 乐鑫 | 未实现 | 需真机 App 或后续补脚本 |

**成功即停**；全失败再查物理层。

---

## 7. 证据文件索引

| 文件 | 内容 |
|---|---|
| `branch_easyConfig.pcap` | 博联 App 真实发包（本轮重抓，9.3 MB，351 轮） |
| `cap_real.pcap` | 博联 App 真实发包（此前抓，8.9 MB，337 轮） |
| `branch_zhiXinConfig.pcap` | 智芯/精易 EasySdk App 真实发包（397 KB） |
| `branch_wanqian.pcap` | 瑞昱 SimpleConfig App 真实发包 —— **真实凭据版**（60 KB，65 包/轮，供 `--replay`） |
| `branch_wanqian_TEST.pcap` | 瑞昱测试凭据 `<TEST_WIFI_SSID>/<TEST_WIFI_PASSWORD>` 对照版（79 KB，49 包/轮） |
| `branch_jingYiBound.pcap` | 乐鑫 EspTouch `jingyi` 入口（304 KB） |
| `branch_startBound.pcap` | 乐鑫 EspTouch `startBound` 入口（453 KB） |
| `抓分支真实发包.py` | 逐分支 RPC 触发 + tcpdump 抓包 |
| `对照真实发包.py` | pcap 逐字节解析 + `--verify-zhixin` |
| `配网协议_权威结论.md` | 博联协议参数唯一真源（含第 0.1 节适用范围） |
| `必读_配网章程_全分支协议与逐项试单.md` | 试单执行入口、5 条分支表、首次试单复盘 |
| `必读_已ROOT动态分析与反编译协议列表.md` | 全协议总表 |
| `main_activity_dump.txt` / `inner_branch_dump.txt` / `easysdk_dump.txt` / `absimpleconfig_dump.txt` | 静态反编译证据 |

---

> **下次动手前先读**：本文件 + `必读_配网章程_全分支协议与逐项试单.md` + `配网协议_权威结论.md` 第 0.1 节。
> 别再从静态反汇编重新推一遍，别再把「hook `easyConfig` 抓到 15000」当成「点配置走博联」，
> 别因为说明书文案或按钮外形排除任何分支，也别把「脚本按 App 真实发包发」当成「一定能配上网」。
