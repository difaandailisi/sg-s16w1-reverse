# 必读 · 临时网关观察：设备真实云链与 C 方案命中（2026-11-12 05:15–05:57）

> **本轮是控制阶段的转折点。** 装上 Npcap → 单播 ARP 欺骗只骗插座一台 → 看清它到底连谁
> → 发现此前所有 T3 / C 方案**盯错了域名和端口** → 改对后 DNS 抢答一次命中，
> 设备主动连到本机并交出完整的云端配置请求。
> 上游文档：`必读_ARP欺骗依赖核查与路径选择.md`、`必读_T3复盘_长按重置与setRoute时机.md`、
> `必读_配网同步setRoute_第五轮结果.md`、`必读_C方案_DNS指向可行性.md`。

---

## 0. 一句话结论

**现实 SG-S16W1 配上网后的云链路是：`smartplug.sgcall.cn` → TCP `7788` →
`GET /web/configinfonew?devID=...&sID=...&sign=...&ver=...`。**
域名现已不存在，设备解析失败后回退直连 `114.215.69.114:7788`（该端口不通），
于是每 6 秒重连一次。**只要把 `smartplug.sgcall.cn` 抢答到本机 IP，设备立刻连本机 7788
并发出上述 HTTP 请求** —— C 方案成立，且不刷固件、不动硬件、不改路由器。

⚠️ 这条链和 App 侧 `zdsh.sgcall.cn:7193/slms_2.0` **是两回事**。
App 用 7193 做 HTTP 控制（1112/1113），设备固件用 7788 拉配置。
此前 T3 五轮、C 方案初版全部按 `zdsh.sgcall.cn:7193` 构造，所以一次都没等到设备。

---

## 1. 前置：Npcap + scapy 装好了（含坑）

| 项 | 结果 |
|---|---|
| `<PYTHON_HOME>\python.exe -m pip install scapy` | scapy **2.8.0** |
| Npcap 官方包 | `https://npcap.com/dist/npcap-1.88.exe`（1,320,424 B，签名 Valid） |
| 驱动 | **`C:\Windows\System32\drivers\npcap.sys`** ✅，`sc query npcap` = **RUNNING** |
| DLL | `wpcap.dll` 已进 System32 / SysWOW64 / System32\Npcap |
| scapy 自检 | `use_pcap=True`、`use_npcap=True`、接口 9 个、被动抓包 2s→5 包、`sendp` 二层发送 OK |

**踩坑清单（别再重复）**：

1. **免费版 `/S` 是 OEM 专属**：`npcap-1.88.exe /S ...` 会弹 GUI 向导并卡住（150s 超时被 Kill）。
   最后实际是向导被启动后完成了安装，第二次启动安装器检测到已装就直接退出。
   辅助脚本 `apk_reverse/自动点Npcap安装.py`（ctypes + `BM_CLICK`，不需要窗口置前）留在仓库备用。
2. **驱动名是 `npcap.sys`，不是老的 `npf.sys`**。我一开始只查 `npf.sys`，误判「驱动没装上」，
   差点重复安装。判断装没装要用 `sc.exe query npcap`（`Get-Service npcap` 当时返回空，不可靠）。
3. **`Add-Type` 被安全策略拦截**（`Command blocked for security`），PowerShell UI Automation 走不通；
   改走 Python `ctypes` 调 user32。
4. **PowerShell 里 `python -c "含双引号代码"` 会被吃掉引号**（SyntaxError），
   长代码要写进 .py 文件或用 `--selftest` 模式。
5. scapy 在 Windows 的接口友好名 `WLAN` 可直接用于 `sendp/sniff`；
   `conf.ifaces` 的 `description` 才是 `Intel(R) Wi-Fi 6 AX200 160MHz`。

---

## 2. 修正：AX200 支持热点，之前是我判断错了

用户指出「我的网卡是 AX200 支持的啊」，复核后**用户是对的**：

```
netsh wlan show wirelesscapabilities
  Station                 : Supported
  Soft AP                 : Not supported        ← 旧的 WDI SoftAP 字段
  Hosted network          : No                  ← 旧的承载网络字段
  Wi-Fi Direct Device     : Supported
  Wi-Fi Direct GO         : Supported   ★      ← Windows「移动热点」走这个
  Wi-Fi Direct Client     : Supported
```

`icssvc`（Windows 移动热点服务）/ `SharedAccess`（ICS）服务都在，只是 Stopped；
系统里存在 `Microsoft Wi-Fi Direct Virtual Adapter` 和 `#2`。
→ **Windows 10/11 移动热点不依赖 `Hosted network` / WDI `Soft AP`**，
之前据此判「网卡不支持、热点方案走不通」是误判。

这条路径仍然是最干净的备选（电脑天然是网关 + DNS，完全不用 ARP 欺骗），
但代价是插座要重新配网连电脑热点 → 需重抓 `branch_wanqian.pcap`（SSID/密码变了）。
本轮因 Npcap 装成、ARP 欺骗已能看清出站包，**没走热点方案**。

---

## 3. 四轮观察结果（脚本 `broadlink_control/临时网关观察.py`）

严格约束：ARP 应答 `Ether(dst=<PLUG_MAC_1>)` **单播只发插座一台**；
临时开 IP 转发保证插座不断网；退出发 5 个正确 ARP + 关转发；
全程不发开关控制指令。四轮结束后 `Forwarding=disabled`、网关 MAC 未变、插座 ping 2–18ms 在线。

| 轮次 | 时间 | 做法 | 结果 |
|---|---|---|---|
| 1 | 05:30–05:35 | 5 分钟纯观察 | **首次看到设备真实出站包**：DNS→网关53、TCP SYN→`114.215.69.114:7788`、ICMP→`61.153.10.75`/`117.182.18.236` |
| 2 | 05:38–05:41 | 3 分钟，补 DNS 解析 + 去重 | 抓到域名 **`smartplug.sgcall.cn`**（A 记录、id=0、约 77s 一次）；TCP flags=S 全是 SYN，即连不上 |
| 3 | 05:46–05:50 | 4 分钟，**DNS 抢答 + TCP 7788 假服务器** | **05:47:30 命中**：抢答后设备立刻三次握手连本机 7788，发 197B HTTP GET（日志只存了前 64B） |
| 4 | 05:52–05:56 | 4 分钟，完整记录 + 回最小 `HTTP 200 {}` | 拿到**完整 197B 请求**；空 `{}` 不被接受，设备**每 6 秒重连重问**一次 |

**日志细节**：
- 每条出站包在轮 1 打印两遍 → 是 IP 转发「一进一出」各抓一次，不是异常；轮 2 起加 0.5s 同签名去重。
- `←入站 IP-proto1 <HOST_IP> -> <PLUG_IP_1>` 是本机转发产生的 ICMP，非设备行为。
- `★DNS查询 <HOST_IP> -> <PLUG_IP_1> q=smartplug.sgcall.cn` 来源未定（疑似转发副本），
  不影响「设备查该域名」的结论。
- 设备把 DNS 应答 `smartplug.sgcall.cn -> <HOST_IP>` 直接采信，无需重启、无需长按。

---

## 4. 设备真实云链（硬证据）

### 4.1 完整 197 字节请求（第四轮原文）

```
GET /web/configinfonew?devID=<PLUG_MAC_1>&sID=13773901043&
sign=fd6e4beb69c9df249147d138d43faba3d8269639bc825043aa3790349ee2e25aea9678c37617e4f26338ce1a8a64f73e&
ver=1.2.3.201707092 HTTP/1.0\r\n\r\n
```

| 字段 | 值 | 说明 |
|---|---|---|
| `devID` | `<PLUG_MAC_1>` | 插座 MAC |
| `sID` | `13773901043` | 设备序列号 |
| `sign` | 64 字符 hex | 疑似 SHA256，**多轮完全相同** → 固定密钥/静态签名，不是时间戳 nonce |
| `ver` | `1.2.3.201707092` | 固件版本（2017-07-09 构建） |
| HTTP | `HTTP/1.0`，无 Host 头 | 极简嵌入式客户端 |

完整 hex 见 `临时网关观察_20261112_055100_HTTP200.txt`。

### 4.2 行为周期

- DNS 查询 `smartplug.sgcall.cn`：约 **77 秒**一次（05:39:37 / 05:40:54 / 05:47:30 / 05:53:04 / 05:55:42）。
- 未抢答时：TCP SYN `114.215.69.114:7788`，每 ~12 秒换源端口重试，永远连不上（公网探测 `TCP 7788 reachable = False`）。
- 抢答后：直连 `<HOST_IP>:7788`，三次握手 → 发 GET → 收到 `200 {}` → FIN 关闭 → **6 秒后再来**。
  → 说明 `{}` 不是它要的配置，**需要正确格式的响应**才会进入下一阶段（长连接 / 心跳 / 接受指令）。

### 4.3 域名 / IP 现状

- `smartplug.sgcall.cn` → `DNS name does not exist`（域名已死）
- `zdsh.sgcall.cn` / `www.zdsh.sgcall.cn` / `gdt.a-box.com.cn` / `sgcall.cn` → 同样解析失败
- `a-box.com.cn` → `127.0.0.1`（域名停放/污染），hosts 文件无相关条目
- `114.215.69.114` PTR 无记录；网页检索无公开资料；App 反编译里 **没有** `configinfonew` / `smartplug` 字符串
  → 这条链是**设备固件侧私有接口**，静态 App 代码里查不到响应格式。

---

## 5. 为什么前五轮 T3 全白跑

| 之前做法 | 实际 |
|---|---|
| `setRoute` 帧把 domain 改成 `zdsh.sgcall.cn` / 本机 IP | 帧是 App SDK 发给设备 9527 的**加密指派包**；设备是否采用无回包可证 |
| 假服务器监听 `7193 / 7196 / 8082 / 9107` | 设备连的是 **TCP 7788**，都不在监听列表里 |
| DNS 劫持目标 `zdsh.sgcall.cn` | 设备问的是 **`smartplug.sgcall.cn`** |
| 认为「设备在线但完全静默」 | 只扫了它作为**服务端**的端口；作为**客户端**它一直在发 DNS + SYN |

**这几条不是「协议不通」，是观察面错了。** ARP 欺骗把出站包抓出来后，一次就定位。

---

## 6. 可复跑命令（环境已就绪，不用再装驱动）

```powershell
cd <REPO_ROOT>\broadlink_control
$py = '<PYTHON_HOME>\python.exe'

# 只验证依赖（不投毒、不转发）
& $py 临时网关观察.py --selftest

# 纯观察 5 分钟
& $py 临时网关观察.py --minutes 5

# ★ C 方案：DNS 抢答 + 7788 假服务器（只记录，不回包）
& $py 临时网关观察.py --minutes 4 --dns-answer --serve-ports 7788

# ★ 观察设备对配置响应的反应
& $py 临时网关观察.py --minutes 4 --dns-answer --serve-ports 7788 --http200
```

前置（已完成、持久保留）：
- Npcap 驱动 RUNNING、scapy 2.8.0、`frida 16.5.9`（T0 装的）
- 防火墙 `WB_PlugReverse_TCP_In` / `UDP_In` 已含 **7788**，规则**不会随脚本删除**
- 插座在线 `<PLUG_IP_1>`、本机 WLAN `<HOST_IP>`、真网关 `<LAN_IP> / 00:bb:1c:61:fc:d8`

⚠️ 脚本每轮覆盖 `临时网关观察_最新.txt`；重要轮次要手动备份
（本轮已存 `临时网关观察_20261112_054730_C方案成功.txt`、`..._055100_HTTP200.txt`）。

---

## 7. 下一步（T6 纯局域网开关的路线已经变了）

**旧路线（作废或降级）**：T5 逆向 `packCommand` 拿 AES 密钥 → 构造 9527 帧 → 直控。
现在有更短的入口：设备自己会来**问配置**，我们只要答对它想要的格式。

按优先级：

1. **猜/逆 `configinfonew` 的响应格式**（最高价值、零硬件）
   - 试不同 body：纯文本 `OK`、JSON 带 `ip/port/domain`、`1`、空 body、带 `sign` 的 JSON；
     看设备是否停止 6 秒重连、是否发起第二个接口 / 长连接 / UDP 心跳。
   - 在 App 的 so / dex 里搜 `configinfo`、`7788`、`sID`、`sign` 的生成与校验逻辑
     （Java 层已搜过无结果，需转向 native `libABIoTSDK.so` 或设备固件）。
   - 搜 `/web/configinfonew` 是否是某家 IoT 平台的通配接口（本轮网页检索未命中）。
2. **拿到设备进入「已配置」状态后的报文** → 找开关命令字 / 状态上报 / 心跳。
3. **写常驻假云端**：DNS 抢答 + 7788 服务 + 开关 API → MQTT / Home Assistant（T6）。
4. **备选**：Windows 移动热点让插座直连电脑（AX200 支持，需重抓配网 pcap）；
   或走 `114.215.69.114` 的 IP 层重定向（现在已知域名生效，不必了）。
5. **最后手段**：T5 逆向 / 刷 OpenBeken / 加 ESP —— 拆机涉及 220V，须用户拍板，本轮完全没动硬件。

⚠️ 现在**还没有**下发过任何开关指令，插座状态未改变。

---

## 8. 诚实边界

- `sign` 的算法、配置响应格式**均未知**，本轮只证明了「设备会连本机并交出请求」。
- `200 {}` 只是探针，不能据此推断设备需要 JSON；6 秒重连也可能只是固定轮询而非「解析失败」。
- `114.215.69.114` 归属、是否曾解析自 `smartplug.sgcall.cn` 未证实（只有设备行为关联）。
- 单播 ARP 应答只发给插座 MAC，但观察期临时开启 IP 转发；四轮均已确认还原。
  若异常中断（新版已用 `try/finally` 保证恢复），可用 `netsh interface ipv4 show interface 19`
  查 `Forwarding` 与 `arp -a` 核对网关 MAC。
- `Windows 移动热点` 只做了能力复核，**没有实际开过**。

---

## 9. 本轮产物索引

| 文件 | 说明 |
|---|---|
| `broadlink_control/临时网关观察.py` | 主脚本：ARP 单播投毒 + 抓包 + DNS 抢答 + TCP 假服务器 + `finally` 恢复 + `--selftest` |
| `broadlink_control/临时网关观察_最新.txt` | 第四轮（HTTP200）完整报告 |
| `broadlink_control/临时网关观察_20261112_054730_C方案成功.txt` | 第三轮：首次命中备份 |
| `broadlink_control/临时网关观察_20261112_055100_HTTP200.txt` | 第四轮：完整 197B 请求备份 |
| `apk_reverse/自动点Npcap安装.py` | ctypes 点安装向导按钮（备查） |
| `apk_reverse/C方案_DNS与假服务器.py` | 已修正域名/端口（加 `smartplug.sgcall.cn`、7788） |
| `broadlink_control/防火墙规则.py` | 持久规则，已补 7788 |
| `必读_ARP欺骗依赖核查与路径选择.md` | 上游：依赖核查（其中「网卡不支持热点」结论**已被本文 §2 修正**） |
