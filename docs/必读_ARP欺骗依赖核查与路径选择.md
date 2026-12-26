# 必读 · ARP 欺骗依赖核查与路径选择（需你拍板装不装 Npcap）

> 建立时间：2026-11-12 05:07
> 用户已同意「本机临时充当插座一台设备的网关（ARP 欺骗 + DNS 抢答）：只针对 <PLUG_IP_1>、
> 不改路由器、停止脚本即自动恢复」，目的是看清设备到底连哪个 IP/端口/协议，
> 判定「域名 vs IP 直连」，决定 C 能否继续还是转 T5/刷固件。
> 上游：`必读_路由器能力核查与C方案替代路径.md` 路径 2。

---

## 0. 结论：方案可行，但本机缺一个驱动，我没擅自装

**发「只给插座一台」的单播 ARP 应答，必须能发原始以太网帧；Windows 上这需要 Npcap 驱动。**
本机当前**没有** Npcap。免驱动的替代都会违反「只骗一台」或根本做不到，所以我停在这里等你授权，
而不是硬来。

---

## 1. 环境核查（05:07 实测）

| 项 | 结果 |
|---|---|
| `scapy` | **NOT INSTALLED** |
| `C:\Program Files\Npcap` | 不存在 |
| `npf.sys`（WinPcap/Npcap 驱动） | **不存在** |
| `npcap` / `npf` 服务 | 无 |
| `wpcap.dll` | 只有 `C:\Program Files (x86)\CMCCAcc\client\winpacp\64\wpcap.dll`（宽带客户端自带，**无驱动用不了**） |
| `Packet.dll` | `C:\Windows\System32\Packet.dll` 存在（遗留 DLL，同样需要驱动） |
| `tshark` / Wireshark | 无 |
| `pktmon` | ✅ 系统内置可用 |
| WLAN 网卡 | Intel(R) Wi-Fi 6 AX200 160MHz，驱动 24.20.2.1，2.4G/5G |
| `Hosted network supported` | **No** |
| `Soft AP` | **Not supported** |
| `Wi-Fi Direct GO / Client` | Supported（P2P，普通插座连不上，不能当 AP 用） |
| IP 转发（ifIndex 19） | **Forwarding: disabled** |
| 本机 WLAN MAC | `4C-1D-96-6E-1C-84` |
| 真网关 `<LAN_IP>` MAC | `00-bb-1c-61-fc-d8` |
| 插座 `<PLUG_IP_1>` MAC | `<PLUG_MAC_1>` |

---

## 2. 三条技术判断（为什么停在这里）

### ① 单播 ARP 应答 → 必须 Npcap ✅方案本体
只把「`<LAN_IP>` 在 `本机MAC`」的 ARP **应答单播发给插座 MAC**，
其它设备完全不受影响。这是原始以太网帧（二层），Windows 标准 socket 发不了，
必须有 Npcap（`npf.sys`）+ scapy（或直接 wpcap API）。

### ② 免驱动的 `SendARP` → ❌ 不做
`iphlpapi.dll!SendARP` 不需要驱动，但它发的是**广播 ARP 请求**。
即使把 sender IP 伪造成网关，全网设备都会收到、并可能把网关 MAC 学成本机
→ **波及全家**，直接违反「只针对 <PLUG_IP_1> 一台」。所以不采用。

### ③ 电脑开热点让插座连过来 → ❌ 网卡不支持
若插座连电脑热点，电脑天然就是网关 + DNS，不需要任何欺骗。
但实测 `Hosted network: No`、`Soft AP: Not supported`，**这条路走不通**。
（Wi-Fi Direct 是 P2P，普通 IoT 插座不会连。）

> 另外：`pktmon` 虽能抓本机网卡的包，但交换式 WiFi 下
> 「插座→路由器」的单播帧根本不会到达本机网卡，抓不到，不能替代 ARP 欺骗。

---

## 3. 需要你拍板：是否允许安装 Npcap 官方驱动

**装**（推荐，唯一能严格满足约束的路径）：
- Npcap 官方安装包（约 3 MB，管理员静默安装，一般**不需要重启**）；
- 会新增 `npf.sys` 驱动 + `wpcap.dll`；
- 之后 `pip install scapy`，我立刻跑已写好的脚本；
- 与之前持久防火墙规则一样，属于系统级依赖，但我**不会擅自装**，等你说一声。

**不装**：那就放弃「看设备出站包」这一步，直接转：
- **T5**：逆向 `libABIoTSDK.so` 的 `packCommand` 拿加密/密钥/正确 `srcIp`；
- 或刷开源固件（OpenBeken 支持 RTL8710A/B，AF 变体未验证）/ 加 ESP 模块；
- 或让用户翻一下路由器「安全设置 → 访问控制/网址过滤」有没有域名访问日志（零成本，但不一定有）。

---

## 4. 装完就能跑的脚本（已写好，现在不执行）

`broadlink_control/临时网关观察.py`

设计严格对应你的约束：

| 约束 | 实现 |
|---|---|
| 只针对插座一台 | ARP 应答 `Ether(dst=插座MAC)` **单播**，不给任何其它设备发帧 |
| 不改路由器 | 只在本机发帧；路由器配置零改动 |
| 插座不断网 | 临时开启 `netsh interface ipv4 set interface 19 forwarding=enabled`，本机把收到的包转给真网关 |
| 停止即恢复 | 退出时连发 5 个正确 ARP 应答（`<LAN_IP> is-at 真网关MAC`），并关闭 IP 转发、恢复原状态 |
| 看清设备连谁 | `sniff(filter="host <PLUG_IP_1>")`，逐包记录 目的IP / 端口 / TCP或UDP / 长度 / 载荷 hex |
| 顺带救 C 方案 | 可选 `--dns-answer`：一旦抓到插座的 DNS 查询里含 `zdsh.sgcall.cn` 等目标域名，直接伪造源 IP 为网关的 DNS 应答，返回 `<HOST_IP>` |
| 不发控制指令 | 全程只读 + 只回 DNS/转发，不下发任何开关帧 |

⚠️ 脚本启动时会**先检查 scapy/Npcap**，缺失就打印明确指引并退出，不会半吊子运行。
⚠️ 期间插座的上网会经本机中转；脚本异常只会短暂影响这一台设备，停止即恢复。

---

## 5. 诚实边界

- 本轮**没有执行任何 ARP 欺骗**、没有装驱动、没有改 IP 转发、没有改路由器配置。
- `SendARP` 广播方案是被主动否决的，不是「试过失败」。
- 电脑热点方案是被网卡能力否决的，不是没试。
- 设备到底用域名还是 IP **仍未验证** —— 这正是本方案要回答的问题。
- 装 Npcap 属于系统级改动；若之后不再需要，可正常卸载。

---

## 6. 文件索引

| 文件 | 内容 |
|---|---|
| `apk_reverse/必读_ARP欺骗依赖核查与路径选择.md` | 本文件 |
| `broadlink_control/临时网关观察.py` | 已写好的单播 ARP 欺骗 + 抓包 + 可选 DNS 抢答脚本（待 Npcap） |
| `apk_reverse/必读_路由器能力核查与C方案替代路径.md` | 上一轮：AX3 Pro 改不了 DNS、DMZ、防火墙规则持久 |
| `apk_reverse/必读_C方案_DNS指向可行性.md` | C 方案原理与自测 |
| `broadlink_control/防火墙规则.py` | 持久入站规则（已保留，勿删） |

---

> **下次动手前先读本文件。**
> 别再用 `SendARP` 广播去「骗」全家设备，也别再尝试这台网卡不支持的热点方案；
> 要么先装 Npcap，要么转 T5 / 刷固件。
