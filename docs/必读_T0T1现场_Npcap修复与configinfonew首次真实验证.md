# 必读 · T0/T1 现场：Npcap 修复 + configinfonew 26 候选首次真实验证

> 时间：2026-11-12 17:16–17:18（用户「推进 T0 T1 T4」→ 选「修复并起现场」）
> 状态：两个 15 分钟窗口**被用户中途取消**（原因：会话内后台任务窗口一闪就退、用户看不到），但数据已全部落盘，且实验已真正跑起来。
> 边界：未拆机、未接线、未碰 220V、**未下发任何 on/off**、未改设备配置；ARP 单播只骗插座一台；窗口取消后已**手动恢复** IP 转发 + 补发真网关 ARP（已复核 `转发 : disabled`）。
> 证据文件：`broadlink_control/configinfonew_v2_实时.log`、`broadlink_control/监听_聚焦_实时.log`（11:27 旧实证与 10:19 旧报告已备份为 `*_备份_20261112_171628.*`）。

---

## 1. 硬前置：Npcap 驱动退化（本轮最大发现，也是历轮「0 请求」的可能共因）

修 T0/T1 前只读核查，发现**抓包面根本没工作**，比「设备静默」更前置：

| 检查 | 结果 |
|---|---|
| 本项目进程 / 关键端口 | 0 个；`7788/7193/9527/...` 全无监听；PID 19044 已不存在 |
| 设备 `<PLUG_IP_1>` | `ping` 2/2、TTL=255、0% 丢包 → 在线 |
| 环境 | 管理员=True；Anaconda Py 3.12.3 + scapy 2.8.0；WLAN ifIndex=19（与脚本 `IFINDEX=19` 一致） |
| T1 `--list` | 26 候选 D1–H2 齐全 ✅ |
| **scapy `get_if_list()`** | **只有 `\Device\NPF_Loopback`，且 `sniff()` 报 `OSError: Error opening adapter: 系统找不到指定的路径 (3)`** |

根因（逐层诊断）：
- `npcap.sys` 在、`C:\Program Files\Npcap` 全套在、WLAN 上「Npcap Packet Driver (NPCAP) (Wi-Fi)」绑定 Enabled=True；
- 但 `sc query npcap` = **1060 服务未安装**（`npcap` 主服务被删）；`npcap_wifi` = START_TYPE 4 DISABLED / Stopped；
- 结果 `npcap.sys` 未加载 → 除 Loopback 外没有任何 `\Device\NPF_{GUID}` 设备 → 两个现场脚本都跑不起来。

### 修复（可复现）
1. `sc.exe config npcap_wifi start= demand` + `sc.exe start npcap_wifi` → 失败 31 / WIN32_EXIT_CODE 2。**改错了对象**：`npcap.inf` 注释与 `FixInstall.bat` 第 37–38 行明确「`*_wifi` service is disabled at install」，它本就该 Disabled；且 NDIS LWF filter 不能由 SCM `sc start`。
2. `NPFInstall.exe -r2`（重启所有绑定）→ 返回成功，但 `get_if_list()` 仍只有 Loopback，**无效**。
3. **`NPFInstall.exe -i2`（重新注册 LWF 驱动，Wi-Fi 支持）→ ✅ 成功**：
   - 重建 `npcap` 主服务；`driverquery` 显示 `npcap` = System / **Running**；
   - `get_if_list()` 从 1 → **8 个**设备；3s 被动抓包拿到 8 包 ✅；
   - 全程本机 IP 保持 `<HOST_IP>`，WLAN MAC `4c:1d:96:6e:1c:84`，网关 `00:bb:1c:61:fc:d8`，与脚本硬编码全部一致 ✅。

> ⚠️ 结论修正：历轮「configinfonew 请求次数=0 / 设备在线但网络静默」**至少部分源于 Npcap 抓包面失效**，不能全部归因于设备或响应格式。以后每轮现场开工前**必须先跑 `get_if_list()` + 2s 被动抓包自检**。

### 顺带修掉的「必空跑」隐患
`假服务器_configinfonew_v2_真实配置格式.py` 的 `pick_iface()` 原按 description 含 `AX200/WLAN/Wi-Fi/无线` 匹配。Npcap 修复后出现 `Microsoft Wi-Fi Direct Virtual Adapter`（描述也含 "Wi-Fi"），按遍历顺序可能先命中 → ARP 单播应答 / DNS 抢答全发到虚拟网卡，实验必然空跑。
**已改为按本机 IP `<HOST_IP>` 精确定位并返回 scapy 原生 NPF 设备路径**，验证唯一命中 `\Device\NPF_{9BFA68C3-51BA-4786-839A-B3F0529BF652}`（WLAN / Intel Wi-Fi 6 AX200）。`py_compile` exit=0。

---

## 2. 现场实测：设备不静默，26 候选真的被验证了

两个窗口 17:16:59 / 17:17:07 启动，17:18:2x 被取消，约 70 秒数据：

| 时刻 | 事件 |
|---|---|
| 17:17:08 | 假服务器 7788 监听 0.0.0.0；ARP 单播应答开始（每 2s，仅 dst=插座 MAC） |
| 17:17:29 | **★ DNS 抢答 `smartplug.sgcall.cn` → `<HOST_IP>`** |
| 17:17:29 | **★ `configinfonew <- <PLUG_IP_1>`，候选 D1**，回 200 / 72B 真实 schema |
| 17:17:35 / 42 / 48 | 候选 **D2**，3 次请求 |
| 17:17:54 / 18:01 / 18:07 | 候选 **D3**，3 次请求 |

T0 聚焦监听逐包记录（完整 hex）：
- 设备每 **6 秒**新建 TCP 连接（源端口 49160→49166 递增）→ 发 **197B** `configinfonew` → 收 **162B** 响应 → 关闭；
- 完整请求：`GET /web/configinfonew?devID=<PLUG_MAC_1>&sID=13773901043&sign=fd6e4beb69c9df249147d138d43faba3d8269639bc825043aa13790349ee2e25eea9678c37617e54f26338ce1a8a64f73e&ver=1.2.3.201707092 HTTP/1.0`（sign 96hex，每次固定，与既有结论一致）；
- 响应体：`{"error":"","ip":"<HOST_IP>","port":"<7193|9527|7788>","domain":"<HOST_IP>"}`。

### 🔴 推翻旧结论（必须写进总纲）

| 旧结论（10:19 v2 报告 / 总纲 §9） | 本轮实证 | 新定性 |
|---|---|---|
| 「26 个真实格式候选**一个都没被设备验证过**」「configinfonew 请求次数 = 0」 | 设备主动来连 7788、发 197B 请求，**D1/D2/D3 已被真正验证** | 旧结论作废；**实验现在能跑起来**，卡点从「设备不来」变成「设备拒绝了这几个格式」 |
| 「设备在线但网络静默」 | 每 6s 一次云链重连 + DNS 查询 + ARP | 作废，设备一直在说话 |
| 「C 方案只是理论成立」 | DNS 抢答 + ARP 单播应答实测命中，设备连到本机 7788 | **C 方案端到端实证成立** |

### D1/D2/D3 的判定 = **全被拒**
设备对每个候选都**继续 6s 重连、换新端口**，没有出现 `rotate_daemon` 判定的任一「接受」信号：
- ✗ 未停止 6s 重连　✗ 无同连接第二请求（keep_open 候选还没轮到）　✗ 未连伴随端口　✗ 未请求新路径。

> 注意：D1–D3 全是 `keep_open=False`（回完即关）。**E 组（保持连接，修掉 v1 强制断连缺陷）和 F/G/H 组还没轮到就被取消**，所以「真实 schema 是否被接受」**不能下最终结论** —— 只能说 D1/D2/D3 这三个「回完即断」的形态被拒。

---

## 3. T0 / T4 仍未完成的部分（如实写）

- 本轮**用户尚未做 4 个物理按键动作**，日志里没有 `UDP/9527->0` 的 84B 按键广播帧（11:27 旧实证已备份）。
- 因此 **T4「`fe01…` 5 条 Lua 查询帧能否到设备」仍未验证**；T3 的静态结论（既有 13 个 pcap 0 命中）不变。
- T1 的 **23 个候选（D4–H2）未跑**；配网同步触发（`瑞昱simpleconfig配网.py --replay branch_wanqian.pcap`）未执行。
- 章程 C 区 §5/§6 描述的 `常驻监听_*` 全套在磁盘上**不存在**；实际可用的是「`监听_聚焦插座.py`（纯只读全量 hex + pcap）」+「`假服务器_configinfonew_v2_真实配置格式.py`（抢答 + 假服务）」两套，须同时跑才等价。

---

## 4. 为什么窗口「一闪就退」（用户反馈，下一轮必须改）

`run_in_background` 起的是**会话内托管后台任务**，跑在工具的终端面板里，不是用户桌面上常驻的 CMD 窗口；任务一取消/结束面板即关，用户看不到实时输出。
**下一轮改用用户自己开的可见窗口**（或经用户同意后弹独立常驻窗口），命令见当日日志 / 回复；脚本输出本来就落盘，我这边可随时读 `*_实时.log` 在对话里播报关键行，不依赖窗口可见。

---

## 5. 安全还原记录（本轮）

- 窗口被取消 → 脚本**没走 `finally`** → 实测 `netsh ... 转发 : enabled` 残留；
- 已手动 `netsh interface ipv4 set interface 19 forwarding=disabled`（复核 `转发 : disabled`）；
- 已用 scapy 单播补发 **5 个恢复 ARP**（`psrc=<LAN_IP>, hwsrc=00:bb:1c:61:fc:d8` 真网关 → 插座）；
- 复核：无 7788 等残留监听、无残留脚本进程、本机 ARP 缓存网关正常、设备 `ping` 通。
- 未动防火墙持久规则 `WB_PlugReverse_*`；未下发任何开关指令。
