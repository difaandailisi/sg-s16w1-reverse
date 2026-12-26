#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
博联 EasyConfig 配网脚本 【实测修正版 v2】
==========================================================================
协议来源: 2026-11-11 用 root+tcpdump 抓取智电生活 App 真实配网发包 (cap_real.pcap),
          完整解码验证 (<TEST_WIFI_SSID> / <TEST_WIFI_PASSWORD> 逐字节还原成功)。

【已验证正确的协议 (pcap 逐字节还原)】
1. 端口: 15000 (唯一)
2. 同步包: payload 长度 5 和 25 交替, 每轮 4 包 (5,25,5,25)
3. 数据编码: 长度信道, payload 长度 L = 50 + i*8 + v
   - body = [总长, 校验和] + SSID + b'\\0' + PWD + b'\\0'
   - 校验和 = (总长 + sum(SSID) + sum(PWD)) & 0xFF
   - body 按 3bit 一组 LSB-first 打包 -> 67 组
4. 节奏: 每轮 = 4 同步 + 67 数据包(乱序), ~2ms/包, 持续 75 秒

【v2 修正: 配网失败的真正根因】
SmartConfig 的本质 = 设备在混杂模式下嗅探【802.11 帧的密文长度】来解码,
不是靠 UDP 内容。因此:
  A. 包必须【真的从无线网卡】发出、出现在 2.4GHz WiFi 空口上。
  B. 必须走【广播帧】(路由器用 WPA 组密钥加密, 设备能解);
     单播帧用每客户端密钥加密, 设备嗅探时解不开。
  C. 多网卡时(尤其同时有有线+无线), 必须强制绑定 WiFi 网卡,
     否则广播包可能从有线网卡发出去, 根本进不了 WiFi 空口。

【2026-11-12 v3 修正：按 App 真实 pcap 严格复刻发包目标】
  重抓 branch_easyConfig.pcap 与既有 cap_real.pcap 交叉核对：
    - 每轮 4 同步(5,25,5,25) + 67 个【乱序】长度编码包（位置 0/71/142/213...），
      长度 51~578 = 50+8i+v，与脚本 build_lengths() + random.shuffle 一致 ✅
    - 24921 个包全部只发【网关 IP】一个目标；仅开头 4 个同步包发 224.0.0.251
    - 两份 pcap 都另有约 900 个 ".224" 结尾的目标 IP 包，集中在长度编码开始之前；
      cap_real.pcap 当初仅靠网关长度信道就完整还原了 SSID/密码，
      故长度信道自洽，但脚本删掉的 .224 信道是否属于同步前导仍待确认（不宣称是根因）
  旧 v2 对 3 个目标各重发一整套 → 同一长度序列重复 3 次，与 App 不符。
  默认改回单目标；第 4 参数传 "multi" 可切回旧三目标冗余。

用法:
  python 博联easyconfig配网_实测修正版.py [SSID] [密码] [WLAN网卡名] [multi]
  默认: <WIFI_SSID> / <WIFI_PASSWORD> / 自动探测 WLAN / 严格单目标
"""
import socket
import sys
import time
import random
import subprocess

# ===================== 配置 =====================
SSID = sys.argv[1] if len(sys.argv) > 1 else "<WIFI_SSID>"
PASSWORD = sys.argv[2] if len(sys.argv) > 2 else "<WIFI_PASSWORD>"
WLAN_IFACE = sys.argv[3] if len(sys.argv) > 3 else None  # 可选: 指定无线网卡名
DURATION = 75          # App 实测 timeout=75 秒
PORT = 15000           # 实测唯一端口
BASE = 50              # 长度偏移 (实测: 50 + 8i + v)
SYNC_A, SYNC_B = 5, 25 # 实测同步包长度

MCAST_IP = "224.0.0.251"

# 2026-11-12 用 App 真实 pcap 重抓核对（apk_reverse/branch_easyConfig.pcap）：
# App 的长度编码包与同步包只发【网关 IP】一个目标；旧 v2 对
# 定向广播 + 网关 + 224.0.0.251 各发一整套，同一长度序列重复 3 次，与真实发包不符。
# 默认改为严格复刻 App（只发网关）；命令行第 4 参数传 "multi" 才启用旧三目标冗余。
STRICT_APP = not (len(sys.argv) > 4 and sys.argv[4].lower() == 'multi')


def run_ps(ps):
    """执行 PowerShell 命令, 返回输出文本"""
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + ps],
            capture_output=True, timeout=20)
        return out.stdout.decode("utf-8", "ignore")
    except Exception:
        return ""


def get_wlan_info():
    """获取所有 IPv4 接口 + 无线网卡信息, 返回 (wlan_ip, 网关, 定向广播地址)"""
    # 列所有 IPv4 接口
    txt = run_ps(
        "Get-NetIPAddress -AddressFamily IPv4 | "
        "Where-Object {$_.IPAddress -notlike '169.*' -and $_.IPAddress -notlike '127.*'} | "
        "ForEach-Object { $_.InterfaceAlias + '|' + $_.IPAddress + '|' + $_.InterfaceIndex }")
    lines = [l for l in txt.strip().splitlines() if '|' in l and l.count('.') >= 3]

    # 列默认路由网关
    gw_txt = run_ps(
        "(Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object RouteMetric | "
        "Select-Object -First 1).NextHop")
    gw = gw_txt.strip().splitlines()[-1].strip() if gw_txt.strip() else None

    # 找 WLAN 接口 (名字含 WLAN / Wi-Fi / 无线)
    wlan = None
    for l in lines:
        name, ip, idx = l.split('|')
        if WLAN_IFACE:
            if WLAN_IFACE.lower() in name.lower():
                wlan = (name, ip, idx)
                break
        else:
            if any(k in name.lower() for k in ('wlan', 'wi-fi', 'wifi', '无线')):
                wlan = (name, ip, idx)
                break

    # 若没找到名字带 WLAN 的, 用与网关同网段的接口
    if wlan is None and gw:
        g3 = gw.rsplit('.', 1)[0]  # 网关前3段
        for l in lines:
            name, ip, idx = l.split('|')
            if ip.rsplit('.', 1)[0] == g3:
                wlan = (name, ip, idx)
                break

    if wlan is None and lines:
        wlan = tuple(lines[0].split('|'))

    return wlan, gw, lines


def build_body():
    """body = [总长, 校验和] + SSID + 0 + PWD + 0  (实测格式)"""
    ssid_b = SSID.encode()
    pwd_b = PASSWORD.encode()
    core = ssid_b + b"\x00" + pwd_b + b"\x00"
    total = len(core) + 2
    cksum = (total + sum(ssid_b) + sum(pwd_b)) & 0xFF
    return bytes([total, cksum]) + core


def build_lengths():
    """3bit 一组 LSB-first 打包 body, 每组映射为 payload 长度 50+8i+v"""
    body = build_body()
    nbits = len(body) * 8
    ngroups = (nbits + 2) // 3
    lengths = []
    for i in range(ngroups):
        v = 0
        for k in range(3):
            bit = 3 * i + k
            if bit < nbits:
                v |= ((body[bit >> 3] >> (bit & 7)) & 1) << k
        lengths.append(BASE + 8 * i + v)
    return body, lengths


def main():
    body, lengths = build_lengths()
    wlan, gw, all_ifs = get_wlan_info()

    print("=" * 64)
    print("  博联 EasyConfig 配网【实测修正版 v2】")
    print("=" * 64)
    print(f"  SSID: {SSID}")
    print(f"  密码: {PASSWORD}")
    print(f"  body({len(body)}B): {list(body)}")
    print(f"  校验和: 0x{body[1]:02x}   数据包: {len(lengths)} 个/轮")
    print(f"  同步包: {SYNC_A}/{SYNC_B} x2   时长: {DURATION}s")
    print("-" * 64)

    # 打印所有接口, 提示多网卡风险
    print("  检测到的网络接口:")
    for l in all_ifs:
        name, ip, idx = l.split('|')
        mark = "  <== 选用" if wlan and wlan[0] == name else ""
        print(f"    - {name}: {ip}{mark}")

    if wlan is None:
        print("\n  ❌ 未找到无线网卡, 无法配网!")
        print("     请手动指定: python 脚本.py SSID 密码 WLAN网卡名")
        return 2

    wlan_name, wlan_ip, wlan_idx = wlan
    # 定向广播地址: 用 WLAN IP 网段 + .255
    subnet_bcast = wlan_ip.rsplit('.', 1)[0] + '.255'
    print("-" * 64)
    print(f"  ✅ 选用无线网卡: {wlan_name} ({wlan_ip})")
    print(f"  网关: {gw or '未知'}")
    print(f"  定向广播: {subnet_bcast}")
    print("-" * 64)

    input("\n  >>> 插座通电、长按至蓝灯【持续快闪】后, 按回车开始 <<<")

    # 构造 socket, 强制绑定 WLAN 网卡
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    try:
        sock.bind((wlan_ip, 0))
        # 指定组播出接口为 WLAN
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                        socket.inet_aton(wlan_ip))
    except OSError as e:
        print(f"  ⚠️ 绑定 {wlan_ip} 失败: {e}, 改用默认接口")
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)

    # 目标：2026-11-12 按 App 真实 pcap 改为严格复刻 —— 只发网关 IP。
    # branch_easyConfig.pcap 实测：24921 个包全部发给 172.16.1.2（网关），
    # 每轮 4 同步(5,25,5,25) + 67 个乱序长度编码包；只有开头 4 个同步包发到
    # 224.0.0.251。旧 v2 对 3 个目标各重发一整套，同一长度序列重复 3 次，
    # 与 App 真实发包不一致。保留旧行为为可选 multi 模式。
    targets = []
    if STRICT_APP:
        if gw:
            targets.append(gw)
        else:
            print("  ⚠️ 未取到网关，退回定向广播")
            targets.append(subnet_bcast)
        print(f"  目标(严格复刻 App): {targets[0]}:{PORT}  [单一目标]")
    else:
        targets.append(subnet_bcast)
        if gw and gw != subnet_bcast:
            targets.append(gw)
        targets.append(MCAST_IP)
        print(f"  目标(multi 冗余): {targets}")

    start = time.time()
    rnd = 0
    got_reply = False
    try:
        while time.time() - start < DURATION:
            rnd += 1
            # 同步包 5/25 x2 (发到每个目标)
            for dst in targets:
                for _ in range(2):
                    try:
                        sock.sendto(b"\x00" * SYNC_A, (dst, PORT))
                        sock.sendto(b"\x00" * SYNC_B, (dst, PORT))
                    except OSError:
                        pass
            # 数据包 (乱序)
            data_order = lengths[:]
            random.shuffle(data_order)
            for dst in targets:
                for L in data_order:
                    try:
                        sock.sendto(b"\x00" * L, (dst, PORT))
                    except OSError:
                        pass
            # 非阻塞收回包
            try:
                import select
                r, _, _ = select.select([sock], [], [], 0)
                if r:
                    data, addr = sock.recvfrom(2048)
                    if len(data) > 47:
                        print(f"\n\n  ✅ 收到设备回包 {len(data)}B from {addr} — 配网成功!")
                        got_reply = True
                        break
            except OSError:
                pass
            print(f"\r  [第{rnd}轮] 剩余{int(DURATION-(time.time()-start))}s ", end="", flush=True)
            time.sleep(0.12)
    except KeyboardInterrupt:
        print("\n  用户中断")
    finally:
        sock.close()

    print(f"\n\n  结束: 共 {rnd} 轮。")
    print("  观察插座灯: 快闪→慢闪/常亮=成功; 仍持续快闪=失败")
    if not got_reply:
        print("\n  ⚠️ 若仍失败, 请重点排查:")
        print("     1. 电脑是否同时插着网线? 若有, 建议【拔掉网线】再试")
        print("     2. 路由器是否开了「AP 隔离」? 开了会挡广播")
        print("     3. WiFi 是否 2.4GHz? 插座只支持 2.4G")
    return 0 if got_reply else 1


if __name__ == "__main__":
    sys.exit(main())
