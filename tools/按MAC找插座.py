#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
按 MAC 定位插座当前 IP（长按会重新配网、IP 可能变，MAC 不变）
================================================================
2026-11-12 04:2x 用户实地观察：
  「长按圆形开关到蓝灯快闪」= 重新进入配网 = 设备可能掉线/换 IP；
  重新上线需要很长时间；MAC 地址不变。
→ 之前 T3 把 <PLUG_IP_1> 写死、还提示用户长按，很可能正是收不到帧的原因。

本脚本：
  [1] 读一次 ARP 基线
  [2] 对 <LAN_IP>/24 每个地址发一个 1 字节 UDP 空包（端口 9527，无害），触发 ARP 解析
  [3] 再读 ARP，按 MAC 找当前 IP；与旧 IP 对比
  [4] 可选 --watch N：每 5 秒轮询一次，记录设备「重新上线」的过程（用户说耗时很长）
  [5] 输出 TXT 报告 插座定位_<时间戳>.txt + 插座定位_最新.txt

⚠️ 只发无害 UDP 空包，不发任何控制指令、不改设备状态。
用法：
  python 按MAC找插座.py
  python 按MAC找插座.py --watch 180        # 等 3 分钟，观察重新上线
"""
import argparse
import datetime
import os
import re
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_MAC = "<PLUG_MAC_1>"
OLD_IP = "<PLUG_IP_1>"
SUBNET = "192.168.3."

OUI_REALTEK = {"E8DB84", "DC4F22", "34CE00", "089E01", "00E04C",
               "001D0F", "FCC2DE", "84EB18", "D0E140"}
OUI_ESPRESSIF = {"24B2DE", "A020A6", "600194", "84748C", "30AEA4", "D4D4DA"}
OUI_BROADLINK = {"B4430D", "34EA34", "24DFA7", "78F557", "D8F15B", "841826"}
OUI_FIBRLINK = {"A433D1"}   # 本插座：北京中电飞华 / 国电通体系

lines = []


def log(s):
    line = "[%s] %s" % (datetime.datetime.now().strftime("%H:%M:%S"), s)
    lines.append(line)
    print(line, flush=True)


def vendor(mac):
    oui = mac.replace("-", "")[:6].upper()
    if oui in OUI_FIBRLINK:
        return "★ 本插座（Fibrlink/中电飞华）"
    if oui in OUI_REALTEK:
        return "瑞昱 RTL 芯片"
    if oui in OUI_ESPRESSIF:
        return "乐鑫 ESP"
    if oui in OUI_BROADLINK:
        return "博联 BroadLink"
    return "普通设备"


def arp_table():
    try:
        r = subprocess.run(["arp", "-a"], capture_output=True, timeout=15)
        txt = (r.stdout or b"").decode("gbk", "replace")
    except Exception as e:
        log("arp -a 失败: %s" % e)
        return []
    out = []
    for m in re.finditer(
            r"(\d+\.\d+\.\d+\.\d+)\s+"
            r"([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})", txt):
        ip, mac = m.group(1), m.group(2).lower()
        if not ip.startswith(SUBNET):
            continue
        if mac.startswith("01-00-5e") or mac in ("ff-ff-ff-ff-ff-ff",
                                                  "00-00-00-00-00-00"):
            continue
        if ip.endswith(".255"):
            continue
        out.append((ip, mac))
    return sorted(set(out))


def wake_all():
    """对网段每个地址发 1 字节 UDP，触发 ARP 解析（不携带任何控制语义）。"""

    def one(i):
        ip = SUBNET + str(i)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.15)
        try:
            s.sendto(b"\x00", (ip, 9527))
        except OSError:
            pass
        finally:
            s.close()

    with ThreadPoolExecutor(max_workers=64) as ex:
        list(ex.map(one, range(1, 255)))


def find(mac):
    for ip, m in arp_table():
        if m == mac:
            return ip
    return None


def ping(ip):
    try:
        r = subprocess.run(["ping", "-n", "1", "-w", "800", ip],
                           capture_output=True, timeout=4)
        t = (r.stdout or b"").decode("gbk", "replace")
        return "通" if ("TTL=" in t or "ttl=" in t) else "不通"
    except Exception:
        return "未知"


def write_report(path, latest, mac, found, history):
    head = [
        "=" * 78,
        " 按 MAC 定位插座   %s" % datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "=" * 78,
        " 目标 MAC : %s" % mac,
        " 旧 IP    : %s（T2/T3 前两轮写死的目标）" % OLD_IP,
        " 当前 IP  : %s" % (found or "未找到（设备可能已掉线/正在重新上线）"),
        " 判定     : %s" % ("IP 未变" if found == OLD_IP else
                            "⚠️ IP 已变化" if found else "设备当前不在 ARP 表"),
        " 轮询历史 : %d 次" % len(history),
        "",
    ]
    body = head + lines + [
        "",
        "-" * 78,
        " 说明",
        "-",
        "  - 长按圆形开关到蓝灯快闪 = 重新配网，设备可能掉线并换 IP；MAC 不变。",
        "  - 重新上线耗时较长，观察窗口/轮询要够长。",
        "  - 若需要发 setRoute，用【当前 IP】而不是写死的 <PLUG_IP_1>。",
        "  - 本脚本只发无害 UDP 空包触发 ARP，不发控制指令。",
        "=" * 78,
    ]
    # 修正一个占位行，避免多余字符
    body = [x if x != "-" else "-" * 78 for x in body]
    text = "\n".join(body) + "\n"
    for p in (path, latest):
        with open(p, "w", encoding="utf-8-sig") as f:
            f.write(text)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mac", default=DEFAULT_MAC)
    ap.add_argument("--watch", type=int, default=0,
                    help="持续轮询秒数（每 5 秒一次），观察设备重新上线")
    args = ap.parse_args()
    mac = args.mac.lower().replace(":", "-")

    log("=" * 78)
    log(" 按 MAC 找插座：%s" % mac)
    log("=" * 78)
    log(" 旧 IP（T2/T3 写死）: %s" % OLD_IP)

    base = arp_table()
    log(" ARP 基线共 %d 条 %s 网段条目" % (len(base), SUBNET))
    for ip, m in base:
        log("   %-16s %s  %s" % (ip, m, vendor(m)))

    log(" 对 %s1-254 发一轮无害 UDP 空包触发 ARP ..." % SUBNET)
    wake_all()
    time.sleep(1.5)

    history = []
    found = find(mac)
    history.append((datetime.datetime.now(), found))
    log(" 第 1 次查找: %s" % (found or "未找到"))
    log(" 旧 IP %s ping: %s" % (OLD_IP, ping(OLD_IP)))

    if args.watch > 0:
        log(" 进入轮询 %d 秒（每 5 秒一次），观察重新上线 ..." % args.watch)
        start = time.time()
        while time.time() - start < args.watch:
            time.sleep(5)
            wake_all()
            time.sleep(0.5)
            cur = find(mac)
            history.append((datetime.datetime.now(), cur))
            if cur != found:
                log(" ⚠️ 状态变化: %s -> %s" % (found or "离线", cur or "离线"))
                found = cur
            else:
                log("   仍为 %s" % (found or "离线"))

    cur_arp = arp_table()
    log(" 当前 ARP 表:")
    for ip, m in cur_arp:
        mark = "  ★★★ 这就是插座" if m == mac else ""
        log("   %-16s %s  %s%s" % (ip, m, vendor(m), mark))

    log("")
    log("-" * 78)
    if found:
        log(" ✅ 找到插座：MAC %s -> IP %s（%s）" % (mac, found,
            "与旧 IP 相同" if found == OLD_IP else "⚠️ 已换 IP，发帧要用这个"))
        log("    ping: %s" % ping(found))
    else:
        log(" ⚠️ ARP 表里没有该 MAC —— 设备可能已掉线，或还在重新上线（用户说耗时很长）")
        log("    建议：保持插座通电、别再长按，稍后用 --watch 180 再查一次")
    log("-" * 78)

    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(HERE, "插座定位_%s.txt" % stamp)
    latest = os.path.join(HERE, "插座定位_最新.txt")
    write_report(path, latest, mac, found, history)
    print("\n  TXT : %s" % path)
    print("  副本: %s" % latest)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n  用户中断")
        sys.exit(1)
