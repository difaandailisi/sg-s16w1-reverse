#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
实机 9527 探测（用户 2026-11-12 09:43 明确授权碰设备）。
只重放已实证的 setRoute 帧（cmd0=1 / cmd1=2，指派云端地址，不含任何 on/off 命令字），
并监听回包。绝不构造/发送开关指令。

背景：TCP 端口扫描显示 9527 closed，但 TCP closed ≠ 不收 UDP 单播；
本脚本用 UDP 单播 + 组播各发一次真实帧，实测设备是否回包。

v2 修复（本轮）：关闭 IP_MULTICAST_LOOP + 过滤本机源地址/自发帧，
消除「本机自发自收组播环回」被误判成设备回包的假象。
"""
import socket, struct, time, os, runpy, argparse

HERE = os.path.dirname(os.path.abspath(__file__))
g = runpy.run_path(os.path.join(HERE, "ABox_9527探测骨架.py"))
FRAME, DESC = g["build_abox_frame"]()
MAGIC = g["MAGIC"]

PLUG_IP = "<PLUG_IP_1>"
MC_ADDR = "239.5.2.7"
PORT = 9527
LOCAL_IP = "<HOST_IP>"          # 本机 WLAN IP
SELF_ADDRS = (LOCAL_IP, "127.0.0.1", "0.0.0.0")


def is_loopback(data, addr):
    """判定是否为本机自发自收的组播/单播环回，而不是真机回包。"""
    if addr[0] in SELF_ADDRS:
        return True
    if data == FRAME:               # 与发出帧逐字节相同 = 自己发的原样弹回
        return True
    return False


def main(seconds=30, repeat=5):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    # 关键：禁止把本机发出的组播再投递回本机（否则 recvfrom 收到自己的包）
    try:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
        loop_off = True
    except Exception as e:
        loop_off = False
        print("[!] 关闭组播环回失败(忽略，靠地址过滤兜底): %s" % e)
    s.bind(("0.0.0.0", PORT))
    try:
        mreq = struct.pack("4sl", socket.inet_aton(MC_ADDR), socket.INADDR_ANY)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        joined = True
    except Exception as e:
        joined = False
        print("[!] 组播加入失败(忽略): %s" % e)
    s.settimeout(1.0)

    print("=== 实机 9527 探测 v2（用户已授权，环回已过滤）===")
    print("本机监听 : 0.0.0.0:%d  组播=%s  MULTICAST_LOOP=%s" %
          (PORT, joined, "OFF" if loop_off else "ON(未关,靠过滤)"))
    print("帧       : %s" % DESC)
    print("帧 hex   : %s" % FRAME.hex())
    print("内容     : setRoute，仅指派云端地址；不含 on/off 命令字")
    print("目标     : %s:%d (单播) + %s:%d (组播)" % (PLUG_IP, PORT, MC_ADDR, PORT))
    print("过滤     : 源∈%r 或 data==FRAME 一律判为环回丢弃" % (SELF_ADDRS,))
    print("监听     : %d 秒，重发 %d 轮\n" % (seconds, repeat))

    t0 = time.time()
    next_send = t0
    sent = got = ignored = 0
    interval = max(3, seconds // max(1, repeat))
    while time.time() - t0 < seconds:
        now = time.time()
        if now >= next_send and sent < repeat:
            for ip, label in [(PLUG_IP, "单播"), (MC_ADDR, "组播")]:
                try:
                    s.sendto(FRAME, (ip, PORT))
                except Exception as e:
                    print("[!] 发 %s 失败: %s" % (label, e))
            sent += 1
            print("[%s] 第 %d 轮发送（2 个 UDP 包）" % (time.strftime("%H:%M:%S"), sent))
            next_send = now + interval
        try:
            data, addr = s.recvfrom(4096)
        except socket.timeout:
            continue
        if is_loopback(data, addr):
            ignored += 1
            continue
        got += 1
        print("[%s] ★真实回包 #%d 来自 %s:%d  len=%d" %
              (time.strftime("%H:%M:%S"), got, addr[0], addr[1], len(data)))
        print("   hex = %s" % data.hex())
        if data[:4] == MAGIC:
            print("   → ABox 帧，解密：")
            g["decrypt_frame"](data.hex())
        else:
            print("   ascii = %r" % data[:200])
    s.close()

    print("\n=== 结果 ===")
    print("发送 %d 轮（每轮 2 包 = %d 个 UDP 包，全部为 setRoute，非开关）" % (sent, sent * 2))
    print("丢弃本机环回 %d 个（之前被误判成回包的就是这些）" % ignored)
    print("真实设备回包 %d 个" % got)
    if got == 0:
        print("判定：设备 9527 对 setRoute 重放帧【零回包】。")
        print("      → 与既往实测一致：9527 未开放 / 设备不在配网态 / configinfonew 门禁未过。")
        print("      → 单纯在 PC 发 9527 帧无法建立对话，需先过 configinfonew。")
    return got


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=int, default=30)
    ap.add_argument("--repeat", type=int, default=5)
    a = ap.parse_args()
    main(a.seconds, a.repeat)
