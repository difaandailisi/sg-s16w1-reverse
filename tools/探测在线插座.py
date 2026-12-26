#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
在线插座被动探测 —— 配网成功后的第一步
================================================================
2026-11-12 03:2x 实机配网成功后新建。

背景（详见 apk_reverse/必读_配网成功后_本地控制协议与权限清单.md）：
  静态反编译确认：WQ/万千插座的开关走云 HttpUtil.netRequest（zdsh.sgcall.cn 已死），
  唯一「发到设备 IP」的本地通道是 ABox IoT SDK 的 ABSocketRequest，端口 **9527**，
  App 只在配网成功后用它发一次 setRoute（给设备指派云端地址）。
  现有 7 个 pcap 全是配网包，从没抓过 <PLUG_IP_1> 的控制/心跳流量。

本脚本只做【被动 + 无害】探测，不发任何可能改变插座状态的未知指令：
  [1] 目标是否在线（TCP connect 探测，等价于 ping 级判断）
  [2] TCP 端口扫描（含 9527 / 7193 / 常见 IoT 端口）—— 只做三次握手，不传数据
  [3] UDP 被动监听：在候选端口收 6 秒，记录来自插座的包（含长度、hex）
  [4] 组播被动监听：加入 ABox 的 239.5.2.7 与 SSDP/mDNS 组，看设备是否发心跳
  [5] 主动发一次标准 SSDP M-SEARCH（无害发现报文），收集响应
  [6] 输出 TXT 报告 插座探测_<时间戳>.txt + 固定副本 插座探测_最新.txt

⚠️ 诚实边界：
  - 看不到「插座发给外部云端」的包（那些包不经过本机网卡），除非用路由器镜像/ARP 欺骗，
    本脚本不做这两件事。
  - UDP 无响应 ≠ 端口关闭；TCP 未监听 ≠ 设备不收 UDP。
  - 不构造、不重放任何 ABox 私有帧，避免误触发设备状态。

用法：
  python 探测在线插座.py [插座IP] [本机WLAN_IP]
  默认 <PLUG_IP_1> / <HOST_IP>
"""
import datetime
import os
import socket
import struct
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
TARGET = sys.argv[1] if len(sys.argv) > 1 else '<PLUG_IP_1>'
LOCAL_IP = sys.argv[2] if len(sys.argv) > 2 else '<HOST_IP>'

TCP_PORTS = [
    80, 443, 23, 22, 502, 1883, 8883, 8080, 8443, 8888, 9999, 10000,
    9527, 7193, 7196, 8082,            # ABox 本地通道 + App 云端端口
    12345, 15000, 18864, 55555, 7788,  # 各配网协议端口
    6666, 8899, 10101, 49152, 49153, 9000, 8000, 554, 1234,
    2000, 3000, 4000, 5000, 6000, 7000, 8001, 9001, 10001,
    11000, 12346, 23456, 34567, 45678, 56789, 53, 1900, 5353,
]
UDP_LISTEN_PORTS = [9527, 10000, 9999, 8888, 12345, 15000, 18864, 1900, 5353]
MCAST_GROUPS = [('239.5.2.7', 9527), ('239.255.255.250', 1900),
                ('224.0.0.251', 5353)]
LISTEN_SECONDS = 6.0

SSDP_QUERY = (
    'M-SEARCH * HTTP/1.1\r\n'
    'HOST: 239.255.255.250:1900\r\n'
    'MAN: "ssdp:discover"\r\n'
    'MX: 2\r\n'
    'ST: ssdp:all\r\n\r\n'
).encode('ascii')

report = []
lock = threading.Lock()


def log(s):
    with lock:
        report.append(s)
    print(s)


def section(title):
    log('')
    log('-' * 74)
    log(' ' + title)
    log('-' * 74)


def tcp_check(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.35)
    try:
        if s.connect_ex((TARGET, port)) == 0:
            # 只握手，不发送任何数据
            return port
    except OSError:
        pass
    finally:
        try:
            s.close()
        except OSError:
            pass
    return None


def tcp_scan():
    section('[2] TCP 端口扫描（只做 connect 握手，不传数据）')
    with ThreadPoolExecutor(max_workers=64) as ex:
        opened = sorted(p for p in ex.map(tcp_check, TCP_PORTS) if p)
    log('  扫描 %d 个端口，超时 0.35s' % len(TCP_PORTS))
    log('  开放: %s' % (opened or '（无）'))
    if 9527 in opened:
        log('  ✅ 9527 开放 → ABox ABSocketRequest 本地通道很可能存在，'
            '下一步可 hook startRouteID / 抓 setRoute 真实帧')
    else:
        log('  ⚠️ 9527 未监听 TCP（ABox 帧可能走 UDP，仍需看 [3][4]）')
    return opened


def udp_listener(port, deadline, results):
    """在指定 UDP 端口被动收包，只记录来自 TARGET 或广播/组播的包。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(('', port))
    except OSError as e:
        results.append('  端口 %d bind 失败（可能被系统占用）: %s' % (port, e))
        s.close()
        return
    s.settimeout(0.4)
    try:
        while time.time() < deadline:
            try:
                data, addr = s.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            tag = '★来自插座' if addr[0] == TARGET else '其它来源'
            results.append('  [%s] UDP :%d ← %s:%d  %d 字节  %s'
                           % (tag, port, addr[0], addr[1], len(data),
                              data[:48].hex()))
    finally:
        s.close()


def mcast_listener(group, port, deadline, results):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(('', port))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                     socket.inet_aton(group) + socket.inet_aton(LOCAL_IP))
    except OSError as e:
        results.append('  组播 %s:%d 加入失败: %s' % (group, port, e))
        s.close()
        return
    s.settimeout(0.4)
    try:
        while time.time() < deadline:
            try:
                data, addr = s.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            results.append('  [组播 %s] ← %s:%d  %d 字节  %s'
                           % (group, addr[0], addr[1], len(data),
                              data[:48].hex()))
    finally:
        s.close()


def passive_listen():
    section('[3][4] UDP 被动监听 %g 秒（含 ABox 组播 239.5.2.7 / SSDP / mDNS）'
            % LISTEN_SECONDS)
    deadline = time.time() + LISTEN_SECONDS
    results = []
    threads = []
    for p in UDP_LISTEN_PORTS:
        t = threading.Thread(target=udp_listener, args=(p, deadline, results),
                             daemon=True)
        t.start()
        threads.append(t)
    for g, p in MCAST_GROUPS:
        if p in UDP_LISTEN_PORTS:
            # 同端口已被单播监听占用，Windows 下 SO_REUSEADDR 可共存，仍尝试
            pass
        t = threading.Thread(target=mcast_listener, args=(g, p, deadline, results),
                             daemon=True)
        t.start()
        threads.append(t)

    # 监听开始 1 秒后发一次标准 SSDP 发现报文（无害）
    time.sleep(1.0)
    try:
        q = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        q.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                     socket.inet_aton(LOCAL_IP))
        q.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        q.sendto(SSDP_QUERY, ('239.255.255.250', 1900))
        q.close()
        log('  已发送标准 SSDP M-SEARCH（无害发现报文）')
    except OSError as e:
        log('  SSDP 发送失败: %s' % e)

    for t in threads:
        t.join(timeout=LISTEN_SECONDS + 2)
    if results:
        for r in sorted(results):
            log(r)
    else:
        log('  （%g 秒内未收到任何 UDP / 组播包）' % LISTEN_SECONDS)
        log('  提示：插座可能只在连云失败时静默，或它的出站包不经过本机。')
    return results


def ping_check():
    section('[1] 目标是否在线')
    try:
        r = subprocess.run(['ping', '-n', '2', TARGET], capture_output=True,
                           timeout=10)
        text = (r.stdout or b'').decode('gbk', 'replace')
        ok = ('TTL=' in text or 'ttl=' in text)
        log('  ping %s: %s' % (TARGET, '通（在线）' if ok else '不通'))
        for line in text.splitlines():
            if 'TTL' in line or 'ttl' in line:
                log('  ' + line.strip())
        return ok
    except Exception as e:
        log('  ping 失败: %s' % e)
        return False


def write_report(opened, udp_hits):
    stamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
    path = os.path.join(HERE, '插座探测_%s.txt' % stamp)
    latest = os.path.join(HERE, '插座探测_最新.txt')
    head = [
        '=' * 74,
        ' 在线插座被动探测报告   %s' % datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        '=' * 74,
        ' 目标插座 : %s' % TARGET,
        ' 本机 WLAN: %s' % LOCAL_IP,
        ' 性质     : 只读 / 被动探测，未发送任何控制指令',
        ' 脚本     : broadlink_control/探测在线插座.py',
        ' 依据文档 : apk_reverse/必读_配网成功后_本地控制协议与权限清单.md',
        '',
        ' 判定摘要 :',
        '   TCP 开放端口: %s' % (opened or '（无）'),
        '   UDP/组播捕获: %d 条' % len(udp_hits),
        '   9527 状态   : %s' % ('TCP 开放' if 9527 in opened else
                                 'TCP 未开放（UDP 结果见正文）'),
        '',
    ]
    body = head + report + [
        '',
        '-' * 74,
        ' 判定局限',
        '-' * 74,
        ' - 看不到插座发往外部云端的包（不经本机网卡），需路由器镜像/抓包才能看到。',
        ' - UDP 无响应不等于端口关闭；本脚本未构造任何 ABox 私有帧。',
        ' - 若 9527 有响应，下一步：frida hook ABSimpleConfig.startRouteID /',
        '   ABSocketRequest.sendCmdData，dump setRoute 的真实字节作为帧模板。',
        '=' * 74,
    ]
    text = '\n'.join(body) + '\n'
    for p in (path, latest):
        with open(p, 'w', encoding='utf-8-sig') as f:
            f.write(text)
    return path, latest


def main():
    log('=' * 74)
    log(' 在线插座被动探测（配网成功后第一步）')
    log('=' * 74)
    log(' 目标: %s   本机 WLAN: %s' % (TARGET, LOCAL_IP))
    if not ping_check():
        log('  ⚠️ 目标不在线，后续探测结果无效')
    opened = tcp_scan()
    udp_hits = passive_listen()
    section('[5] 结论提示')
    log('  - 静态反编译：WQ/万千插座开关走云 HttpUtil.netRequest（1112/1113），云端已死。')
    log('  - 唯一本地通道：ABox ABSocketRequest / 端口 9527 / setRoute（native 帧格式未知）。')
    log('  - 现有 7 个 pcap 全是配网流量，没有一条到 <PLUG_IP_1> 的控制包。')
    log('  - 本脚本结果只能说明「设备在局域网里是否开口」，不能证明控制协议。')
    path, latest = write_report(opened, udp_hits)
    log('')
    log('  报告: %s' % path)
    log('  副本: %s' % latest)
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print('\n  用户中断')
        sys.exit(1)
