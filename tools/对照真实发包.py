#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pcap 逐字节对照器 —— 把 App 自己发的真实 UDP 包解出来，和 Python 复刻脚本对照。

为什么单独一个文件：
  抓分支真实发包.py 依赖 frida；本机只有默认 python 装了 frida。
  本脚本只用标准库（verify 时才 import 协议脚本），任何 python 都能跑，
  且不碰模拟器/App（不会把 App 搞崩）。

支持链路层：
  EN10MB(1) / LINUX_SLL(113, tcpdump -i any) / LINUX_SLL2(276) / RAW(101)

用法：
  python 对照真实发包.py <pcap> [--port 12345] [--hex 32] [--all] [--ip-seq]
  python 对照真实发包.py <pcap> --verify-zhixin <SSID> <密码>

输出：
  - 全局头信息（linktype / 字节序 / snaplen）
  - UDP 包序列：序号 时间 源IP:端口 -> 目的IP:端口 载荷长度 载荷前N字节hex
  - 按 (目的IP, 端口, 载荷长度) 统计
  - 唯一目的IP 出现顺序（验证 SmartConfig 的 IP 编码）
  - 载荷全0 / 非0 判定（判断协议是靠长度/IP 还是靠载荷内容）
  - --verify-zhixin：把真实数据包的 IP 序列与 Python 脚本算法逐字节比对
"""
import os
import sys
import struct
import importlib
from collections import Counter, OrderedDict

LINKTYPE = {
    1: ('EN10MB', 14, 'eth'),
    101: ('RAW IP', 0, 'raw'),
    113: ('LINUX_SLL', 16, 'sll'),
    276: ('LINUX_SLL2', 20, 'sll2'),
}


def read_pkts(path):
    """返回 [(idx, t, src, sport, dst, dport, plen, payload), ...]"""
    if not os.path.exists(path):
        print('文件不存在:', path)
        return []
    size = os.path.getsize(path)
    if size < 24:
        print('文件太小:', size)
        return []
    data = open(path, 'rb').read()
    magic = data[:4]
    if magic == b'\xd4\xc3\xb2\xa1':
        endian = '<'
    elif magic == b'\xa1\xb2\xc3\xd4':
        endian = '>'
    else:
        print('非经典 pcap (magic=%s)，若为 pcapng 请先用 tcpdump 转换' % magic.hex())
        return []
    _vmaj, _vmin, _tz, _sig, snaplen, network = struct.unpack(
        endian + 'HHiIII', data[4:24])
    lname, loff, lkind = LINKTYPE.get(network, ('UNKNOWN(%d)' % network, 0, '?'))
    print('=' * 78)
    print('  pcap        : %s  (%d bytes)' % (os.path.basename(path), size))
    print('  字节序      : %s   snaplen=%d' % ('little' if endian == '<' else 'big', snaplen))
    print('  链路层      : %s (linktype=%d, 头长=%d)' % (lname, network, loff))

    off = 24
    pkts = []
    idx = 0
    while off + 16 <= len(data):
        ts, tus, caplen, wirelen = struct.unpack(endian + 'IIII', data[off:off + 16])
        off += 16
        frame = data[off:off + caplen]
        off += caplen
        if len(frame) < loff + 20:
            continue
        if lkind == 'eth':
            proto = frame[12:14]
            ip = frame[14:]
        elif lkind == 'sll':
            proto = frame[14:16]
            ip = frame[16:]
        elif lkind == 'sll2':
            proto = frame[0:2]
            ip = frame[20:]
        elif lkind == 'raw':
            proto = b'\x08\x00'
            ip = frame
        else:
            continue
        if proto != b'\x08\x00':
            continue
        ihl = (ip[0] & 0x0f) * 4
        if len(ip) < ihl + 8 or ip[9] != 17:
            continue
        total = struct.unpack('>H', ip[2:4])[0]
        udp = ip[ihl:]
        if len(udp) < 8:
            continue
        sport, dport, ulen, _ck = struct.unpack('>HHHH', udp[:8])
        plen = min(ulen - 8, total - ihl - 8) if ulen >= 8 else 0
        if plen < 0:
            plen = 0
        payload = udp[8:8 + plen]
        src = '.'.join(str(b) for b in ip[12:16])
        dst = '.'.join(str(b) for b in ip[16:20])
        idx += 1
        pkts.append((idx, ts + tus / 1e6, src, sport, dst, dport, plen, payload))
    return pkts


def report(pkts, path, hexn=32, port_filter=None, show_all=False, show_ip=False):
    if port_filter:
        pkts = [p for p in pkts if p[5] == port_filter or p[3] == port_filter]
    print('=' * 78)
    print('  UDP 包总数: %d   端口过滤: %s' % (len(pkts), port_filter or '不过滤'))
    if not pkts:
        print('  （无包。若链路层为 UNKNOWN，检查 tcpdump 抓包网卡参数）')
        return pkts

    t0 = pkts[0][1]
    c = Counter((p[4], p[5], p[6]) for p in pkts)
    print('\n  按 (目的IP, 端口, 载荷长度) 统计:')
    for (d, p, l), n in c.most_common(40):
        print('    %-18s :%-6d len=%-5d x%d' % (d, p, l, n))

    nz = [p for p in pkts if any(p[7])]
    print('\n  载荷内容: 全0 %d 包 / 非全0 %d 包' % (len(pkts) - len(nz), len(nz)))
    if nz:
        uniq = OrderedDict()
        for p in nz:
            k = (p[6], bytes(p[7]))
            uniq[k] = uniq.get(k, 0) + 1
        print('  非全0 载荷去重 (载荷长度, 内容) 共 %d 种:' % len(uniq))
        for (l, b), n in list(uniq.items())[:12]:
            print('    len=%-5d x%-4d %s' % (l, n, b[:hexn].hex()))

    if show_ip:
        seen = OrderedDict()
        for p in pkts:
            seen.setdefault(p[4], 0)
            seen[p[4]] += 1
        print('\n  唯一目的 IP 出现顺序 (共 %d 个):' % len(seen))
        for i, (d, n) in enumerate(seen.items()):
            print('    %3d  %-18s x%d' % (i + 1, d, n))

    limit = len(pkts) if show_all else 60
    print('\n  前 %d 包序列 (t 为相对秒):' % min(limit, len(pkts)))
    for p in pkts[:limit]:
        print('    %4d  t=%8.4f  %s:%-5d -> %-18s:%-5d len=%-5d %s' % (
            p[0], p[1] - t0, p[2], p[3], p[4], p[5], p[6], p[7][:hexn].hex()))
    if len(pkts) > limit:
        print('    ... 还有 %d 包，加 --all 看全部' % (len(pkts) - limit))
    return pkts


def verify_zhixin(pkts, ssid, pwd):
    """把真实 150 字节数据包的 IP 序列，与 Python 脚本算法算出的序列逐字节比对。"""
    root = os.path.dirname(os.path.abspath(__file__))
    sys.path.insert(0, os.path.join(root, '..', 'broadlink_control'))
    z = importlib.import_module('智芯EasySdk配网')
    d, plen, e = z.build_e_psk(ssid, pwd)
    expect = ['228.%d.%d.%d' % (i, e[(i - 1) * 2], e[(i - 1) * 2 + 1])
              for i in range(1, plen // 2 + 1)]
    seen = OrderedDict()
    for p in pkts:
        if p[6] == 150 and p[4].startswith('228.'):
            seen.setdefault(p[4], 0)
            seen[p[4]] += 1
    real = list(seen.keys())

    print('\n' + '=' * 78)
    print('  逐字节验证：智芯脚本算法  vs  App 真实发包')
    print('=' * 78)
    print('  SSID=%s  密码=%s' % (ssid, pwd))
    print('  data=%r  (%d 字节)   psk_len=%d' % (d, len(d), plen))
    print('  e_psk=%s' % e.hex())
    print('  期望 %d 个数据 IP，真实 %d 个' % (len(expect), len(real)))
    ok = True
    for i in range(max(len(expect), len(real))):
        a = expect[i] if i < len(expect) else '-'
        b = real[i] if i < len(real) else '-'
        flag = 'OK' if a == b else '❌ MISMATCH'
        if a != b:
            ok = False
        print('    %2d  期望 %-18s 真实 %-18s %s' % (i + 1, a, b, flag))

    lead = sum(1 for p in pkts if p[4] == '228.4.5.6' and p[6] in (20, 2))
    end30 = [p for p in pkts if p[6] == 30]
    magic = [p for p in pkts if p[5] == 55555]
    print('\n  先导包 (20/2 字节) : %d' % lead)
    print('  结束包 (30 字节)   : %d   目标=%s' % (
        len(end30), end30[0][4] if end30 else '-'))
    print('  魔数包             : %d   源端口=%s   载荷=%r' % (
        len(magic), magic[0][3] if magic else '-',
        magic[0][7] if magic else b'-'))
    if magic and len(magic) > 1:
        gaps = [magic[i + 1][1] - magic[i][1] for i in range(len(magic) - 1)]
        print('                       间隔 min=%.3fs max=%.3fs 平均=%.3fs' % (
            min(gaps), max(gaps), sum(gaps) / len(gaps)))
    print('\n  结论: %s' % ('✅ 核心算法逐字节一致（AES 密钥/ECB/data/psk_len/IP 编码全对）'
                          if ok else '❌ 不一致，脚本算法或密钥有误'))
    return ok


def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        sys.exit(1)
    path = args[0]
    port = None
    hexn = 32
    show_all = False
    show_ip = False
    verify = None
    i = 1
    while i < len(args):
        if args[i] == '--port' and i + 1 < len(args):
            port = int(args[i + 1]); i += 2
        elif args[i] == '--hex' and i + 1 < len(args):
            hexn = int(args[i + 1]); i += 2
        elif args[i] == '--all':
            show_all = True; i += 1
        elif args[i] == '--ip-seq':
            show_ip = True; i += 1
        elif args[i] == '--verify-zhixin' and i + 2 < len(args):
            verify = (args[i + 1], args[i + 2]); i += 3
        else:
            i += 1
    pkts = read_pkts(path)
    if verify:
        verify_zhixin(pkts, verify[0], verify[1])
        return
    report(pkts, path, hexn, port, show_all, show_ip)


if __name__ == '__main__':
    main()
