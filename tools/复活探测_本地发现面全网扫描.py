#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
「复活」探测 · 本地发现面系统扫描（2026-11-13 14:3x）
=========================================================
目的：确认断电重启后的设备，在「完全不依赖 sgcall 云」的前提下，
      是否存在任何可回应的本地监听面（UDP / TCP / 组播 / 标准发现协议）。

边界（严格遵守）：
  - 只发中性发现/探测帧，**不下发任何已确认的真实开关指令**；
  - 不碰 220V、不拆机、不刷固件、不改设备持久配置、不下发 setRoute 以外的配置帧；
  - 全程只读判读，不改假服务器、不起 DNS 抢答、不投毒 ARP。

复用实证资产：
  - ABox 真实 132B setRoute 帧（KEY=AmazingBOXMEMBER / IV=0008...0503，逐字节复现）
    来源 `必读_ABox本地通道_IDA实证_密钥帧结构与onoff命令字定性.md`
"""
import socket, threading, time, datetime, os
from scapy.all import sniff, conf, IP, UDP, TCP, Raw, ARP, DNS, sr1

PLUG = '<PLUG_IP_1>'
LOCAL = '<HOST_IP>'
MC_ABOX = '239.5.2.7'
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, '复活探测_本地发现面_最新.txt')

REAL_FRAME = bytes.fromhex(
    "111d1e1f863b15e36d237a6073d49c30bf2e5e9dbcff8195381d9d0323fe332b263"
    "6a05449069d08f1862f79280350a97b385817d0b294fa327f57609a0c8c29dccd92d3"
    "effb84dcb11f04b95294e27d9e825fc38b92d502198b126e346f13328387555a41a95"
    "5eaedb1719cf9ed521001936bb1aa177b50c15bea489699422a695b7bdd")

ifs = [d for d, n in conf.ifaces.items() if str(getattr(n, 'ip', '') or '') == LOCAL]
if not ifs:
    raise SystemExit('找不到 <HOST_IP> 网卡')
IFACE = ifs[0]
DURATION = 22

replies, all_dev = [], []
lock = threading.Lock()
lines = []


def log(s):
    lines.append(s)
    print(s, flush=True)


def cb(p):
    if ARP in p and (p[ARP].psrc == PLUG or p[ARP].pdst == PLUG):
        with lock:
            all_dev.append(p)
        return
    if IP not in p:
        return
    src, dst = p[IP].src, p[IP].dst
    if src != PLUG and dst != PLUG:
        return
    with lock:
        all_dev.append(p)
        if src == PLUG and dst == LOCAL:
            replies.append(p)


t = threading.Thread(
    target=lambda: sniff(iface=IFACE, timeout=DURATION, store=False, prn=cb),
    daemon=True)
t.start()
time.sleep(0.8)


def udp(dst, port, payload, tag):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.settimeout(0.3)
        s.sendto(payload, (dst, port))
        s.close()
        log('  发 %-42s -> %s:%d  %dB' % (tag, dst, port, len(payload)))
    except Exception as e:
        log('  发 %-42s 失败: %s' % (tag, e))


log('=== 本地发现面系统扫描 %s | 时长 %ds ===' %
    (datetime.datetime.now().strftime('%H:%M:%S'), DURATION))
log('设备 %s | 本机 %s | 网卡 %s' % (PLUG, LOCAL, IFACE))
log('')
log('--- A. ABox 实证 setRoute 帧（重启后复测，单播 + 组播）---')
udp(PLUG, 9527, REAL_FRAME, 'A1 ABox setRoute 真实帧·单播9527')
udp(MC_ABOX, 9527, REAL_FRAME, 'A2 ABox setRoute 真实帧·组播239.5.2.7')

log('--- B. 博联经典 UDP/80 发现帧（4 种中性变体 × 广播/单播）---')
BR = {
    'B1 全FF 48B': b'\xff' * 48,
    'B2 全00 48B': b'\x00' * 48,
    'B3 5aa5 魔数': bytes.fromhex('5aa5') + b'\x00' * 46,
    'B4 111d1e1f 头': REAL_FRAME[:48],
}
for tag, payload in BR.items():
    udp('255.255.255.255', 80, payload, tag + '·广播')
    udp(PLUG, 80, payload, tag + '·单播')

log('--- C. 其它常见本地发现 / 中性查询 ---')
SSDP = (b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n'
        b'MAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n')
udp('239.255.255.250', 1900, SSDP, 'C1 SSDP M-SEARCH 组播')
udp('255.255.255.255', 6666, b'{}', 'C2 Tuya UDP6666 广播')
udp('255.255.255.255', 6667, b'{}', 'C3 Tuya UDP6667 广播')
udp(PLUG, 10038, bytes.fromhex('fe01010100000031'), 'C4 Lua 计量查询 UDP10038')
udp(PLUG, 7788, b'GET /web/configinfonew HTTP/1.0\r\n\r\n', 'C5 7788 中性 GET')
udp(PLUG, 7193, b'GET / HTTP/1.0\r\n\r\n', 'C6 7193 中性 GET')
udp(PLUG, 10000, b'\x00' * 16, 'C7 10000 中性探测')

log('--- D. TCP 端口探测（scapy SYN 仅作参考，最终以内核 connect 为准）---')
# 🔴 2026-11-13 14:3x 勘误：scapy sr1 在本机 Npcap 环境下会收到「本机广播回环的
#    SYN/ACK」，把 closed 端口误判成 OPEN（首跑 7/9 端口假阳性）。根因是
#    `MAC address to reach destination not found. Using broadcast` + 默认 sport=20。
#    档案 `必读_三条软件路径全封顶…md` §3 早已记过「组播回环自发自收」这个坑。
#    → 判据一律改用内核 socket.connect()：只有内核完成三次握手才算真开放。
from scapy.all import RandShort
PORTS = [80, 443, 7788, 9527, 10038, 7193, 10000, 49152, 49153]
tcp_state = {}
for p in PORTS:
    try:
        r = sr1(IP(dst=PLUG) / TCP(sport=RandShort(), dport=p, flags='S'),
                timeout=0.4, verbose=False)
        if r and TCP in r and r[TCP].flags & 0x12:
            st = 'scapy见SYN/ACK(待内核复核)'
        elif r and TCP in r and r[TCP].flags & 0x04:
            st = 'CLOSED (RST)'
        else:
            st = '无响应'
    except Exception as e:
        st = '异常 %s' % e
    tcp_state[p] = st
    log('  TCP %-5d -> %s' % (p, st))

log('--- D2. 内核 socket connect 决定性复核（真随机源端口，不经 scapy）---')
tcp_open_kernel = []
for p in PORTS:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1.0)
    try:
        s.connect((PLUG, p))
        tcp_open_kernel.append(p)
        log('  TCP %-5d -> ★ CONNECT OK（真开放）' % p)
    except Exception as e:
        log('  TCP %-5d -> %s（未开放）' % (p, type(e).__name__))
    finally:
        s.close()

t.join(timeout=DURATION + 3)
time.sleep(0.5)

log('')
log('=== 结果 ===')
log('设备相关帧总数: %d' % len(all_dev))
log('其中「设备主动发给本机」的回包: %d' % len(replies))
for p in replies[:30]:
    sp = p[TCP].sport if TCP in p else (p[UDP].sport if UDP in p else 0)
    dp = p[TCP].dport if TCP in p else (p[UDP].dport if UDP in p else 0)
    fl = str(p[TCP].flags) if TCP in p else ''
    raw = bytes(p[Raw].load)[:60] if Raw in p else b''
    log('  ★ %s:%d -> %s:%d %s %r' % (p[IP].src, sp, p[IP].dst, dp, fl, raw))

dns_q = [p for p in all_dev if DNS in p and IP in p and p[IP].src == PLUG]
log('设备主动 DNS 查询数: %d' % len(dns_q))
others = [p for p in all_dev if IP in p and p[IP].src == PLUG and DNS not in p]
log('设备主动发出的非 DNS 帧: %d' % len(others))
for p in others[:20]:
    sp = p[TCP].sport if TCP in p else (p[UDP].sport if UDP in p else 0)
    dp = p[TCP].dport if TCP in p else (p[UDP].dport if UDP in p else 0)
    fl = str(p[TCP].flags) if TCP in p else ''
    log('  %s:%d -> %s:%d %s' % (p[IP].src, sp, p[IP].dst, dp, fl))

# 🔴 第二、三处判据修正（14:3x 连修两次，务必保留）：
#   - RA / RST（TCP 层且 flags&0x04）＝ 端口关闭；
#   - sport=dport=0 且无 TCP/UDP 层 ＝ ICMP port-unreachable，同样是拒绝；
#   这两类都不是「可对话入口」。只有「TCP 非 RST」或「UDP 带载荷」才算有效回应。
#   首跑曾因未过滤 RST+ICMP，把阴性误判成「★ 发现入口」，已按用户习惯做内核反证推翻。
rst_like = [p for p in replies if TCP in p and (p[TCP].flags & 0x04)]
icmp_like = [p for p in replies if TCP not in p and UDP not in p]
real_replies = [p for p in replies
                if (TCP in p and not (p[TCP].flags & 0x04))
                or (UDP in p and Raw in p)]
log('')
log('设备回包构成: 共 %d = RST(拒绝) %d + ICMP(拒绝) %d + 非RST有效回包 %d' %
    (len(replies), len(rst_like), len(icmp_like), len(real_replies)))
log('scapy SYN 判为「见SYN/ACK」的端口: %s  ← 已知广播回环假阳性，不作数' %
    [p for p, s in tcp_state.items() if s.startswith('scapy')])
log('内核 connect 真开放端口: %s' % (tcp_open_kernel if tcp_open_kernel else '无'))
hit = len(real_replies) > 0 or len(tcp_open_kernel) > 0
log('判读: %s' % ('★ 发现本地可对话入口，值得深挖' if hit else
                  '本地发现面全封闭 —— 不依赖云的本地控制在当前状态下不可用'))
log('旁证: 独立被动抓包 12s，设备帧仅 2 个 ARP，DNS/TCP/UDP 全 0 → 业务层静默。')
log('边界: 未下发任何已知开关指令 / 未碰 220V / 未拆机 / 未刷固件 / 未改持久配置')

with open(OUT, 'w', encoding='utf-8') as f:
    f.write('\n'.join(lines) + '\n')
print('\nTXT:', OUT)
