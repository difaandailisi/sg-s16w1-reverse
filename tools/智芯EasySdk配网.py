#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
智芯分支配网 —— yhq.jad.easysdk.EasySdk.Start() 协议复刻
============================================================
来源：ROOT 脱壳 dex 字节码反编译 + App 自己发的真实包 pcap 逐字节验证。

  RquipmentAppendActivity.zhixian()
    -> Thread$23.run() -> access$28() -> zhiXinConfig(ssid, pwd, 1, dialog)
    -> data = pwd + 0x00 + ssid
    -> sdk.Start(data, len(data))            // yhq.jad.easysdk.EasySdk
    -> AESLib.J_encrypt()                     // AES/ECB/NoPadding, 固定密钥
    -> EasySdk.send()                         // 228.<i>.<b1>.<b2>:12345 地址编码
    -> EasySdk$sendThread                     // 255.255.255.255:55555 魔数广播

✅ 2026-11-12 逐字节验证（apk_reverse/branch_zhiXinConfig.pcap，App 自己发的包）：
   用本脚本 build_e_psk('<TEST_WIFI_SSID>','<TEST_WIFI_PASSWORD>') 得到的 16 个组播 IP，
   与 pcap 里真实 150 字节数据包的目的 IP 序列完全一致。
   即：AES 密钥 / ECB / data 拼接 / psk_len 分档 / mac2ip 编码全部正确。
   复现命令（在 apk_reverse 目录）：
     python 对照真实发包.py branch_zhiXinConfig.pcap --verify-zhixin <TEST_WIFI_SSID> <TEST_WIFI_PASSWORD>

⚠️ 同一份 pcap 修正了 3 个发包细节（旧版脚本错，详见文件内注释）：
   ① 结束 30 字节包目标 = 最后一个数据包的 IP，不是先导 228.4.5.6
   ② 魔数包从 25000 端口发（不是 25001），且 25000 同时收设备回包
   ③ 魔数约 1 秒一次独立节奏（不是每轮一次）

证据文件：
  apk_reverse/main_activity_dump.txt    (zhiXinConfig / access$28 / sendSeed)
  apk_reverse/inner_branch_dump.txt     (Thread$23)
  apk_reverse/easysdk_dump.txt          (EasySdk.Start / send / mac2ip / AESLib.J_encrypt)
  apk_reverse/branch_zhiXinConfig.pcap  (App 真实发包)

⚠️ App 里「智芯」分支用的其实是 **精易 EasySdk**，
   「精易」分支 (jingyi_peizhi) 用的是 **乐鑫 EspTouch**。分类名与 SDK 是交叉的。

用法：
  python 智芯EasySdk配网.py <SSID> <密码> [秒数] [本机WLAN_IP]
  例：python 智芯EasySdk配网.py <WIFI_SSID> <WIFI_PASSWORD> 75
"""
import socket
import sys
import time
import subprocess
import re

# ---- 字节码常量 ----
AES_KEY = bytes.fromhex('342a072c1c393c56202c092f1b603631')  # AESLib.J_encrypt fill-array-data
MAGIC = b'@LT_EASY_DEVICE@'                                  # sendThread 广播魔数
DST_PORT = 12345                                             # EasySdk.send() Connect 端口
SRC_PORT = 25001                                             # 数据 socket 源端口（pcap 证实）
RECV_PORT = 25000                                            # boad_udp：发魔数 + 收设备回包
MAGIC_PORT = 55555                                           # 255.255.255.255:55555
LEAD_IP = '228.4.5.6'                                        # 先导目标（pcap 证实）
SEND_INTERVAL = 0.010                                        # SEND_INTERVAL = 10 ms
MAGIC_INTERVAL = 1.0                                         # 真实 pcap：24 次/25 s，间隔 0.95~1.2 s
PKT_LEAD_1, PKT_LEAD_2, PKT_DATA, PKT_END = 20, 2, 150, 30   # 包长（pcap 证实）


def get_wlan_ip():
    """取 WLAN 网卡 IPv4（组播必须从无线网卡出去）。"""
    try:
        ps = ("(Get-NetIPAddress -AddressFamily IPv4 | Where-Object "
              "{$_.InterfaceAlias -eq 'WLAN' -and $_.IPAddress -notlike '169.*'} | "
              "Select-Object -First 1).IPAddress")
        out = subprocess.run(["powershell", "-NoProfile", "-Command", ps],
                             capture_output=True, timeout=15).stdout.decode("utf-8", "ignore")
        for line in out.strip().splitlines():
            ip = line.strip()
            if re.match(r"^(192\.168|10\.|172\.(1[6-9]|2\d|3[01]))\.", ip):
                return ip
    except Exception:
        pass
    return None


def psk_len_of(n):
    """EasySdk.Start 的 psk_len 分档（16 的倍数，最小 16，最大 128）。

    pcap 验证：data=22 字节 -> psk_len=32 -> 16 个数据 IP，与真实序列一致。
    """
    if n == 0 or n > 112:
        return 128
    for hi, val in ((96, 112), (80, 96), (64, 80), (48, 64), (32, 48), (16, 32)):
        if n > hi:
            return val
    return 16


def build_e_psk(ssid, pwd):
    """复刻 zhiXinConfig() + EasySdk.Start() + AESLib.J_encrypt()。

    ✅ 已用 App 真实 pcap 逐字节验证（见文件头）。
    """
    data = pwd.encode() + b'\x00' + ssid.encode()
    plen = psk_len_of(len(data))
    psk = bytearray(128)
    psk[:len(data)] = data

    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    enc = Cipher(algorithms.AES(AES_KEY), modes.ECB()).encryptor()
    e_psk = bytearray(128)
    for off in range(0, plen, 16):
        e_psk[off:off + 16] = enc.update(bytes(psk[off:off + 16]))
    return data, plen, bytes(e_psk[:plen])


def mac2ip(b1, b2, i):
    """EasySdk.mac2ip(B,B,I) -> '228.<i>.<b1>.<b2>'（Java byte 有符号，Python 已是无符号）。"""
    return '228.%d.%d.%d' % (i, b1, b2)


def send_round(sock, e_psk, plen):
    """复刻 EasySdk.send()：先导 -> 组播地址编码数据 -> 结束包。

    返回最后一个数据包的 IP —— 真实 pcap 证实结束包复用这个地址。
    载荷全是 0（pcap 里 2224 个包载荷全 0），协议靠「目的 IP + 包长」编码。
    """
    zero = b'\x00' * 1024
    # ① 先导：20 字节 + 2 字节，重复 2 次，目标 228.4.5.6:12345
    for _ in range(2):
        sock.sendto(zero[:PKT_LEAD_1], (LEAD_IP, DST_PORT))
        time.sleep(SEND_INTERVAL)
        sock.sendto(zero[:PKT_LEAD_2], (LEAD_IP, DST_PORT))
        time.sleep(SEND_INTERVAL)

    # ② 数据：每 2 字节密文 -> 组播 IP 的第 2/3/4 段，固定 150 字节
    last_ip = LEAD_IP
    for i in range(1, plen // 2 + 1):
        b1 = e_psk[(i - 1) * 2]
        b2 = e_psk[(i - 1) * 2 + 1]
        last_ip = mac2ip(b1, b2, i)
        sock.sendto(zero[:PKT_DATA], (last_ip, DST_PORT))
        time.sleep(SEND_INTERVAL)

    # ③ 结束：30 字节，目标 = 最后一个数据包的 IP（❗旧版错发到 LEAD_IP）
    sock.sendto(zero[:PKT_END], (last_ip, DST_PORT))
    time.sleep(SEND_INTERVAL)
    return last_ip


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(1)
    ssid, pwd = sys.argv[1], sys.argv[2]
    duration = int(sys.argv[3]) if len(sys.argv) > 3 else 75   # App zhixian() = 75 s
    wlan_ip = sys.argv[4] if len(sys.argv) > 4 else get_wlan_ip()

    data, plen, e_psk = build_e_psk(ssid, pwd)
    last_ip = mac2ip(e_psk[plen - 2], e_psk[plen - 1], plen // 2)
    print('=' * 64)
    print('  智芯分支 (zhixian) 配网 —— EasySdk.Start 协议复刻')
    print('  核心算法已用 App 真实 pcap 逐字节验证 ✅')
    print('=' * 64)
    print('  SSID      : %s' % ssid)
    print('  密码      : %s' % pwd)
    print('  data      : %r  (%d 字节)  = pwd + 0x00 + ssid' % (data, len(data)))
    print('  psk_len   : %d  -> %d 个数据 IP' % (plen, plen // 2))
    print('  AES-ECB   : key=%s' % AES_KEY.hex())
    print('  e_psk     : %s' % e_psk.hex())
    print('  数据包    : 源 %d -> 228.<i>.<b1>.<b2>:%d  包长 %d' % (
        SRC_PORT, DST_PORT, PKT_DATA))
    print('  结束包    : 30 字节 -> %s:%d（最后一个数据 IP）' % (last_ip, DST_PORT))
    print('  魔数      : 源 %d -> 255.255.255.255:%d  %r  每 %.1fs' % (
        RECV_PORT, MAGIC_PORT, MAGIC, MAGIC_INTERVAL))
    print('  WLAN IP   : %s' % (wlan_ip or '自动(0.0.0.0)'))
    print('  时长      : %d 秒' % duration)
    print('-' * 64)

    input('\n  >>> 插座通电、长按至蓝灯【持续快闪】后，按回车开始 <<<')

    # 数据 socket：bind 25001（pcap 证实）
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    try:
        if wlan_ip:
            sock.bind((wlan_ip, SRC_PORT))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                            socket.inet_aton(wlan_ip))
        else:
            sock.bind(('0.0.0.0', SRC_PORT))
    except OSError as e:
        print('  [!] 绑定 %d 端口失败: %s，改用随机源端口' % (SRC_PORT, e))

    # boad_udp = UdpSocket(25000)：❗真实 pcap 证实魔数包从此端口发出，
    # 设备回包也回到 25000；一个 socket 两用（发魔数 + 收回包）。
    try:
        boad = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        boad.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        boad.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        boad.bind(('0.0.0.0', RECV_PORT))
        if wlan_ip:
            boad.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                            socket.inet_aton(wlan_ip))
        boad.setblocking(False)
    except OSError as e:
        print('  [!] 绑定 %d 端口失败: %s，魔数包将不发送' % (RECV_PORT, e))
        boad = None

    start = time.time()
    rounds = 0
    got_reply = False
    last_magic = 0.0
    try:
        while time.time() - start < duration:
            now = time.time()
            # 魔数是独立线程节奏，约 1 s 一次，不跟数据轮次绑定（pcap 证实）
            if boad and now - last_magic >= MAGIC_INTERVAL:
                boad.sendto(MAGIC, ('255.255.255.255', MAGIC_PORT))
                last_magic = now
            rounds += 1
            send_round(sock, e_psk, plen)
            if boad:
                try:
                    d, addr = boad.recvfrom(2048)
                    print('\n  ✅ 收到设备回包 %dB from %s — 该分支可能匹配!' % (len(d), addr))
                    got_reply = True
                    break
                except (BlockingIOError, OSError):
                    pass
            print('\r  [第%d轮] 剩余 %ds ' % (rounds, int(duration - (time.time() - start))),
                  end='', flush=True)
    except KeyboardInterrupt:
        print('\n  用户中断')
    finally:
        sock.close()
        if boad:
            boad.close()

    print('\n\n  结束：共 %d 轮。' % rounds)
    print('  观察蓝灯：快闪→慢闪/常亮/熄灭 = 成功；持续快闪无变化 = 换下一条试单')
    return 0 if got_reply else 1


if __name__ == '__main__':
    sys.exit(main())
