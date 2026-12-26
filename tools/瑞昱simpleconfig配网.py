#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
瑞昱 Realtek SimpleConfig 配网（wanqian 分支）
============================================================

✅ 2026-11-12 首次抓到 App 自己发的真实包（apk_reverse/branch_wanqian.pcap）：
   源端口 8863 -> 目的端口 18864；每轮 N 包，i = 0..N-1：
     目的 IP = 239.<i>.<b1>.<b2>
     UDP 载荷长度【严格等于 i】（0..N-1 字节），载荷全 0
     包间隔 ~16 ms，一轮 ~0.9 s，持续重复
   ⚠️ N【不是固定 49】，随 SSID/密码长度变化（2026-11-12 实测）：
      <TEST_WIFI_SSID> / <TEST_WIFI_PASSWORD>          -> 49 包
      <WIFI_SSID> / <WIFI_PASSWORD> -> 65 包
      两份 pcap 仅前 3 个目的 IP 相同，第 4 个起全是随凭据变化的密文。
      --replay 现按 IP 第 2 段自动检测 N，不再硬切 49（见 replay_rounds）。
   ❗ 旧脚本实现（9 个同步包 + 固定 1 字节载荷 + 按密文长度发 N 包）与此完全不符，
      本版按 pcap 重写发包结构。

⚠️ 诚实边界（不要当成已验证结论）：
   49 个包里的 b1/b2 是 native 加密后的数据，无法从 pcap 反解出
   「SSID/密码 -> b1/b2」的算法；脚本内保留的 AES-KW / TLV 只是源码推断，
   **未与 App 真实密文对照过**。因此提供 --replay：直接重放 App 自己发的真实包序列。

   配自己的 WiFi（不靠猜测的路径）：
     1) cd apk_reverse && python 抓分支真实发包.py wanqian "你的SSID" "你的密码" 10
     2) python 瑞昱simpleconfig配网.py "你的SSID" "你的密码" --replay apk_reverse/branch_wanqian.pcap
   不带 --replay 时按结构推断发包（密文部分未验证，仅供参考）。

其他既有事实（frida 实测过，仍有效）：
  - 密钥 = HMAC-SHA1(key=MAC6+PIN+McastUDPBuffer+random4+"sc_mcast_udp",
                     msg=MD5(MAC6+PIN+McastUDPBuffer+random4))[:16]
  - 加密 = AES-KW (RFC 3394)，IV = 0xA6 x8
  - get_wifi_mac() 必须用真实 WLAN MAC（uuid.getnode() 会取到蓝牙网卡，已修）
  - 组播 socket 必须 bind WLAN + IP_MULTICAST_IF（多网卡环境已修）

用法（PowerShell 参数直接写实际值 + 引号，不要用 < > 尖括号）：
  python 瑞昱simpleconfig配网.py "你的WiFi名" "你的WiFi密码" [本机WLAN_IP] [--replay <pcap>]
"""
import socket
import struct
import sys
import time
import random
import hashlib
import hmac
import os
import subprocess

try:
    from cryptography.hazmat.primitives.keywrap import aes_key_wrap
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False

# ============ 常量 ============
MCAST_PORT = 18864          # 0x49b0，pcap 证实
SRC_PORT = 8863             # pcap 证实：真实源端口
MCAST_PREFIX = 239          # pcap 证实：239.<i>.<b1>.<b2>
DEFAULT_PIN = "57289961"
MCAST_UDP_BUFFER = "8CmT/ J(3_aE R_UFR}`mtwF=)Qfjtn^S_1/ffg<_C7yw's}?'_'n&2~Blm&_k?6"
NAME = "sc_mcast_udp"
PKT_NUM = 49               # pcap 证实：每轮 49 包，i=0..48
SEND_INTERVAL = 0.016      # pcap 实测 ~16 ms
TIMEOUT_MS = 120000
TAG_SSID, TAG_PASSWORD, TAG_IP = 0x01, 0x02, 0x03


def checksum(data: bytes) -> int:
    """反码求和校验（SCPatternBase.CHECKSUM）"""
    s = 0
    for b in data:
        s = (s + b) & 0xFFFF
    return (~(s & 0xFF) + 1) & 0xFF


def get_wifi_mac():
    """取当前真正连 WiFi 的无线网卡 MAC（6 字节）。

    ⚠️ 2026-11-12 修：uuid.getnode() 会取到「蓝牙网络连接 5」4c:1d:96:6e:1c:88，
    真实 WLAN 是 4c:1d:96:6e:1c:84；SimpleConfig 密钥派生用这个 MAC，取错必然解不开。
    """
    try:
        ps = ("(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' "
              "-and $_.Name -eq 'WLAN' } | Select-Object -First 1).MacAddress")
        out = subprocess.run(["powershell", "-NoProfile", "-Command", ps],
                             capture_output=True, timeout=15).stdout.decode("utf-8", "ignore")
        hexpart = out.strip().replace("-", "").replace(":", "")
        if len(hexpart) == 12:
            return bytes.fromhex(hexpart)
    except Exception:
        pass
    try:
        import re
        out = subprocess.run(["netsh", "wlan", "show", "interfaces"],
                             capture_output=True, timeout=15).stdout.decode("utf-8", "ignore")
        m = re.search(r"([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}", out)
        if m:
            return bytes.fromhex(m.group(0).replace(":", "").replace("-", ""))
    except Exception:
        pass
    import uuid
    mac_int = uuid.getnode()
    print("  [!] 警告：未能定位 WLAN 网卡，uuid.getnode() 可能取到蓝牙/有线 MAC，配网大概率失败")
    return mac_int.to_bytes(6, 'big')


def get_local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
    except Exception:
        ip = "127.0.0.1"
    finally:
        s.close()
    return ip


def build_tlv(tag, value):
    return bytes([tag, len(value)]) + value


def generate_key(mac, pin, random4):
    """frida 实测确认：key=buffer(含 name), msg=md5_digest，顺序不能反。"""
    buffer = bytearray()
    buffer += mac
    buffer += pin.encode('utf-8')
    buffer += MCAST_UDP_BUFFER.encode('utf-8')
    buffer += random4
    md5_digest = hashlib.md5(bytes(buffer)).digest()
    buffer += NAME.encode('utf-8')
    return hmac.new(bytes(buffer), md5_digest, hashlib.sha1).digest()[:16]


def build_profile(ssid, password, ip_int):
    """⚠️ 仅源码推断，未与 App 真实密文对照。顺序 SSID -> PWD -> IP。"""
    return (build_tlv(TAG_SSID, ssid.encode('utf-8')) +
            build_tlv(TAG_PASSWORD, password.encode('utf-8')) +
            build_tlv(TAG_IP, struct.pack("<I", ip_int)))


def encrypt_profile(plain, key):
    """AES-KW (RFC 3394)，复刻 Crypt.AESWrap + DefaultKeyIV=0xA6x8。"""
    pad_len = 16 - (len(plain) % 16)
    padded = plain + bytes([pad_len]) * pad_len
    return aes_key_wrap(key, padded)


def load_replay(path):
    """从 pcap 提取 (目的IP, 目的端口, 载荷长度) 序列。

    支持 EN10MB(1) / LINUX_SLL(113, tcpdump -i any) / LINUX_SLL2(276) / RAW(101)。
    只保留发往 18864 的 UDP 包；一轮包数随凭据长度变化，由 replay_rounds() 自动检测。
    """
    data = open(path, 'rb').read()
    magic = data[:4]
    if magic == b'\xd4\xc3\xb2\xa1':
        endian = '<'
    elif magic == b'\xa1\xb2\xc3\xd4':
        endian = '>'
    else:
        raise ValueError('非经典 pcap 格式')
    network = struct.unpack(endian + 'I', data[20:24])[0]
    loff = {1: 14, 113: 16, 276: 20, 101: 0}.get(network)
    if loff is None:
        raise ValueError('不支持的链路层 linktype=%d' % network)

    off, out = 24, []
    while off + 16 <= len(data):
        _ts, _us, caplen, _wire = struct.unpack(endian + 'IIII', data[off:off + 16])
        off += 16
        frame = data[off:off + caplen]
        off += caplen
        if len(frame) < loff + 20:
            continue
        if network == 1:
            proto, ip = frame[12:14], frame[14:]
        elif network == 113:
            proto, ip = frame[14:16], frame[16:]
        elif network == 276:
            proto, ip = frame[0:2], frame[20:]
        else:
            proto, ip = b'\x08\x00', frame
        if proto != b'\x08\x00':
            continue
        ihl = (ip[0] & 0x0f) * 4
        if len(ip) < ihl + 8 or ip[9] != 17:
            continue
        udp = ip[ihl:]
        sport, dport, ulen, _ck = struct.unpack('>HHHH', udp[:8])
        if dport != MCAST_PORT:
            continue
        plen = ulen - 8 if ulen >= 8 else 0
        dst = '.'.join(str(b) for b in ip[16:20])
        out.append((dst, dport, plen))
    return out


def replay_rounds(seq, n=None):
    """把长序列切成每轮；返回第一轮（各轮完全相同）。

    ⚠️ 2026-11-12 修：原硬编码 n=49 会截断真实凭据。
    实测一轮包数【随 SSID/密码长度变化】：
      <TEST_WIFI_SSID> / <TEST_WIFI_PASSWORD>            -> 49 包（i=0..48）
      <WIFI_SSID> / <WIFI_PASSWORD>   -> 65 包（i=0..64）
    两份 pcap 只有前 3 个目的 IP 相同，从第 4 个起全是随凭据变化的密文，
    硬切 49 会丢掉后 16 个密文包，插座必然解不开。
    现按目的 IP 第 2 段（= i，从 0 严格递增）自动检测一轮边界。
    """
    if not seq:
        return []
    if n is not None:
        return seq[:n]
    prev_i, round_len = -1, 0
    for dst, _port, _L in seq:
        try:
            i = int(dst.split('.')[1])
        except (ValueError, IndexError):
            break
        if i <= prev_i:          # 回到 0 或不再递增 = 下一轮开始
            break
        prev_i, round_len = i, round_len + 1
    if round_len == 0:
        round_len = min(len(seq), PKT_NUM)
    return seq[:round_len]


def send_round(sock, replay, cipher, mac, random4):
    """发一轮。

    replay 非空：严格重放 App 真实发包（推荐，不靠猜测），包数按 pcap 自动检测。
    replay 为空：按 pcap 结构推断（源/目的端口、PKT_NUM=49 包、载荷长度=i 对齐），
                但 b1/b2 由本脚本 AES-KW 密文填充 —— ⚠️ 未验证。
    """
    if replay:
        for dst, port, L in replay:
            try:
                sock.sendto(b'\x00' * L, (dst, port))
            except OSError as e:
                print(f'  [replay] 发送失败 {dst}: {e}')
            time.sleep(SEND_INTERVAL)
        return

    for i in range(PKT_NUM):
        b2 = cipher[i % len(cipher)] if cipher else 0
        head = bytes([0x01, 0x00, 0x5e, i & 0xff, b2 & 0xff])
        b1 = checksum(head + b'\x00')
        ip = f'{MCAST_PREFIX}.{i & 0xff}.{b1 & 0xff}.{b2 & 0xff}'
        try:
            sock.sendto(b'\x00' * i, (ip, MCAST_PORT))
        except OSError as e:
            print(f'  [推断包{i}] 发送失败: {e}')
        time.sleep(SEND_INTERVAL)


def main():
    args = sys.argv[1:]
    replay_path = None
    if '--replay' in args:
        k = args.index('--replay')
        if k + 1 >= len(args):
            print('--replay 需要 pcap 路径')
            sys.exit(1)
        replay_path = args[k + 1]
        args = args[:k] + args[k + 2:]
    if len(args) < 2:
        print(__doc__)
        sys.exit(1)
    ssid, password = args[0], args[1]
    local_ip = args[2] if len(args) > 2 else get_local_ip()

    replay = []
    if replay_path:
        replay = replay_rounds(load_replay(replay_path))
        print(f'  ✅ --replay 已载入 App 真实发包序列：{len(replay)} 包/轮（来自 {replay_path}）')
        # ★ 2026-12-26 Shift Left：pcap 里的 SSID 是 native 加密的，换 WiFi 后重放必然
        #   白跑 100s 且的现象极难凭肉眼定位，故在发包前强制比对当前 WLAN SSID。
        try:
            out = subprocess.check_output(["netsh", "wlan", "show", "interfaces"],
                                          stderr=subprocess.DEVNULL).decode("gbk", "replace")
            cur_ssid = ""
            for line in out.splitlines():
                if "SSID" in line and ":" in line and "BSSID" not in line:
                    cur_ssid = line.split(":", 1)[1].strip()
                    break
            if cur_ssid and cur_ssid != ssid:
                print(f'  ❌ 当前 WLAN SSID="{cur_ssid}" ≠ pcap 凭据 SSID="{ssid}" → 重放必然失败')
                print(f'     → 按当前 SSID 重抓：python 抓分支真实发包.py wanqian "{cur_ssid}" "<密码>" 12')
                print(f'     → 或把路由器 2.4G SSID 改回 "{ssid}"')
                sys.exit(1)
            print(f'  ✅ SSID 前置校验通过：当前 WLAN="{cur_ssid}"')
        except SystemExit:
            raise
        except Exception as e:
            print(f'  ⚠️ SSID 前置校验跳过：{e}')
    elif not HAS_CRYPTO:
        print('缺少 cryptography 库，请安装或使用 --replay 模式')
        sys.exit(1)

    print('=' * 64)
    print('  瑞昱 SimpleConfig 配网（wanqian 分支）')
    print('  发包结构已按 App 真实 pcap 重写')
    print('=' * 64)
    print(f'  SSID      : {ssid}')
    print(f'  密码      : {password}')
    print(f'  本机 IP   : {local_ip}')
    print(f'  源/目的   : {SRC_PORT} -> {MCAST_PORT}')
    print(f'  每轮      : {len(replay) if replay else PKT_NUM} 包，239.<i>.<b1>.<b2>，载荷长度=i，间隔 {SEND_INTERVAL*1000:.0f} ms')
    print(f'  模式      : {"pcap 精确重放 ✅" if replay else "结构推断（密文未验证 ⚠️）"}')
    if not replay:
        mac = get_wifi_mac()
        random4 = os.urandom(4)
        key = generate_key(mac, DEFAULT_PIN, random4)
        plain = build_profile(ssid, password,
                              int.from_bytes(socket.inet_aton(local_ip), 'little'))
        cipher = encrypt_profile(plain, key)
        print(f'  WLAN MAC  : {mac.hex(":")}')
        print(f'  密文({len(cipher)}B): {cipher.hex()[:64]}...')
    else:
        cipher, mac, random4 = b'', b'', b''
        print('  ⚠️ 重放模式：包内容来自 pcap，与命令行 SSID/密码参数无关；')
        print('     要配自己的 WiFi，请先用 抓分支真实发包.py 抓对应参数的包。')
    print('-' * 64)

    try:
        input('\n  >>> 插座通电、长按至蓝灯【持续快闪】后，按回车开始 <<<')
    except EOFError:
        print('\n  >>> 非交互/EOF：直接开始发包（请确保插座蓝灯已持续快闪）<<<', flush=True)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    except Exception:
        pass
    try:
        sock.bind((local_ip, SRC_PORT))   # pcap 证实源端口 8863
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                        socket.inet_aton(local_ip))
        print(f'  组播出口已绑定 WLAN: {local_ip}:{SRC_PORT}')
    except OSError as e:
        print(f'  [!] 绑定 {SRC_PORT} 失败: {e}，改用随机源端口')

    start, rounds = time.time(), 0
    try:
        while time.time() - start < TIMEOUT_MS / 1000:
            rounds += 1
            send_round(sock, replay, cipher, mac, random4)
            if rounds % 20 == 0:
                print(f'\r  [第{rounds}轮] 剩余 {int(TIMEOUT_MS/1000-(time.time()-start))}s ',
                      end='', flush=True)
    except KeyboardInterrupt:
        print('\n  用户中断')
    finally:
        sock.close()

    print(f'\n\n  结束：共 {rounds} 轮。')
    print('  观察蓝灯：快闪→慢闪/常亮/熄灭 = 成功；持续快闪 = 换下一条试单')
    print('  ⚠️ 若重放模式仍失败，说明插座不走 wanqian 分支，或环境层有问题（见章程第 5.1 节）')


if __name__ == '__main__':
    main()
