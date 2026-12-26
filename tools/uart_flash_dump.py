#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
uart_flash_dump.py — Realtek RTL8710AF (Ameba1 / amb1) UART 固件读取工具

帧格式 / 命令码 / 握手流程逐字节照搬 Realtek 官方开源实现：
  Ameba-AIoT/ameba-rtos : tools/ameba/Flash/base/rom_handler.py
                          tools/ameba/Flash/base/floader_handler.py
  (Copyright 2024 Realtek, Apache-2.0)，用 pyserial 重写为单文件、无其它依赖。

=========================== 先读这段，能省你半小时 ===========================
1. 这套 0xA5 帧协议出自【新一代】Ameba (RTL8710E/F、RTL8720E、8721Dx…)。
   RTL8710AF 属于【老 A 系列 amb1】，协议“同源但未实证”。
2. 完整 dump 需要一个能在 RTL8710AF 上运行的 flashloader 二进制 (--floader)。
   官方从未提供“读回”工具；我们手上目前没有这颗芯片的 flashloader。
3. 因此本脚本有两种模式：
   a) --mode probe : 链路嗅探 + ROM 握手探测，【不需要 flashloader】。
                     接好 4 根线就能跑，立刻回答：COM 口对不对 / 芯片活不活 /
                     是否进了下载模式 / 握手波特率是多少。
   b) --mode dump  : 完整分页读 flash 并落盘，【需要 --floader 指向兼容的 bin】。
4. probe 模式若啥也收不到，先查接线（CN3-1=GND / CN3-2=3.3V /
   CN3-7=TTL_RX / CN3-8=TTL_TX）和供电（TTL 的 3.3V 电流可能不够）。
5. dump 模式若握手失败，不要改脚本硬猜 —— 把 probe 的日志发回来分析。
============================================================================

用法：
  python uart_flash_dump.py --list                          # 列出串口
  python uart_flash_dump.py --selftest                      # 自测帧构造（不碰硬件）
  python uart_flash_dump.py --mode probe                    # 自动扫所有串口+波特率嗅探
  python uart_flash_dump.py --mode probe --port COM5        # 指定串口嗅探
  python uart_flash_dump.py --mode dump --port COM5 \
       --floader flashloader_8710af.bin -o rtl8710af_dump.bin

常用可选参数：--baud 115200 --start 0 --size 0x100000 --page 256
              --floader-addr 0x10000000 --sniff-seconds 6 --verbose
"""

import argparse
import os
import sys
import time
from datetime import datetime

try:
    import serial
    from serial.tools import list_ports as _serial_ports
except ImportError:
    print("[错误] 缺少 pyserial，请先运行: python -m pip install pyserial")
    sys.exit(2)

# =============================================================================
# 1. 协议常量 —— 来源：Realtek 官方源码，勿凭感觉改
# =============================================================================
SOF = 0xA5                  # 帧起始 (floader 层)

# ROM 层（下载模式引导，单字节 XMODEM 风格）
STX = 0x02                  # 数据帧
EOT = 0x04                  # 传输结束
ROM_BAUDSET = 0x05          # ROM 握手：波特率索引
ACK = 0x06
BAUDCHK = 0x07              # 波特率切换确认
NAK = 0x15                  # ROM 在下载模式每 50ms 发一次
CAN = 0x18
ESC = 0x1B

# floader 层命令码
CMD_BAUDSET = 0x81          # 注意：与 ROM 层的 0x05 不是一回事
CMD_QUERY = 0x02
CMD_CONFIG = 0x83
CMD_WRITE = 0x84
CMD_READ = 0x05
CMD_CHKSM = 0x06
CMD_SENSE = 0x07
CMD_NEXTOP = 0x08
ACK_BUF_EMPTY = 0xB0
ACK_BUF_FULL = 0xB1

MEM_RAM = 0
MEM_NOR = 1
MEM_NAND = 2

# ROM 内建波特率表索引（rom_handler.get_baudrate_idx）
BAUDRATE_INDEX = {
    110: 0, 300: 1, 600: 2, 1200: 3, 2400: 4, 4800: 5, 9600: 6,
    14400: 7, 19200: 8, 28800: 9, 38400: 10, 57600: 11, 76800: 12,
    115200: 13, 128000: 14, 153600: 15, 230400: 16, 380400: 17,
    460800: 18, 500000: 19, 921600: 20, 1000000: 21, 1382400: 22,
    1444400: 23, 1500000: 24, 1843200: 25, 2000000: 26, 2100000: 27,
    2764800: 28, 3000000: 29, 3250000: 30, 3692300: 31, 3750000: 32,
    4000000: 33, 6000000: 34,
}
# QUERY 响应中 WiFi MAC 的偏移（相对 payload 中的 opcode 之后）
QUERY_MAC_OFFSET = 71
# 探测时优先尝试的波特率（老 A 系列 log UART 常见 38400 / 115200）
PROBE_BAUDS = [115200, 38400, 921600, 57600, 230400, 1500000]


# =============================================================================
# 2. 帧构造与解析（与官方 _build_frame / _build_stx 一致）
# =============================================================================
def build_frame(payload: bytes) -> bytes:
    """[SOF][lenL][lenH][lenL^lenH] + payload + [sum(payload)&0xFF]"""
    length = len(payload)
    lo, hi = length & 0xFF, (length >> 8) & 0xFF
    return bytes([SOF, lo, hi, lo ^ hi]) + bytes(payload) + bytes([sum(payload) & 0xFF])


def build_stx(packet_no: int, address: int, data: bytes) -> bytes:
    """ROM 下载 flashloader 用：[STX][no][~no][addr 4B LE] + data + checksum"""
    head = bytes([STX, packet_no & 0xFF, (~packet_no) & 0xFF]) + \
           (address & 0xFFFFFFFF).to_bytes(4, "little")
    return head + bytes(data) + bytes([(sum(head[3:]) + sum(data)) & 0xFF])


def hexdump(data: bytes, max_lines: int = 8) -> str:
    if not data:
        return "(空)"
    out = []
    for i in range(0, min(len(data), max_lines * 16), 16):
        chunk = data[i:i + 16]
        hx = " ".join(f"{b:02X}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        out.append(f"  {i:04X}  {hx:<47}  {asc}")
    if len(data) > max_lines * 16:
        out.append(f"  ... 共 {len(data)} 字节")
    return "\n".join(out)


# =============================================================================
# 3. 串口封装
# =============================================================================
class Link:
    def __init__(self, port: str, baud: int, timeout: float = 0.2):
        self.ser = serial.Serial(
            port=port, baudrate=baud, bytesize=serial.EIGHTBITS,
            parity=serial.PARITY_NONE, stopbits=serial.STOPBITS_ONE,
            timeout=timeout, write_timeout=2.0,
        )
        # 源码在 Windows 上不改 DTR/RTS；这里保持默认，避免误触发复位电路
        self.port, self.baud = port, baud

    def close(self):
        try:
            self.ser.close()
        except Exception:
            pass

    def write(self, data: bytes):
        self.ser.write(bytes(data))

    def read_exact(self, size: int, timeout: float):
        """读满 size 字节；超时返回 (False, 已收到的部分)。"""
        buf = bytearray()
        end = time.monotonic() + timeout
        while len(buf) < size:
            left = end - time.monotonic()
            if left <= 0:
                return False, bytes(buf)
            self.ser.timeout = min(left, 0.2)
            chunk = self.ser.read(size - len(buf))
            if chunk:
                buf.extend(chunk)
            else:
                time.sleep(0.001)
        return True, bytes(buf)

    def drain(self, seconds: float = 0.0) -> bytes:
        """读空当前缓冲；seconds>0 时先监听这么久。"""
        if seconds > 0:
            end = time.monotonic() + seconds
            while time.monotonic() < end:
                n = self.ser.in_waiting
                if n:
                    time.sleep(0.02)
                    continue
                time.sleep(0.01)
        n = self.ser.in_waiting
        return self.ser.read(n) if n else b""

    def flush(self):
        self.ser.reset_input_buffer()
        self.ser.reset_output_buffer()


# =============================================================================
# 4. floader 层：请求 / 应答
# =============================================================================
def send_request(link: Link, payload: bytes, timeout: float = 2.0,
                 retries: int = 3, verbose: bool = False):
    """发送 A5 帧并解析同步响应，返回 (ok, payload_without_checksum)。
    响应格式： [SOF][lenL][lenH][xor] + [opcode][data...][checksum]"""
    frame = build_frame(payload)
    last = b""
    for attempt in range(1, retries + 1):
        link.flush()
        link.write(frame)
        ok, first = link.read_exact(1, timeout)
        if not ok:
            last = b"<timeout>"
            if verbose:
                print(f"    [重试 {attempt}/{retries}] 无响应")
            continue
        if first[0] == SOF:
            ok, hdr = link.read_exact(3, timeout)
            if not ok:
                last = b"<header incomplete>"
                continue
            lo, hi, xr = hdr
            if xr != (lo ^ hi):
                last = hdr
                if verbose:
                    print(f"    [重试 {attempt}/{retries}] 帧长校验错 {hdr.hex()}")
                continue
            plen = (hi << 8) | lo
            ok, body = link.read_exact(plen + 1, timeout)
            if not ok:
                last = b"<body incomplete>"
                continue
            data, cks = body[:-1], body[-1]
            if (sum(data) & 0xFF) != cks:
                last = body
                if verbose:
                    print(f"    [重试 {attempt}/{retries}] 校验和错")
                continue
            return True, data
        if first[0] in (ACK_BUF_FULL, ACK_BUF_EMPTY):
            last = first
            time.sleep(0.05)
            continue
        if first[0] >= 0xE0:            # 设备负应答
            return False, first
        last = first
        if verbose:
            print(f"    [重试 {attempt}/{retries}] 意外响应 0x{first[0]:02X}")
        time.sleep(0.05)
    return False, last


def floader_sense(link: Link, verbose=False) -> bool:
    ok, resp = send_request(link, bytes([CMD_SENSE]), timeout=1.0, retries=3, verbose=verbose)
    return ok and len(resp) >= 1 and resp[0] == CMD_SENSE


def floader_query(link: Link, verbose=True):
    """读设备信息；成功返回 dict（含 MAC / flash 容量 / 页大小）。"""
    ok, resp = send_request(link, bytes([CMD_QUERY]), timeout=3.0, retries=3, verbose=verbose)
    if not ok or len(resp) < QUERY_MAC_OFFSET + 7 or resp[0] != CMD_QUERY:
        return None
    def u16(o): return resp[o + 1] | (resp[o + 2] << 8)
    def u32(o): return (resp[o + 1] | (resp[o + 2] << 8) |
                        (resp[o + 3] << 16) | (resp[o + 4] << 24))
    mac = resp[QUERY_MAC_OFFSET + 1:QUERY_MAC_OFFSET + 7]
    info = {
        "did": u16(0), "cmd_ver": u16(4),
        "mac": ":".join(f"{b:02X}" for b in mac),
        "flash_mid": resp[8], "flash_did": u16(8),
        "flash_model": resp[23:43].split(b"\x00")[0].decode("ascii", "replace"),
        "page_size": u32(42),
        "capacity": u32(61),
        "memory_type": resp[7],
    }
    return info


def floader_read(link: Link, mem_type: int, addr: int, size: int,
                 timeout: float = 3.0, retries: int = 3, verbose=False):
    """READ 0x05：payload = 05 + mem + addr(4 LE) + size(4 LE)"""
    payload = bytes([CMD_READ, mem_type & 0xFF]) + \
              (addr & 0xFFFFFFFF).to_bytes(4, "little") + \
              (size & 0xFFFFFFFF).to_bytes(4, "little")
    ok, resp = send_request(link, payload, timeout=timeout, retries=retries, verbose=verbose)
    if ok and resp and resp[0] == CMD_READ:
        return bytes(resp[1:1 + size])
    return None


# =============================================================================
# 5. ROM 层：探测 / 握手 / 传 flashloader
# =============================================================================
def rom_uartburn(link: Link, verbose=False) -> bool:
    """软件进下载模式：在 LOGUART 发 `reboot uartburn`。
    来源：Realtek 英文论坛 forum.amebaiot.com/t/.../42 — ROM 级支持，空片也响应；
    内部 = BKUP_Set(0, BIT_UARTBURN_BOOT); NVIC_SystemReset()。
    ⚠️ 该帖针对 RTL8721D(new)，8710AF(old A) 是否支持未实证，试了不亏（无副作用）。"""
    print("  [ROM] 尝试软件进下载模式：发送 'reboot uartburn' ...")
    for i in range(2):
        link.write(b"reboot uartburn\r\n")
        time.sleep(0.3)
        got = link.drain(1.5)
        if got and verbose:
            print(f"    回应：\n{hexdump(got)}")
        if NAK in got:
            print("  [ROM] ★ 收到 NAK —— reboot uartburn 生效，已进下载模式！")
            return True
    print("  [ROM] reboot uartburn 未见 NAK（老 A 系列可能不支持，需硬件短接 LOGUART Tx→GND）")
    return False


def rom_wait_nak(link: Link, seconds: float, verbose=False) -> bool:
    """下载模式下 ROM 每 ~50ms 发 0x15(NAK)。"""
    end = time.monotonic() + seconds
    seen = bytearray()
    while time.monotonic() < end:
        ok, ch = link.read_exact(1, 0.05)
        if ok and ch[0] == NAK:
            if verbose:
                print(f"  [ROM] 收到 NAK（下载模式活动），前置日志 {len(seen)}B")
            return True
        if ok:
            seen.extend(ch)
            if len(seen) > 4096:
                break
    if seen and verbose:
        print(f"  [ROM] 未收到 NAK，收到 {len(seen)}B：\n{hexdump(bytes(seen))}")
    return False


def rom_handshake(link: Link, target_baud: int, verbose=False) -> bool:
    """NAK → BAUDSET[index] → ACK → 切波特率 → BAUDCHK → ACK"""
    idx = BAUDRATE_INDEX.get(target_baud)
    if idx is None:
        print(f"[错误] 波特率 {target_baud} 不在 ROM 内建表中，请用表内的值。")
        return False
    link.write(bytes([ROM_BAUDSET, idx]))
    ok, r = link.read_exact(1, 0.5)
    if not ok or r[0] != ACK:
        print(f"  [ROM] BAUDSET 失败（回应 {r.hex() or '超时'}）")
        return False
    if verbose:
        print(f"  [ROM] BAUDSET ACK (index={idx})")
    if target_baud != link.baud:
        time.sleep(0.02)
        link.ser.baudrate = target_baud
        link.baud = target_baud
        time.sleep(0.05)
    # BAUDCHK 轮询
    end = time.monotonic() + 1.0
    while time.monotonic() < end:
        link.flush()
        link.write(bytes([BAUDCHK]))
        ok, r = link.read_exact(1, 0.05)
        if ok and r[0] == ACK:
            if verbose:
                print(f"  [ROM] BAUDCHK ACK @ {target_baud}")
            return True
        time.sleep(0.01)
    print("  [ROM] BAUDCHK 未确认")
    return False


def rom_download_floader(link: Link, path: str, load_addr: int,
                         page: int = 1024, verbose=False) -> bool:
    """把 flashloader 二进制以 STX 帧分块送进 RAM，最后 EOT 启动它。"""
    data = open(path, "rb").read()
    if not data:
        print("[错误] flashloader 文件是空的。")
        return False
    if len(data) > 1024 * 1024:
        print("[错误] flashloader 超过 1MB。")
        return False
    # 源码会把 4 字节目标波特率追加到 floader 内容后面
    data += link.baud.to_bytes(4, "little")
    pad = (-len(data)) % page
    data += b"\x00" * pad
    print(f"  [ROM] 下载 flashloader {len(data)}B → 0x{load_addr:08X}, {page}B/帧 ...")
    pkt = 1
    for off in range(0, len(data), page):
        frame = build_stx(pkt, load_addr + off, data[off:off + page])
        link.flush()
        link.write(frame)
        ok, r = link.read_exact(1, 1.0)
        if not ok or r[0] != ACK:
            print(f"  [ROM] STX #{pkt} 失败（0x{r.hex() or '超时'}），addr=0x{load_addr + off:08X}")
            return False
        if verbose and (pkt % 16 == 0):
            print(f"    ... 已传 {pkt} 帧")
        pkt += 1
    link.write(bytes([EOT]))
    ok, r = link.read_exact(1, 1.0)
    if not ok or r[0] != ACK:
        print(f"  [ROM] EOT 无 ACK（0x{r.hex() or '超时'}）——部分芯片不回，继续尝试握手")
    return True


# =============================================================================
# 6. 模式实现
# =============================================================================
def list_ports():
    print("=== 当前串口 ===")
    found = False
    for p in sorted(_serial_ports.comports(), key=lambda x: x.device):
        found = True
        print(f"  {p.device:<10}  {p.description}  [{p.hwid}]")
    if not found:
        print("  (无 —— TTL 还没插上？)")


def self_test():
    print("=== 协议帧自测（纯计算，不碰串口）===")
    f = build_frame(bytes([CMD_SENSE]))
    assert f == bytes.fromhex("A50100010707"), f.hex()
    print(f"  SENSE 帧        : {f.hex().upper()}  ✓")

    req = bytes([CMD_READ, MEM_NOR]) + (0x08000000).to_bytes(4, "little") + (0x100).to_bytes(4, "little")
    f = build_frame(req)
    # payload 10B = 05 + mem + addr(4) + size(4)；档案里曾误记为 9B
    assert f == bytes.fromhex("A50A000A050100000008000100000F"), f.hex()
    print(f"  READ 256B 帧     : {f.hex().upper()}  ✓")

    stx = build_stx(1, 0x10000000, b"\xAA\xBB")
    # addr 0x10000000 小端 = 00 00 00 10（4 字节），不是 5 字节
    assert stx == bytes.fromhex("0201FE00000010AABB75"), stx.hex()
    print(f"  STX #1 帧        : {stx.hex().upper()}  ✓")
    print("  全部通过 —— 帧构造代码与官方源码一致。\n")


def do_probe(args):
    ports = [args.port] if args.port else [p.device for p in _serial_ports.comports()]
    if not ports:
        print("[错误] 找不到任何串口。插上 TTL 后再试，或用 --port COMx 指定。")
        return
    print(f"=== 嗅探模式：{len(ports)} 个串口 × {len(PROBE_BAUDS)} 个波特率 ===")
    if args.wake:
        print("主动唤醒：每个波特率先听自发日志，再发 'reboot uartburn' 骗芯片进下载模式。")
        print("  （此命令会让插座重启一下，请确认没接重要负载）")
    else:
        print("被动监听：只听不发；请按复位键或重新上电。")
    print()
    hits = []
    for port in ports:
        for baud in PROBE_BAUDS:
            print(f"--- {port} @ {baud} ---")
            try:
                link = Link(port, baud)
            except Exception as e:
                print(f"  打不开：{e}")
                break
            try:
                # 阶段 1：被动听（启动日志 / 已在下载模式的 NAK）
                raw = link.drain(args.sniff_seconds)
                # 阶段 2：主动发唤醒命令，逼正常态芯片重启进下载模式
                wake = b""
                if args.wake:
                    for i in range(2):
                        link.write(b"reboot uartburn\r\n")
                        time.sleep(0.3)
                        wake += link.drain(args.sniff_seconds)
                all_raw = raw + wake
            finally:
                link.close()
            if not all_raw:
                print("  静默（无数据）—— 供电 / 接线 / 下载模式三者尚未区分，见末尾清单")
                continue
            tag = " [含主动唤醒回应]" if wake else ""
            print(f"  收到 {len(all_raw)}B{tag}：\n{hexdump(all_raw)}")
            if NAK in all_raw:
                print("  ★★★ 发现 ROM NAK —— 芯片活着、接线通、已进下载模式！")
                hits.append((port, baud))
            elif b"#" in all_raw:
                print("  · 看到 '#' —— 正常 APP shell，还没进下载模式。")
            elif SOF in all_raw:
                print("  · 看到 0xA5 帧头 —— floader 可能已在运行。")
            else:
                print("  · 收到字节但非协议帧，看上面 hexdump 判断是否为启动日志。")
    print(f"\n=== 嗅探结束，命中 {len(hits)} 处 ===")
    for p, b in hits:
        print(f"  {p} @ {b}  ← ROM 下载模式")
    if not hits:
        print("\n全静默的排查清单（用万用表逐项证伪，勿凭猜测）：")
        print("  1. 供电电压：量 CN3-2（\"9\"）对 CN3-1（\"10\"），带载须 3.2~3.4V。")
        print("     若为 0V → 5V 源/MP1584 输入或 EN 脚问题；若 <3.0V → 供电被拉垮。")
        print("     外部 3.3V 稳压方案下，TTL 的 3.3V 针脚必须悬空。")
        print("  2. 串口交叉：CN3-7（\"4\"）=模组Tx→TTL_RX；CN3-8（\"3\"）=模组Rx→TTL_TX；")
        print("     TTL_GND、稳压模块 GND、CN3-1（\"10\"）三点共地。")
        print("  3. 进下载模式：先碰住 Tx 信号线→GND（供电 GND 不动），")
        print("     保持碰住再上电/复位，然后松开；顺序反了无效。")
        print("  4. 若以上全对仍静默 → 怀疑 LOGUART 经 R6/R7/R8/R9 映射到 GPIO，")
        print("     或 CN3-7/8 非 LOGUART；需查原理图/飞线芯片裸脚，勿继续盲试。")


def do_watch(args):
    """持续实时监听：先开监听，用户再动硬件，避免错过上电瞬间。"""
    port = args.port or "COM7"
    bauds = PROBE_BAUDS if args.rotate_baud else [args.baud]
    duration = args.watch_seconds
    dwell = args.rotate_sec if args.rotate_baud else 0
    print(f"=== 实时监听 {port} @ {'/'.join(map(str, bauds))}，持续 {duration:.0f}s（Ctrl+C 提前结束）===")
    print("【当前方案：拉低 你数的 2 号孔 MODE_SEL；供电 GND 全程不动、USB TTL 常插】")
    print("  1) 只拔 MP1584 的 5V 正极 → 用导线把 2 号孔(CN3-9=MODE_SEL) 与 CP 排 GND 短接，按住")
    print("  2) 保持短接，把 5V 正极插回 MP1584 → 等约 1 秒 → 断开短接")
    print("收到 0x15(NAK)=已进 ROM 下载模式；收到任意字节=UART 物理链路通。\n")
    link = None
    cur_baud = None
    total = bytearray()
    nak_count = 0
    t0 = time.monotonic()
    try:
        while time.monotonic() - t0 < duration:
            el = time.monotonic() - t0
            want = bauds[int(el // dwell) % len(bauds)] if dwell else bauds[0]
            if want != cur_baud:
                if link:
                    link.close()
                link = Link(port, want, timeout=0.1)
                cur_baud = want
                if dwell:
                    print(f"  [{el:6.2f}s] 切换到 {want} bps", flush=True)
            n = link.ser.in_waiting
            if n:
                chunk = link.ser.read(n)
                if chunk:
                    total.extend(chunk)
                    nak_here = chunk.count(NAK)
                    nak_count += nak_here
                    tag = f" [NAK×{nak_here}]" if nak_here else ""
                    print(f"[{el:6.2f}s @{cur_baud}] 收到 {len(chunk)}B{tag}: {chunk.hex(' ')[:160]}", flush=True)
            else:
                time.sleep(0.02)
    except KeyboardInterrupt:
        print("\n（用户提前结束监听）")
    finally:
        if link:
            link.close()
    print(f"\n=== 监听结束：共 {len(total)}B，其中 NAK(0x15) {nak_count} 次 ===")
    if nak_count:
        print("★ 已确认进入 ROM 下载模式，且 UART Tx→TTL RX 链路通！")
    elif total:
        print("· UART 链路通但未进 ROM 模式（可能是正常固件日志或波特率不对）。")
    else:
        print("· 全程 0 字节：供电 / Tx 线 / LOGUART 引脚三者仍未区分，需万用表定位。")


def do_dump(args):
    if not args.floader or not os.path.exists(args.floader):
        print("[错误] dump 模式必须给 --floader 指向 flashloader 二进制。")
        print("       目前我们手上还没有 RTL8710AF 可用的 flashloader ——")
        print("       先用 --mode probe 确认链路，再解决 flashloader 来源。")
        return
    start = args.start
    size = args.size
    page = args.page
    print(f"=== dump 模式：{args.port} @ {args.baud} ===")
    link = Link(args.port, args.baud)
    try:
        print("[1/4] 进入下载模式 ...")
        in_dl = rom_wait_nak(link, 2.0, args.verbose)
        if not in_dl and args.uartburn:
            in_dl = rom_uartburn(link, args.verbose)
        if not in_dl:
            print("  还没进下载模式，再等 6 秒（可现在按复位键 / 重新上电）...")
            in_dl = rom_wait_nak(link, 6.0, args.verbose)
        if not in_dl:
            print("[失败] 没等到 NAK。回退：先用 --mode probe 查接线与供电；")
            print("       或硬件短接 LOGUART Tx 到 GND 再上电。")
            return
        print("[2/4] ROM 握手 (BAUDSET / BAUDCHK) ...")
        if not rom_handshake(link, args.baud, args.verbose):
            return
        print("[3/4] 下载 flashloader 到 RAM ...")
        if not rom_download_floader(link, args.floader, args.floader_addr, page, args.verbose):
            return
        time.sleep(0.3)
        print("[4/4] SENSE / QUERY / READ ...")
        if not floader_sense(link, args.verbose):
            print("[失败] flashloader 没起来。多半是 bin 与芯片不匹配。")
            return
        info = floader_query(link, verbose=True)
        if info:
            print(f"  设备信息：DID=0x{info['did']:04X} MAC={info['mac']}")
            print(f"  flash={info['flash_model']} 容量={info['capacity'] // 1024}KB "
                  f"页={info['page_size']}B  mem_type={info['memory_type']}")
            if info["capacity"] and size == 0x100000 and info["capacity"] < size:
                size = info["capacity"]
        else:
            print("  [警告] QUERY 失败，继续按参数读，但无法用 MAC 验证芯片。")
        mem = args.mem_type
        print(f"  目标存储：mem_type={mem}（0=RAM 1=NOR 2=NAND；8710AF 板载 1MB NOR 用默认 1）")
        out = args.output or f"rtl8710af_dump_{datetime.now():%Y%m%d_%H%M%S}.bin"
        f = open(out, "wb")
        print(f"  输出：{out}  start=0x{start:X} size=0x{size:X} page={page}")
        t0 = time.monotonic()
        try:
            for off in range(0, size, page):
                addr = start + off
                n = min(page, size - off)
                data = floader_read(link, mem, addr, n, timeout=4.0, retries=3, verbose=args.verbose)
                if data is None or len(data) < n:
                    print(f"  [失败] 0x{addr:08X} 读不出（返回 {len(data) if data else 0}B）——已保存前面的部分。")
                    return
                f.write(data)
                f.flush()
                if off % (page * 16) == 0:
                    done = off + n
                    print(f"  {done * 100 // size:3d}%  0x{addr:08X}  {done // 1024}KB  "
                          f"{(time.monotonic() - t0):.1f}s")
        finally:
            f.close()
        print(f"  完成：{os.path.getsize(out)} 字节 → {out}")
    finally:
        link.close()


def main():
    ap = argparse.ArgumentParser(description="RTL8710AF UART 固件读取（Realtek 官方协议实现）")
    ap.add_argument("--mode", choices=["probe", "watch", "dump"], default="probe",
                    help="probe=嗅探链路；watch=先开监听再做硬件进模式动作；dump=读固件")
    ap.add_argument("--list", action="store_true", help="列出串口后退出")
    ap.add_argument("--selftest", action="store_true", help="自测帧构造，不碰硬件")
    ap.add_argument("--port", help="串口号，如 COM5；不填则自动扫全部")
    ap.add_argument("--baud", type=int, default=115200, help="目标波特率（默认 115200）")
    ap.add_argument("--uartburn", action="store_true",
                    help="进下载模式时先发 'reboot uartburn' 软件命令（论坛实证，8710AF 未验证）")
    ap.add_argument("--sniff-seconds", type=float, default=2.0, help="probe 每个波特率单次监听秒数")
    ap.add_argument("--watch-seconds", type=float, default=60.0, help="watch 模式持续监听秒数")
    ap.add_argument("--rotate-baud", action="store_true", help="watch 模式按 --rotate-sec 轮扫 PROBE_BAUDS")
    ap.add_argument("--rotate-sec", type=float, default=1.0, help="watch 轮速每档停留秒数")
    ap.add_argument("--no-wake", action="store_true",
                    help="probe 时不发 reboot uartburn（默认会发，主动唤醒下载模式）")
    ap.add_argument("--floader", help="flashloader 二进制路径（dump 模式必需）")
    ap.add_argument("--floader-addr", type=lambda x: int(x, 0), default=0x10000000,
                    help="flashloader 载入 RAM 的地址（默认 0x10000000，需按芯片确认）")
    ap.add_argument("--start", type=lambda x: int(x, 0), default=0, help="读起始地址（默认 0）")
    ap.add_argument("--size", type=lambda x: int(x, 0), default=0x100000, help="读长度（默认 1MB）")
    ap.add_argument("--page", type=lambda x: int(x, 0), default=256, help="每帧读取字节数（默认 256）")
    ap.add_argument("--mem-type", type=lambda x: int(x, 0), default=1, choices=[0, 1, 2],
                    help="READ 目标：0=RAM 1=NOR 2=NAND（默认 1，8710AF 是 NOR）")
    ap.add_argument("-o", "--output", help="dump 输出文件")
    ap.add_argument("-v", "--verbose", action="store_true", help="打印每帧细节")
    args = ap.parse_args()

    if args.list:
        list_ports()
        return
    if args.selftest:
        self_test()
        return
    args.wake = not args.no_wake
    if args.mode == "probe":
        do_probe(args)
    elif args.mode == "watch":
        do_watch(args)
    else:
        do_dump(args)


if __name__ == "__main__":
    main()
