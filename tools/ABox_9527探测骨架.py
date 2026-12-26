#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ABox 9527 局域网本地通道 —— 组包/探测骨架（只读优先，绝不下发开关指令）
=====================================================================
本轮（2026-11-12）已完成 IDA 9.5 静态提取 + 离线解密实证，成果已固化到本文件：

【实证结论 · apk_reverse/abox_keys_report.txt / abox_decrypt_report.txt】
  ASE128_KEY @0x628b = b"AmazingBOXMEMBER"            (16B ASCII)
  ASE128_IV  @0x627b = 00080001010800010307090a050c0503 (16B 二进制)
  加密：encodeHeaderAndDatas 保留前 4B magic(11 1d 1e 1f) 明文，
        其余帧体零填充到 16 倍数后 AES-128-CBC(KEY, IV) 加密。
  实证：用上述 KEY/IV 解密 T2 抓到的 132B 真实帧，明文命中 5 个已知 TLV 特征
        (MAC 6B / MAC 字符串 / USER / serverIp 4B / serverIp 字符串)，
        且 plain[0]=0x01(version)、plain[10..15]=a433d1014846(MAC)。

【还原出的帧结构（帧偏移 = 明文偏移 + 4，前 4B 为明文 magic）】
  frame[0..3]    11 1d 1e 1f          magic（明文，不参与加密）
  frame[4]       01                   version/flag
  frame[5..12]   time() 8B            （实测 dfcdf46a00000000）
  frame[13]      00                   deviceType 低位
  frame[14..19]  a4 33 d1 01 48 46    MAC 6B
  frame[20..29]  00*10                零
  frame[30..43]  2e3e4e5e6e7e + e7e6e5e4e3e2e1e0 + 00  SDK 常量区(14B)
  frame[44..57]  00*14                零
  frame[58]      FE                   abPackRawData 子帧 magic
  frame[59..60]  00 37                dataLen=55（大端）
  frame[61]      01                   cmd0  ← setRoute 实测值
  frame[62]      02                   cmd1  ← setRoute 实测值
  frame[63]      00
  frame[64]      02
  frame[65..119] 55B TLV             00 04 05 c0a803ec 01 02 03 1c19 0212 0c
                                      "<PLUG_MAC_1>" 03 05 0c "USER"
                                      04 0e 0c "<HOST_IP>"
  frame[120..127] 00*8 + 51 c9 00 00  尾部 8B + 未知校验/长度字段(4B)
  → 明文帧体 128B（零填充），密文 128B，总帧 132B。

【on/off 命令字：不存在，如实说明】
  本机 App 的开关走云端 1112（inst="1"→OFF / "0"→ON），
  ABSocketRequest 在这台设备上唯一调用点是 ABSimpleConfig.startRouteID()
  （setRoute, cmd0=1/cmd1=2, 端口 9527），用途是配网后指派云端地址，不是开关。
  → libABIoTSDK.so 里没有 on/off 的 cmd0/cmd1，Java/native 层均无。
  → 本骨架不含、也不接受任何 on/off 命令字。

【本脚本模式】
  --mode verify  : 【纯本地·零发包】用明文模板重新加密，与真实 132B 帧逐字节比对，
                    验证组包/加密逻辑正确。本轮可直接跑。
  --mode listen  : 【默认·零发包】被动监听 UDP 9527（组播+单播），抓包并解析。
  --mode probe   : 【禁发开关】仅重放已验证的 setRoute 帧（不含 on/off）。
                    需 --allow-send + 交互输入 YES 双护栏；默认拒绝执行。
  --mode decrypt : 【纯本地】解密任意 9527 帧 hex，打印明文帧结构。

安全约定（硬约束）：
  1. 任何模式都不包含 on/off 命令字，不得用于下发真实开关。
  2. build_abox_frame 的 cmd0/cmd1 白名单仅允许 (1,2)=setRoute。
  3. probe 默认不发；即使放开也只重放已验证帧，且需二次交互确认。
  4. 真正的「发探测帧 / 空载 / 真实 on/off」是后续步骤，各自需用户重新拍板。
"""
import socket, struct, sys, time, argparse, os

# ---------------------------------------------------------------- 实证常量
PLUG_IP = "<PLUG_IP_1>"
PLUG_MAC = bytes.fromhex("a433d1014846")   # <PLUG_MAC_1>
LOCAL_IP = "<HOST_IP>"
MC_ADDR = "239.5.2.7"
MC_PORT = 9527

KEY = b"AmazingBOXMEMBER"                                # IDA: ASE128_KEY @0x628b
IV = bytes.fromhex("00080001010800010307090a050c0503")    # IDA: ASE128_IV  @0x627b
MAGIC = bytes.fromhex("111d1e1f")

# T2 抓到的真实 9527 帧（132B），来源 apk_reverse/setRoute帧_最新.txt
REAL_FRAME_HEX = (
    "111d1e1f863b15e36d237a6073d49c30bf2e5e9dbcff8195381d9d0323fe332b263"
    "6a05449069d08f1862f79280350a97b385817d0b294fa327f57609a0c8c29dccd92d3"
    "effb84dcb11f04b95294e27d9e825fc38b92d502198b126e346f13328387555a41a95"
    "5eaedb1719cf9ed521001936bb1aa177b50c15bea489699422a695b7bdd"
)
# 用 KEY/IV 解密 REAL_FRAME 得到的 128B 明文帧体（来源 abox_decrypt_report.txt）
PLAIN_BODY_HEX = (
    "01dfcdf46a0000000000a433d1014846000000000000000000002e3e4e5e6e7e"
    "e7e6e5e4e3e2e1e00000000000000000000000000000fe003701020002000405"
    "c0a803ec0102031c1902120c41343a33333a44313a30313a34383a343603050c55"
    "534552040e0c3139322e3136382e332e323336000000000000000051c90000"
)

# 允许的命令字白名单：目前仅 setRoute（不改变开关状态）
ALLOWED_CMDS = {(1, 2): "setRoute（指派云端地址，非开关）"}
FORBIDDEN_NOTE = "on/off 命令字在本 SDK/设备上不存在；开关走云端 1112"


# ---------------------------------------------------------------- 加密原语
def _aes_cbc_encrypt(body, key=KEY, iv=IV):
    """帧体(需16倍数) → AES-128-CBC 密文。"""
    assert len(body) % 16 == 0, "帧体长度必须是 16 的倍数"
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    e = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return e.update(body) + e.finalize()


def _aes_cbc_decrypt(body, key=KEY, iv=IV):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    d = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return d.update(body) + d.finalize()


def build_abox_frame(cmd0=1, cmd1=2, tlv=None, plain_body_hex=None):
    """
    构造合法 ABox 帧（纯函数，不发送）。

    优先用 plain_body_hex 原样重放（默认 = 实证解密出的 128B 明文帧体）；
    若传 tlv/cmd 则按还原结构改字段——但 ⚠️ 尾部校验字段(plain[124..127]=51c90000)
    含义未确认，改字段后设备是否接受未经验证，故默认禁止改字段。

    返回 (frame_bytes, 说明)。
    """
    if (cmd0, cmd1) not in ALLOWED_CMDS:
        raise ValueError("拒绝：cmd0=%d cmd1=%d 不在白名单。%s" % (cmd0, cmd1, FORBIDDEN_NOTE))

    if plain_body_hex is not None:
        body = bytes.fromhex(plain_body_hex)
    elif tlv is not None:
        # 以实证明文为模板，替换子帧长度 / cmd / TLV（校验字段沿用，未验证）
        body = bytearray(bytes.fromhex(PLAIN_BODY_HEX))
        body[54] = 0xFE
        body[55:57] = struct.pack(">H", len(tlv))
        body[57] = cmd0 & 0xFF
        body[58] = cmd1 & 0xFF
        body[61:61 + len(tlv)] = tlv
        body = bytes(body)
        # 长度变化会打断 16 对齐，此处仅保留接口，实际不建议使用
        if len(body) % 16:
            body += b"\x00" * (16 - len(body) % 16)
    else:
        body = bytes.fromhex(PLAIN_BODY_HEX)

    if len(body) % 16:
        body += b"\x00" * (16 - len(body) % 16)
    frame = MAGIC + _aes_cbc_encrypt(body)
    return frame, "cmd0=%d cmd1=%d (%s), 帧长=%d" % (cmd0, cmd1, ALLOWED_CMDS[(cmd0, cmd1)], len(frame))


def verify_self():
    """纯本地自验证：重建帧 vs 真实帧逐字节比对。零发包。"""
    real = bytes.fromhex(REAL_FRAME_HEX)
    rebuilt, desc = build_abox_frame()
    print("=== 本地自验证（零发包）===")
    print("真实帧长   : %d" % len(real))
    print("重建帧长   : %d  (%s)" % (len(rebuilt), desc))
    print("真实帧 hex : %s" % real.hex())
    print("重建帧 hex : %s" % rebuilt.hex())
    ok = rebuilt == real
    print("逐字节一致 : %s" % ("✅ 是 —— 组包/加密逻辑 100%% 复现真实帧" if ok else "❌ 否"))
    # 反向再验证一次解密
    back = _aes_cbc_decrypt(rebuilt[4:])
    print("重建帧再解密 == 明文模板 : %s" % (back == bytes.fromhex(PLAIN_BODY_HEX)))
    print("→ 结论：KEY/IV/帧结构已闭环实证，可用同一函数构造任意(白名单内)合法帧。")
    return ok


def decrypt_frame(hex_str):
    """纯本地：解密任意 9527 帧并打印明文结构。零发包。"""
    frame = bytes.fromhex(hex_str.strip())
    if frame[:4] != MAGIC:
        print("[!] 前4字节不是 111d1e1f，可能不是 ABox 帧")
    body = frame[4:]
    if len(body) % 16:
        print("[!] 密文长度 %d 非 16 倍数，补齐后再试" % len(body))
        body = body[:len(body) // 16 * 16]
    plain = _aes_cbc_decrypt(body)
    print("=== 解密结果（帧体 %d 字节）===" % len(plain))
    for i in range(0, len(plain), 16):
        ch = plain[i:i + 16]
        asc = "".join(chr(c) if 32 <= c < 127 else "." for c in ch)
        print("  +%03d  %-47s  |%s|" % (i, ch.hex(" "), asc))
    if len(plain) >= 65:
        print("  version   = 0x%02x" % plain[0])
        print("  time8     = %s" % plain[1:9].hex())
        print("  mac6      = %s" % plain[10:16].hex())
        print("  rawMagic  = 0x%02x  @+54" % plain[54])
        print("  dataLen   = %d  @+55..56" % struct.unpack(">H", plain[55:57])[0])
        print("  cmd0/cmd1 = %d / %d  @+57/+58" % (plain[57], plain[58]))
        print("  TLV start = %s..." % plain[61:71].hex())


# ---------------------------------------------------------------- 网络（默认不发）
def listen_9527(minutes=30):
    """被动监听 9527（组播+单播），不发任何包。最安全。"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", MC_PORT))
    mreq = struct.pack("4sl", socket.inet_aton(MC_ADDR), socket.INADDR_ANY)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        joined = True
    except Exception as e:
        joined = False
        print("[!] 加入组播失败(忽略): %s" % e)
    sock.settimeout(1.0)
    print("监听 9527 中（组播 joined=%s），按 Ctrl+C 提前结束，时长 %ds" % (joined, int(minutes * 60)))
    t0, cnt = time.time(), 0
    try:
        while time.time() - t0 < minutes * 60:
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            cnt += 1
            print("[%s] #%d 来自 %s:%d  长度=%d" % (time.strftime("%H:%M:%S"), cnt, addr[0], addr[1], len(data)))
            print("    hex: %s" % data.hex())
            if data[:4] == MAGIC and len(data) > 4:
                decrypt_frame(data.hex())
            elif len(data) >= 61:
                try:
                    dev = (data[9] & 0xFF) + 0x2200
                    mac = data[10:16].hex(":")
                    dport = (data[50] << 8) | data[51]
                    dlen = (data[55] << 8) | data[56]
                    print("    解析: deviceType=0x%x mac=%s dstPort=%d dataLen=%d" % (dev, mac, dport, dlen))
                except Exception:
                    pass
    except KeyboardInterrupt:
        print("用户中断")
    finally:
        sock.close()
    print("监听结束，共捕获 %d 个包" % cnt)
    return cnt


def probe_replay(allow_send=False):
    """
    重放已验证的 setRoute 帧（不含 on/off）。
    默认 refuse；必须 --allow-send 且交互输入 YES 才真发。
    """
    frame, desc = build_abox_frame()
    print("=== probe（重放 setRoute，非开关）===")
    print("目标       : %s:%d (UDP)" % (PLUG_IP, MC_PORT))
    print("帧         : %s" % desc)
    print("帧 hex     : %s" % frame.hex())
    print("与真实帧一致: %s" % (frame.hex() == REAL_FRAME_HEX))
    print("内容       : 仅指派云端地址(TLV serverIp)，不含任何 on/off 命令字。")
    if not allow_send:
        print("\n[拒绝] 未带 --allow-send，未发任何包。")
        print("       真正的探测帧下发需你重新拍板；本步只交付骨架。")
        return False
    ans = input("\n⚠️ 即将向真实设备发 1 个 UDP 包。确认请输入 YES（其它取消）: ").strip()
    if ans != "YES":
        print("[取消] 未发任何包。")
        return False
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.sendto(frame, (PLUG_IP, MC_PORT))
    print("[已发] 1 个 setRoute 重放帧（非开关）。")
    s.close()
    return True


# ---------------------------------------------------------------- CLI
def main():
    ap = argparse.ArgumentParser(description="ABox 9527 组包/探测骨架（只读优先，绝不下发开关）")
    ap.add_argument("--mode", choices=["verify", "listen", "probe", "decrypt"], default="listen")
    ap.add_argument("--minutes", type=float, default=30)
    ap.add_argument("--allow-send", action="store_true", help="probe 模式显式放行（仍需交互 YES）")
    ap.add_argument("--hex", default="", help="decrypt 模式的帧 hex")
    args = ap.parse_args()

    if args.mode == "verify":
        verify_self()
    elif args.mode == "listen":
        listen_9527(args.minutes)
    elif args.mode == "decrypt":
        if not args.hex:
            print("decrypt 模式需要 --hex <帧hex>")
            sys.exit(2)
        decrypt_frame(args.hex)
    elif args.mode == "probe":
        probe_replay(args.allow_send)


if __name__ == "__main__":
    main()
