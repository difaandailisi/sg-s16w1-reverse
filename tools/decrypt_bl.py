# -*- coding: utf-8 -*-
"""暴力试解密 assets 里的 .bl 加密块（10002.bl）。
.bl 结构: [0:16]=随机IV/签名, [16:32]=标志, [32:48]=校验, [48:]=加密body(16倍数)。
试多种候选 key + ECB/CBC，评分看是否出明文配置。
纯本地，不碰设备。
"""
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import re, os

base = os.path.join(os.path.dirname(__file__), "assets_unpacked")
# 三个 bl 都试
bls = []
for d in os.listdir(base):
    dp = os.path.join(base, d)
    if os.path.isdir(dp):
        for f in os.listdir(dp):
            if f.endswith(".bl"):
                bls.append(os.path.join(dp, f))

keys = {
    "appkey":      bytes.fromhex("efd53b6a7959932d"),                 # assets/.appkey
    "amazing":     b"AmazingBOXMEMBER",                                # ABox key
    "zeros":       b"\x00" * 16,
    "ones":        b"\x01" * 16,
    "sp_default":  b"0000000000000000",                                # 常见默认
    "mac_433":     bytes.fromhex("a433d1014846") + b"\x00" * 4,        # 设备1 MAC
    "mac_095":     bytes.fromhex("a095a046206d") + b"\x00" * 4,        # 设备2 MAC
    "appkey_hex":  bytes.fromhex("65666435336236613739353939333264"),   # 'efd53b6a7959932d' 字面
}

def score(pt):
    n = len(pt)
    if n == 0: return 0, 0
    reads = sum(1 for b in pt if 32 <= b < 127 or b in (9, 10, 13))
    ratio = reads / n
    kw = len(re.findall(rb'config|http|mac|sp1|sp2|rm_|json|dev|key|power|timer|\{|\}|\.com|\.cn', pt))
    return ratio, kw

for bl in bls:
    data = open(bl, "rb").read()
    print("\n######## %s (%d B) ########" % (os.path.relpath(bl, os.path.dirname(__file__)), len(data)))
    iv = data[:16]
    found = False
    for kn, key in keys.items():
        if len(key) != 16:
            continue
        for off in (16, 32, 48):
            for mode in ("ECB", "CBC"):
                body = data[off:]
                body = body[:len(body) // 16 * 16]
                if not body:
                    continue
                try:
                    if mode == "ECB":
                        c = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
                    else:
                        c = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
                    pt = c.update(body) + c.finalize()
                except Exception:
                    continue
                r, kw = score(pt)
                if r > 0.6 or kw > 2:
                    found = True
                    print("  ★ %-12s %-3s off=%-2d r=%.2f kw=%d" % (kn, mode, off, r, kw))
                    print("     ", pt[:120])
    if not found:
        print("  所有候选 key 均未解出可读明文")
print("\nDONE")
