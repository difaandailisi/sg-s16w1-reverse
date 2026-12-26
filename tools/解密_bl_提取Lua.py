# -*- coding: utf-8 -*-
"""
解密 BroadLink .bl 文件 → 内嵌 Lua 源码（已实证，标准 AES-128-CBC）

原理（来自 IDA 反编译 sub_23DB8 @0x23DB8）：
  .bl = [0:16]   networkapi_luen 完整性 hash
        [16:48]  加密头（其中 [16:32] 用固定 key 解出 = 载荷 key）
        [48:]    加密载荷（用载荷 key 解出 = 明文 Lua 源码）
  bl_data_tfb_decrypt = 标准 AES-128-CBC，IV 固定 = 562e17996d093d28ddb3ba695a2e6f58
  （TFB 的 S-box/Te/Td 表由 sub_7154() 运行时生成，实为标准 AES 表）

常量来源（IDA dump，libNetworkAPI.so .rodata）：
  unk_359CC  @0x359CC = 3a211807bc5a93e2d42d8037e48a987a  （解头部用固定 key）
  dword_35408 按 DWORD 逆序 = 562e17996d093d28ddb3ba695a2e6f58 （IV，即 step1 误认的"AES key"）

用法：python 解密_bl_提取Lua.py [bl文件 ...]
输出：<名字>_解密Lua.lua
"""
import sys, os, glob
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

FIXED_KEY = bytes.fromhex("3a211807bc5a93e2d42d8037e48a987a")
IV        = bytes.fromhex("562e17996d093d28ddb3ba695a2e6f58")

def aes_cbc_dec(key, iv, ct):
    c = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return c.update(ct) + c.finalize()

def decrypt_bl(data):
    if len(data) < 48 or (len(data) - 48) % 16:
        raise ValueError("长度不合法: %d" % len(data))
    payload_key = aes_cbc_dec(FIXED_KEY, IV, data[16:32])[:16]
    lua = aes_cbc_dec(payload_key, IV, data[48:])
    return payload_key, lua.rstrip(b"\x00")

def main():
    files = sys.argv[1:] or sorted(glob.glob(os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "assets_unpacked", "*", "*.bl")))
    for p in files:
        raw = open(p, "rb").read()
        pk, lua = decrypt_bl(raw)
        out = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           os.path.basename(os.path.dirname(p)) + "_解密Lua.lua")
        with open(out, "wb") as f:
            f.write(lua)
        readable = sum(1 for x in lua if 32 <= x < 127 or x in (9, 10, 13)) / max(1, len(lua))
        print("%s\n  size=%dB  载荷key=%s  可读率=%.3f\n  → %s\n  开头: %r" % (
            os.path.basename(p), len(raw), pk.hex(), readable, out, lua[:90]))

if __name__ == "__main__":
    main()
