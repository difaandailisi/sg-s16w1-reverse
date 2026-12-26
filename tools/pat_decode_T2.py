# -*- coding: utf-8 -*-
"""
T2 · 10038.pat 字段块完整复刻解密（对应 libNetworkAPI.so sub_24990 @0x24990）

依据（均为实证/反编译原文，不凭记忆）：
  bl_decrypt_ida_report.txt  sub_24990:
     networkapi_luen(v7+4, n-16, v31)      -> v31 = MD5(file[16:]) = 文件头16B（校验）
     bl_data_tfb_decrypt(v9, 16, &v32)      -> v9 = v7+4 = file[16:]，用 v32=unk_359CC 解16B，原地写回
     v5 = (FILE*)v31;  v5->_flags = *v9; ... v5->_IO_read_base = v9[3]
                                            -> v31 被 4 次写覆盖成「解密后的 header」
     for na:  for i<v14[15]:
         bl_data_tfb_decrypt(&a2[908*na + 16 + 28*i], 112, v31)   -> key = v31(最终=header)
  bl_decrypt_ida_report.txt  sub_23DB8 (.bl 链) 完全同构：v13 = 解密后 header 当载荷 key
  networkapi_config_ida_report.txt bl_data_tfb_decrypt @0x846C:
     IV 来自 dword_35408 重排 = 562e17996d093d28ddb3ba695a2e6f58
     networkapi_tfb_setkey_dec(ctx, a3, 128); networkapi_tfb_crypt_cbc(..., a1, a1) 原地解密

关键修正：sub_24990 里传给字段块解密的 v31 并不是 MD5 值，IDA 用 FILE* 类型
        把 v5->_flags = *v9 等 4 次赋值标成了结构体写，实际就是把解密后 header
        拷进 v31 栈区。故 .bl 与 .pat 用的是同一条「头部解出载荷 key」链。
"""
import hashlib
import struct
import sys
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

FIXED_KEY = bytes.fromhex("3a211807bc5a93e2d42d8037e48a987a")  # unk_359CC
IV = bytes.fromhex("562e17996d093d28ddb3ba695a2e6f58")          # dword_35408 重排

STRIDE = 3632          # 每结构字节数 = 908 DWORD
FIELD_BLOCK = 112      # 每字段块字节数 = 28 DWORD
NAME_OFF = 16          # 结构名在结构内偏移
META_OFF = 48          # 元数据在结构内偏移（4 DWORD，最后一个 = 字段块数）
FIELD_OFF = 64         # 首个字段块在结构内偏移

TARGETS = {
    "sp_control_req_t", "sp_control_res_t",
    "sp_refresh_req_t", "sp_refresh_res_t",
    "sp_config_req_t", "sp_config_res_t",
}


def aes_cbc_dec(key, iv, ct):
    c = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return c.update(ct) + c.finalize()


def hexdump(b, base=0, width=16):
    out = []
    for off in range(0, len(b), width):
        chunk = b[off:off + width]
        hx = " ".join(f"{x:02x}" for x in chunk)
        asc = "".join(chr(x) if 32 <= x < 127 else "." for x in chunk)
        out.append(f"{base + off:06x}  {hx:<47}  {asc}")
    return "\n".join(out)


def strings(b, minlen=2):
    """提取可打印 ASCII 串及其偏移"""
    res, cur, start = [], bytearray(), 0
    for i, x in enumerate(b):
        if 32 <= x < 127:
            if not cur:
                start = i
            cur.append(x)
        else:
            if len(cur) >= minlen:
                res.append((start, cur.decode("ascii")))
            cur = bytearray()
    if len(cur) >= minlen:
        res.append((start, cur.decode("ascii")))
    return res


def main(path):
    d = open(path, "rb").read()
    print(f"# file      : {path}")
    print(f"# size      : {len(d)}")
    print(f"# md5(file) : {hashlib.md5(d).hexdigest()}")
    print(f"# head16    : {d[:16].hex()}")
    md5_body = hashlib.md5(d[16:]).digest()
    print(f"# md5([16:]) : {md5_body.hex()}   match_head16={md5_body == d[:16]}")
    print()

    # ---- 1. 头部密钥链复刻 ----
    hdr = aes_cbc_dec(FIXED_KEY, IV, d[16:32])[:16]
    print(f"# D_FIXEDKEY([16:32]) = 解密后 header = 字段块 KEY = {hdr.hex()}")
    print(f"# file[32:48] (a4, 清单元数据) = {d[32:48].hex()}")
    print(f"# a2[1] @file[52:56] = 结构数量候选 = {struct.unpack_from('<I', d, 52)[0]}")
    print()

    # ---- 2. 扫描所有结构（数量由 a2[1] @file[52:56] 决定，不靠名字猜测） ----
    # 注意：na=0 是模板根块（[0x30:0x40] = 16 / 27 / "10024"），结构名为空，不能 break。
    nstruct = struct.unpack_from("<I", d, 52)[0]
    structs = []
    for na in range(nstruct):
        base = 48 + na * STRIDE
        if base + FIELD_OFF + FIELD_BLOCK > len(d):
            break
        nm = d[base + NAME_OFF:base + NAME_OFF + 32].split(b"\0")[0].decode("latin1", "replace")
        if not nm:
            nm = "<root:10024>"          # 模板根块
        m0, m1, m2, nblocks = struct.unpack_from("<4I", d, base + META_OFF)
        structs.append((na, base, nm, (m0, m1, m2, nblocks)))

    print(f"# 扫描到 {len(structs)} 个结构（间隔 {STRIDE}B = {STRIDE // 4} DWORD，数量来自 a2[1]={nstruct}）")
    print()
    print("na  base      name                            meta[m0,m1,m2,nblocks]  nblocks")
    for na, base, nm, meta in structs:
        flag = "  <== TARGET" if nm in TARGETS else ""
        print(f"{na:2d}  0x{base:06x}  {nm:<32s} {str(meta):<32s} {meta[3]:>3d}{flag}")
    print()

    # ---- 3. 逐结构逐字段块解密 ----
    all_fields = {}
    for na, base, nm, meta in structs:
        nblocks = meta[3]
        if nblocks <= 0 or nblocks > 31:
            nblocks = 1  # 防越界，按至少 1 块处理
        blocks = []
        for i in range(nblocks):
            off = base + FIELD_OFF + FIELD_BLOCK * i
            if off + FIELD_BLOCK > len(d):
                break
            out = aes_cbc_dec(hdr, IV, d[off:off + FIELD_BLOCK])
            blocks.append((off, out))
        all_fields[nm] = blocks

    # ---- 4. 目标结构完整 hexdump ----
    for nm in sorted(TARGETS):
        if nm not in all_fields:
            continue
        print("=" * 78)
        print(f"### {nm}   共 {len(all_fields[nm])} 个 112B 字段块")
        print("=" * 78)
        for i, (off, out) in enumerate(all_fields[nm]):
            print(f"--- block[{i}] @file 0x{off:06x} 解密后明文 ---")
            print(hexdump(out, off))
            ss = strings(out)
            print(f"    strings: {ss}")
            print()

    # ---- 5. 全结构字段名汇总 ----
    print("=" * 78)
    print("### 全结构 · 各字段块提取到的 ASCII 字段名（去重保序）")
    print("=" * 78)
    for na, base, nm, meta in structs:
        names = []
        for i, (off, out) in enumerate(all_fields.get(nm, [])):
            for pos, s in strings(out):
                if s not in names:
                    names.append(s)
        print(f"[{na:2d}] {nm:<32s} blocks={len(all_fields.get(nm, [])):2d}  fields={names}")


if __name__ == "__main__":
    p = sys.argv[1] if len(sys.argv) > 1 else "assets_unpacked/10038/10038.pat"
    main(p)
