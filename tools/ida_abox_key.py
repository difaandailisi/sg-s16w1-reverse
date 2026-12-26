#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# IDA 9.5 头less：提取 libABIoTSDK.so 的 AES 密钥 + 组包/发包格式 + on/off 命令字
# 用法 (在 apk_reverse 目录运行):
#   "/d/Program Files/IDA Professional 9.5/idat.exe" -A \
#     -S"C:/.../apk_reverse/ida_abox_key.py" \
#     -L"C:/.../apk_reverse/ida_abox_run.log" \
#     "C:/.../apk_reverse/libs/libABIoTSDK.so"
import idaapi, idc, idautils, ida_bytes, ida_nalt, re, traceback

OUT = r'<REPO_ROOT>\apk_reverse\abox_ida_report.txt'

# 高信噪比目标：真实符号/字符串，避免把 'key'/'iv'/'cmd' 等短串带进函数收集
TARGETS = ['ASE128_KEY', 'ASE128_IV', 'AmazingBOXMEMBER', 'XOBA',
           'encodeHeaderAndDatas', 'abPackHeader', 'decodeData',
           'encodedDataWithParams', 'abPackRawData', 'sendSocketCommand',
           'AES128_ECB', 'AES128_CBC']


def log(f, s):
    f.write(str(s) + '\n')
    f.flush()
    print(s)


def read_cstr(ea, maxlen=64):
    """读以 0 结尾的字符串（版本无关，不用 get_strlit_contents）。"""
    data = ida_bytes.get_bytes(ea, maxlen)
    if not data:
        return b''
    nul = data.find(b'\x00')
    if nul >= 0:
        data = data[:nul]
    return data


def find_literals():
    """扫描所有段原始字节，按子串定位字面量。"""
    results = {}
    for seg_ea in idautils.Segments():
        seg = idaapi.getseg(seg_ea)
        if not seg:
            continue
        size = seg.size()
        if size <= 0 or size > 0x200000:
            continue
        data = ida_bytes.get_bytes(seg.start_ea, size)
        if not data:
            continue
        for t in TARGETS:
            tb = t.encode('latin1')
            start = 0
            while True:
                idx = data.find(tb, start)
                if idx < 0:
                    break
                ea = seg.start_ea + idx
                results.setdefault(t, []).append(ea)
                start = idx + len(tb)
    return results


def dump_disasm(ea, n=60):
    out = []
    c = 0
    a = ea
    while c < n and a != idaapi.BADADDR:
        d = idc.generate_disasm_line(a, 0)
        out.append('    0x%x: %s' % (a, d))
        a = idc.next_head(a)
        c += 1
    return '\n'.join(out)


def main():
    with open(OUT, 'w', encoding='utf-8', errors='replace') as f:
        log(f, "=== IDA 9.5 headless analysis ===")
        try:
            idaapi.auto_wait()
            log(f, "auto_wait done.")

            # 1) 字面量定位
            found = find_literals()
            for t in TARGETS:
                if t in found:
                    for ea in found[t]:
                        log(f, '[STR] %-22s @ 0x%x  %r' % (t, ea, read_cstr(ea).decode('latin1', 'replace')[:48]))
                else:
                    log(f, '[STR] %-22s NOT FOUND' % t)

            # 2) 收集引用这些字面量的函数（CodeRefs + DataRefs 都算）
            funcs = set()
            for t, lst in found.items():
                for ea in lst:
                    for xref in idautils.XrefsTo(ea, 0):
                        fn = idaapi.get_func(xref.frm)
                        if fn:
                            funcs.add(fn.start_ea)
            # dynsym 有名候选
            for ea in idautils.Functions():
                nm = idc.get_func_name(ea)
                if nm and any(k in nm for k in TARGETS):
                    funcs.add(ea)
            log(f, '\n[FUNCS] %d 个候选函数:' % len(funcs))
            for ea in sorted(funcs):
                log(f, '   0x%x  %s' % (ea, idc.get_func_name(ea)))

            # 3) Hex-Rays 反编译
            HAVE_HR = False
            try:
                import ida_hexrays
                HAVE_HR = True
            except Exception:
                pass
            log(f, '\n[HEXRAYS] %s' % ('available' if HAVE_HR else 'NOT available'))

            for ea in sorted(funcs):
                nm = idc.get_func_name(ea)
                log(f, '\n' + '=' * 76)
                log(f, 'FUNC 0x%x  %s' % (ea, nm))
                if HAVE_HR:
                    try:
                        cfunc = ida_hexrays.decompile(ea)
                        if cfunc:
                            log(f, cfunc.print_func())
                            continue
                    except Exception as e:
                        log(f, '  [decompile failed] %s' % e)
                log(f, '  --- disasm (fallback) ---')
                log(f, dump_disasm(ea))

            # 4) dump AmazingBOXMEMBER / ASE128_KEY / ASE128_IV 周边字节
            for t in ['AmazingBOXMEMBER', 'ASE128_KEY', 'ASE128_IV']:
                if t in found:
                    a = found[t][0]
                    seg = ida_bytes.get_bytes(a - 32, 96)
                    if seg:
                        log(f, '\n[DATA] around %s (a-32 .. +64):' % t)
                        for off in range(0, len(seg), 16):
                            chunk = seg[off:off + 16]
                            log(f, '  0x%x: %s  %s' % (
                                a - 32 + off, chunk.hex(),
                                ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)))
                    s = read_cstr(a)
                    if s:
                        log(f, '[CANDIDATE] "%s" = %s  (len=%d)' % (t, s.hex(), len(s)))
                        if len(s) >= 16:
                            log(f, '[CANDIDATE-16] "%s"[0:16] = %s' % (t, s[:16].hex()))

            log(f, '\n[DONE] report written to %s' % OUT)
        except Exception:
            log(f, '[FATAL] ' + traceback.format_exc())


main()
idaapi.qexit(0)
