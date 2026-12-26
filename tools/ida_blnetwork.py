# -*- coding: utf-8 -*-
"""
IDA 9.5 headless：分析 libBLNetwork.so（BroadLink 网络层，设备控制核心）。
目标：
  1. 列出与 AES/key/dispatch/cmd/command/send 相关的符号与字符串
  2. 反编译 Java_cn_com_broadlink_*request*dispatch 命令分发入口
  3. 扫 .rodata 提取 16/24/32 字节 ASCII 候选密钥
  4. 列出所有 JNI 导出（App 可调用的 broadlink API）
输出到 apk_reverse/blnetwork_ida_report.txt
"""
import idaapi, idc, idautils, ida_bytes, ida_name, ida_nalt, ida_segment
import re, os

REPORT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "blnetwork_ida_report.txt")
L = []
def log(s):
    L.append(str(s))
    print(s)

def section_data(name):
    seg = ida_segment.get_segm_by_name(name)
    if not seg:
        return b""
    return ida_bytes.get_bytes(seg.start_ea, seg.size())

def main():
    log("="*70)
    log("libBLNetwork.so IDA 分析")
    log("="*70)
    log("IDA version: %s" % idaapi.get_kernel_version())

    # 1) JNI 导出（App 可调用的 broadlink API）
    log("\n--- [1] JNI 导出 (Java_cn_com_broadlink*) ---")
    jnis = []
    for ea, nm in idautils.Names():
        if "Java_cn_com_broadlink" in nm or "Java_com_broadlink" in nm:
            jnis.append((ea, nm))
    seen = set()
    for ea, nm in jnis:
        if nm in seen: continue
        seen.add(nm)
        log("  %08X  %s" % (ea, nm))
    if not jnis:
        log("  (无标准 JNI 名，可能动态注册，见[4])")

    # 2) 关键字符号 / 字符串
    log("\n--- [2] 协议/AES/命令 关键字符号与字符串 ---")
    kws = ["aes_setkey", "aes_crypt", "aes_", "MD5", "dispatch", "cmd",
           "command", "request", "send", "LanSearch", "GetDeviceState",
           "SetDevice", "status", "switch", "power", "relay", "broadlink",
           "BLNetwork", "config", "key", "encrypt", "decrypt", "sign",
           "9527", "239.5.2.7", "sgcall", "iotcplatform"]
    # 符号名
    for ea, nm in idautils.Names():
        low = nm.lower()
        if any(k.lower() in low for k in kws):
            log("  SYM %08X  %s" % (ea, nm))
    # 字符串
    rdata = section_data(".rodata") or section_data("RODATA")
    for k in kws:
        idx = 0
        while True:
            i = rdata.find(k.encode("latin1"), idx)
            if i < 0: break
            ctx = rdata[max(0,i-24):i+len(k)+40]
            ctx = ctx.replace(b"\x00", b" ").decode("latin1", "replace")
            log("  STR [%s] ...%s..." % (k, ctx.strip()[:80]))
            idx = i + 1
            if idx > len(rdata): break

    # 3) dispatch 函数反编译
    log("\n--- [3] broadlink_*request*dispatch 反编译 ---")
    disp_ea = None
    for ea, nm in idautils.Names():
        if "dispatch" in nm.lower() and ("request" in nm.lower() or "Request" in nm):
            disp_ea = ea
            log("  找到 dispatch: %08X %s" % (ea, nm))
            break
    # 也尝试常见名
    if disp_ea is None:
        for cand in ["broadlink_1request_1dispatch", "request_dispatch", "BLNetwork_dispatch"]:
            for ea, nm in idautils.Names():
                if nm == cand:
                    disp_ea = ea; log("  找到 %s @ %08X" % (cand, ea)); break
            if disp_ea: break

    if disp_ea is not None:
        try:
            import ida_hexrays
            cfunc = ida_hexrays.decompile(disp_ea)
            log("\n  === pseudocode ===")
            for line in str(cfunc).splitlines():
                log("    " + line)
        except Exception as e:
            log("  Hex-Rays 反编译失败: %s（退回反汇编）" % e)
            disasm = idc.GetDisasm(disp_ea)
            log("  %s" % disasm)
    else:
        log("  未发现明确 dispatch 符号，列出 send/cmd 相关函数反汇编：")
        for ea, nm in idautils.Names():
            if any(x in nm for x in ["send", "cmd", "Cmd", "Send", "command"]):
                try:
                    log("  --- %08X %s ---" % (ea, nm))
                    for i in range(8):
                        d = idc.GetDisasm(ea + i*4)
                        if d: log("    " + d)
                except Exception:
                    pass

    # 4) .rodata 候选密钥（16/24/32 字节 ASCII 连续串）
    log("\n--- [4] .rodata 候选 AES/签名密钥 (16/24/32 字节 ASCII) ---")
    lens = (16, 24, 32)
    for m in re.finditer(rb'[ -~]{16,32}', rdata):
        s = m.group()
        if len(s) in lens:
            # 排除明显的路径/URL/类名
            if b"/" in s or b"." in s[:6] or b"com." in s or b"Java" in s or b"cn." in s:
                continue
            log("  @%06X  len=%d  %r" % (m.start(), len(s), s.decode("latin1")))

    log("\n--- [5] 动态注册检查 (JNI_OnLoad / RegisterNatives) ---")
    for ea, nm in idautils.Names():
        if nm in ("JNI_OnLoad", "RegisterNatives", "blnetwork_1init", "native_"):
            log("  %08X  %s" % (ea, nm))

    with open(REPORT, "w", encoding="utf-8") as f:
        f.write("\n".join(L))
    log("\n✅ 报告已写: %s" % REPORT)

idaapi.auto_wait()
main()
