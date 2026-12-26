#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
合并 rtl8710_win_dump.tcl 生成的 .partN 分块 → 完整 RTL8710AF 固件镜像，
并做完整性校验（大小 / 空白率 / 熵 / SHA256 / 关键字符串）。

用法:
    python 合并dump分块.py <目标.bin> [--keep]

例:
    python 合并dump分块.py C:/.../dump_full.bin
    → 读取 dump_full.bin.part0 .. .part3，合并为 dump_full.bin

⚠ 合并后请**再 dump 一次**到另一个文件，比对两次 SHA256 一致才算可靠。
"""
import sys
import os
import math
import hashlib
import collections

KEYS = [
    b'configinfonew', b'smartplug', b'sgcall', b'AmazingBOXMEMBER',
    b'devID', b'sID', b'HTTP/1.0', b'RTL8710', b'setRoute',
    b'9527', b'miot', b'239.5.2.7', b'111d1e1f',
]


def main():
    if len(sys.argv) < 2:
        print('用法: python 合并dump分块.py <目标.bin> [--keep]')
        return 2
    base = sys.argv[1]
    keep = '--keep' in sys.argv

    parts = []
    i = 0
    while os.path.exists('%s.part%d' % (base, i)):
        parts.append('%s.part%d' % (base, i))
        i += 1
    if not parts:
        print('未找到分块文件 <%s>.part0 ...' % base)
        print('请确认 openocd 的 rtl8710_flash_read 已成功执行到 dump_image。')
        return 1

    total = 0
    with open(base, 'wb') as out:
        for p in parts:
            d = open(p, 'rb').read()
            out.write(d)
            print('  %-34s %9d B' % (os.path.basename(p), len(d)))
            total += len(d)
    print('合并完成: %s  共 %d 块 / %d B' % (base, len(parts), total))

    data = open(base, 'rb').read()
    n = len(data)
    ff = data.count(0xFF)
    zz = data.count(0)
    cnt = collections.Counter(data)
    ent = -sum((c / n) * math.log2(c / n) for c in cnt.values()) if n else 0.0

    print('')
    print('=== 完整性校验 ===')
    print('  大小          : %d B  %s' % (n, 'OK 1MiB' if n == 1048576 else '⚠ 非 1MiB，检查 read 参数'))
    print('  0xFF 占比     : %.1f%%   ← 接近 100%% 说明读空 / flasher 没工作' % (ff / n * 100))
    print('  0x00 占比     : %.1f%%' % (zz / n * 100))
    print('  香农熵        : %.3f / 8.000   ← <1.0 大概率无效' % ent)
    print('  SHA256        : %s' % hashlib.sha256(data).hexdigest())

    print('')
    print('=== 关键字符串命中（>0 即说明读到了真固件）===')
    hits = 0
    for k in KEYS:
        c = data.count(k)
        hits += c
        print('  %-22s %d' % (k.decode('latin1'), c))

    print('')
    if hits == 0 and ff / n > 0.95:
        print('判读: ❌ 无效 dump（几乎全空）。检查供电 / SWD 接线 / flasher 初始化。')
    elif hits > 0:
        print('判读: ✅ 命中关键字，dump 有效。请立即备份到两处，并复跑一次比对 SHA256。')
    else:
        print('判读: ⚠ 有数据但未见关键字。可能是加密/压缩固件，仍需复跑比对后再交分析。')

    print('')
    print('⚠ 下一步：再 dump 一次到 dump_full_2.bin，比对两次 SHA256 一致才算可靠。')
    print('   然后把本文件的校验输出发给我，我接手做 IDA 分析。')

    if not keep:
        for p in parts:
            os.remove(p)
        print('（分块已清理；想保留请加 --keep）')
    return 0


if __name__ == '__main__':
    sys.exit(main())
