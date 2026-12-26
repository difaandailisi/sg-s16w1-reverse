#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
尝试解密 assets/libjiagu_ls.so (32292 B, 熵 7.994)
线索:
  - 解密镜像里插件类 16DecryptInterface / 10DecryptRC4 / 11DecryptAsm4
  - 头部 34 字节明文 " 4n9MaJLoIzwcU8Ythj7elmfOSPAHpdxb "
  - assets/.appkey = b'efd53b6a7959932d' (16 ASCII)
  - 配置项 sigCheck / fileCheck / assConf / resConf / appkey
用法: python decrypt_ls.py   (输出命中结果到 jiagu_so/ls_decrypted_*.bin)
"""
import hashlib
import itertools
import os
import zipfile

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, 'jiagu_so')

z = zipfile.ZipFile(os.path.join(HERE, 'zhidian_original.apk'))
LS = z.read('assets/libjiagu_ls.so')
APPKEY = z.read('assets/.appkey')
MAGIC = LS[:34]
TOKEN = MAGIC[1:33]        # 32 ASCII 字符
print('LS len=%d  magic=%r  token=%r  appkey=%r' % (len(LS), MAGIC, TOKEN, APPKEY))

KEYS = {
    'token32':      TOKEN,
    'token16a':     TOKEN[:16],
    'token16b':     TOKEN[16:],
    'appkey':       APPKEY,
    'appkey_md5':   hashlib.md5(APPKEY).digest(),
    'token_md5':    hashlib.md5(TOKEN).digest(),
    'magic16':      MAGIC[:16],
    'token_sha1_16': hashlib.sha1(TOKEN).digest()[:16],
}
STARTS = (0, 32, 34, 36)
KW = (b'sigCheck', b'fileCheck', b'allowedSig', b'pkg', b'assConf', b'resConf',
      b'JiaguPlugin', b'android', b'QIHOO', b'{', b'"', b'=', b'com/qihoo')


def printable(b):
    return sum(1 for c in b if 32 <= c < 127 or c in (9, 10, 13)) / max(1, len(b))


def score(b):
    head = b[:512]
    return printable(head) * 2 + sum(1 for k in KW if k in b[:4096])


def sm4_dec(data, key, mode, iv=None):
    if len(data) % 16:
        data = data[:len(data) // 16 * 16]
    m = modes.ECB() if mode == 'ecb' else modes.CBC(iv or b'\x00' * 16)
    d = Cipher(algorithms.SM4(key), m).decryptor()
    return d.update(data) + d.finalize()


def rc4_dec(data, key):
    d = Cipher(algorithms.ARC4(key), None).decryptor()
    return d.update(data) + d.finalize()


results = []
for start in STARTS:
    data = LS[start:]
    for kname, key in KEYS.items():
        # RC4 (任意长度 key)
        try:
            out = rc4_dec(data, key)
            results.append(('RC4', kname, start, 'ecb', score(out), out))
        except Exception:
            pass
        # SM4 (key 必须 16 字节)
        if len(key) == 16:
            for mode in ('ecb', 'cbc'):
                try:
                    out = sm4_dec(data, key, mode)
                    results.append(('SM4-' + mode.upper(), kname, start, mode, score(out), out))
                except Exception:
                    pass
            # CBC with IV from magic
            for ivname, iv in (('iv_magic', MAGIC[:16]), ('iv_token', TOKEN[:16])):
                try:
                    out = sm4_dec(data, key, 'cbc', iv)
                    results.append(('SM4-CBC/' + ivname, kname, start, 'cbc', score(out), out))
                except Exception:
                    pass

results.sort(key=lambda x: x[4], reverse=True)
print('\n=== 得分前 12 ===')
for alg, kname, start, mode, sc, out in results[:12]:
    print('  %-18s key=%-12s start=%-3d score=%.2f printable=%.2f head=%r'
          % (alg, kname, start, sc, printable(out[:512]), out[:80]))

print('\n=== 命中关键词的候选 ===')
hits = [r for r in results if any(k in r[5][:8192] for k in (b'sigCheck', b'fileCheck',
                                                             b'allowedSig', b'JiaguPlugin',
                                                             b'assConf', b'QIHOO'))]
for alg, kname, start, mode, sc, out in hits[:10]:
    print('  HIT %-18s key=%-12s start=%d score=%.2f' % (alg, kname, start, sc))
    print('      ', repr(out[:200]))

if results:
    best = results[0]
    p = os.path.join(OUT, 'ls_decrypted_best.bin')
    with open(p, 'wb') as f:
        f.write(best[5])
    print('\n最佳结果已保存: %s (%d bytes, alg=%s key=%s start=%d)'
          % (p, len(best[5]), best[0], best[1], best[2]))
